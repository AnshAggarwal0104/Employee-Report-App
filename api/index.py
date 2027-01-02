import calendar
import datetime
import hashlib
import hmac
import io
import json
import os
from typing import Optional
from xml.sax.saxutils import escape as xml_escape

import psycopg2
from dotenv import load_dotenv
from fastapi import Cookie, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from psycopg2.extras import RealDictCursor
from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

load_dotenv()

app = FastAPI()

SECRET_KEY = os.environ.get("SESSION_SECRET", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
IS_PROD = bool(os.environ.get("VERCEL"))
IST = datetime.timezone(datetime.timedelta(hours=5, minutes=30))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def get_logo_path() -> Optional[str]:
    candidates = [
        os.path.join(BASE_DIR, "Logo.jpeg"),
        os.path.join(os.path.dirname(BASE_DIR), "Logo.jpeg"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def now_ist() -> datetime.datetime:
    return datetime.datetime.now(IST)


def hash_pw(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def is_monthly_unlocked(dt: Optional[datetime.datetime] = None) -> tuple[bool, int, int, datetime.date]:
    current = dt or now_ist()
    last_day = calendar.monthrange(current.year, current.month)[1]
    unlock_day = last_day - 2  # Last 3 days of the month (e.g., 29, 30, 31)
    unlock_date = datetime.date(current.year, current.month, unlock_day)
    unlocked = current.day >= unlock_day
    return unlocked, unlock_day, last_day, unlock_date


def get_working_days_count(year: int, month: int) -> tuple[str, int]:
    """6 working days per week — only Sunday (weekday == 6) is a holiday."""
    last_day = calendar.monthrange(year, month)[1]
    start_date = datetime.date(year, month, 1)
    end_date = datetime.date(year, month, last_day)
    working_days = sum(
        1 for d in range(1, last_day + 1) if datetime.date(year, month, d).weekday() < 6
    )
    return f"{start_date.strftime('%d %b')} - {end_date.strftime('%d %b %Y')}", working_days


def get_dept_category(department: str) -> str:
    d = (department or "").strip().lower()
    if any(k in d for k in ["xr", "vr", "unity", "unreal", "3d"]):
        return "xr_vr"
    if any(k in d for k in ["ui", "ux", "design"]):
        return "ui_ux"
    if any(k in d for k in ["full stack", "fullstack", "ai", "ml", "aiml", "software", "dev", "web", "backend", "frontend"]):
        return "software"
    return "software"


# --- 1. DATABASE HELPERS ---
def get_db_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="DATABASE_URL is not configured")
    conn_str = DATABASE_URL
    if "sslmode=" not in conn_str:
        sep = "&" if "?" in conn_str else "?"
        conn_str = f"{conn_str}{sep}sslmode=require"
    return psycopg2.connect(conn_str, cursor_factory=RealDictCursor)


def get_employee_by_emp_id(emp_id: str) -> Optional[dict]:
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT emp_id AS id, password_hash, name, designation, department,
                       COALESCE(reporting_manager, '') AS reporting_manager,
                       COALESCE(date_of_joining, '') AS date_of_joining,
                       role
                FROM employees
                WHERE UPPER(emp_id) = UPPER(%s)
                LIMIT 1
                """,
                (emp_id.strip(),),
            )
            return cur.fetchone()
    finally:
        if conn:
            conn.close()


# --- 2. SESSION HELPERS ---
def create_session_token(emp_id: str) -> str:
    if not SECRET_KEY:
        raise HTTPException(status_code=500, detail="SESSION_SECRET is not configured")
    sig = hmac.new(SECRET_KEY.encode(), emp_id.encode(), hashlib.sha256).hexdigest()
    return f"{emp_id}|{sig}"


def verify_session_token(token: Optional[str]) -> Optional[dict]:
    if not SECRET_KEY or not token or "|" not in token:
        return None
    emp_id, sig = token.rsplit("|", 1)
    expected = hmac.new(SECRET_KEY.encode(), emp_id.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    emp = get_employee_by_emp_id(emp_id)
    if not emp:
        return None
    return {
        "id": emp["id"],
        "name": emp["name"],
        "designation": emp["designation"] or "",
        "department": emp["department"] or "",
        "dept_category": get_dept_category(emp["department"] or ""),
        "reporting_manager": emp["reporting_manager"] or "",
        "date_of_joining": emp["date_of_joining"] or "",
        "role": (emp["role"] or "employee").lower(),
    }


def require_user(session: Optional[str]) -> dict:
    user = verify_session_token(session)
    if not user:
        raise HTTPException(status_code=401, detail="Not logged in")
    return user


def require_admin(session: Optional[str]) -> dict:
    user = require_user(session)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# --- 3. LOGO ROUTE ---
@app.get("/api/logo")
def serve_logo():
    logo_path = get_logo_path()
    if not logo_path:
        raise HTTPException(status_code=404, detail="Logo not found")
    return FileResponse(logo_path, media_type="image/jpeg")


# --- 4. PDF GENERATOR (LEGACY + STRICT A4 PORTRAIT) ---
def _safe(v) -> str:
    return xml_escape(str(v or "")).replace("\n", "<br/>")


def draw_watermark(canvas, doc):
    logo_path = get_logo_path()
    if not logo_path:
        return
    canvas.saveState()
    if hasattr(canvas, "setFillAlpha"):
        canvas.setFillAlpha(0.08)
    page_w, page_h = A4
    wm_w = 110 * mm
    wm_h = 135 * mm
    x = (page_w - wm_w) / 2
    y = (page_h - wm_h) / 2
    try:
        canvas.drawImage(
            logo_path,
            x,
            y,
            width=wm_w,
            height=wm_h,
            preserveAspectRatio=True,
            mask="auto",
        )
    except Exception:
        pass
    canvas.restoreState()


def is_legacy_record(rec: dict) -> bool:
    payload = rec.get("payload_json") or {}
    if isinstance(payload, str):
        payload = json.loads(payload)
    rows = rec.get("rows_json") or []
    if isinstance(rows, str):
        rows = json.loads(rows)
    return (not payload) and len(rows) > 0


def generate_legacy_pdf(rec: dict) -> bytes:
    """Renders old rows_json/footer_json reports in their original layout without altering DB data."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=12 * mm,
        rightMargin=12 * mm,
        topMargin=10 * mm,
        bottomMargin=10 * mm,
    )
    page_w = landscape(A4)[0] - 24 * mm
    styles = getSampleStyleSheet()

    title_s = ParagraphStyle("LT", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=colors.white, alignment=1)
    sub_s = ParagraphStyle("LS", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=12, textColor=colors.HexColor("#cbd5e1"), alignment=1)
    sec_s = ParagraphStyle("LSec", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=colors.HexColor("#0f172a"), spaceAfter=4)
    th_s = ParagraphStyle("LTH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.5, leading=9.5, textColor=colors.white, alignment=1)
    cell_s = ParagraphStyle("LCell", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=10.5, textColor=colors.HexColor("#1e293b"))
    cell_b = ParagraphStyle("LCellB", parent=cell_s, fontName="Helvetica-Bold")
    lbl_s = ParagraphStyle("LLbl", parent=cell_b, fontSize=8.5)
    val_s = ParagraphStyle("LVal", parent=cell_s, fontSize=8.5)

    rows = rec.get("rows_json") or []
    if isinstance(rows, str):
        rows = json.loads(rows)
    footer = rec.get("footer_json") or {}
    if isinstance(footer, str):
        footer = json.loads(footer)

    month_name = calendar.month_name[rec["month"]]
    month_label = f"{month_name} {rec['year']}"
    date_range, working_days = get_working_days_count(rec["year"], rec["month"])

    elements = []
    banner = Table(
        [
            [Paragraph("MONTHLY EMPLOYEE PERFORMANCE REPORT (LEGACY)", title_s)],
            [Paragraph("Project-Wise Progress &amp; Status Tracker", sub_s)],
        ],
        colWidths=[page_w],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#133c4c")),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    elements.append(banner)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("EMPLOYEE INFORMATION", sec_s))
    info_table = Table([
        [Paragraph("Employee Name:", lbl_s), Paragraph(_safe(rec.get("emp_name")), val_s), Paragraph("Employee ID:", lbl_s), Paragraph(_safe(rec.get("emp_id")), val_s)],
        [Paragraph("Designation:", lbl_s), Paragraph(_safe(rec.get("designation")), val_s), Paragraph("Department:", lbl_s), Paragraph(_safe(rec.get("department")), val_s)],
        [Paragraph("Reporting Month:", lbl_s), Paragraph(_safe(month_label), val_s), Paragraph("Working Dates / Days:", lbl_s), Paragraph(_safe(f"{date_range} ({working_days} Working Days)"), val_s)],
    ], colWidths=[page_w * 0.16, page_w * 0.34, page_w * 0.18, page_w * 0.32])
    info_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f8fafc")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(info_table)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("PROJECT-WISE PROGRESS &amp; PERFORMANCE TRACKER", sec_s))
    col_widths = [page_w * 0.12, page_w * 0.11, page_w * 0.16, page_w * 0.15, page_w * 0.08, page_w * 0.10, page_w * 0.14, page_w * 0.14]
    t_data = [[
        Paragraph("PROJECT NAME", th_s), Paragraph("WORKING DATES", th_s),
        Paragraph("TARGET", th_s), Paragraph("ACTUAL DONE", th_s),
        Paragraph("PROGRESS", th_s), Paragraph("STATUS", th_s),
        Paragraph("REASON FOR PENDING", th_s), Paragraph("BLOCKERS / ISSUES", th_s),
    ]]
    for r in rows:
        t_data.append([
            Paragraph(_safe(r.get("project_name")), cell_b),
            Paragraph(_safe(r.get("working_dates")), cell_s),
            Paragraph(_safe(r.get("target")), cell_s),
            Paragraph(_safe(r.get("actual_done")), cell_s),
            Paragraph(f"{_safe(r.get('progress', 0))}%", cell_b),
            Paragraph(_safe(r.get("status", "AUTO")), cell_b),
            Paragraph(_safe(r.get("reason_for_pending")), cell_s),
            Paragraph(_safe(r.get("blockers")), cell_s),
        ])
    tracker = Table(t_data, colWidths=col_widths, repeatRows=0)
    tracker.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c4c63")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(tracker)
    elements.append(Spacer(1, 16))

    def fmt_f(lbl, val):
        return f"<b>{lbl}:</b> {_safe(val) if str(val or '').strip() else '______________________'}"

    ft = Table([
        [Paragraph(fmt_f("Prepared By", footer.get("prepared_by")), val_s), Paragraph(fmt_f("Reviewed By", footer.get("reviewed_by")), val_s), Paragraph(fmt_f("Date of Review", footer.get("date_of_review")), val_s)],
        [Paragraph(fmt_f("Signature", footer.get("signature")), val_s), Paragraph(fmt_f("Approval", footer.get("approval")), val_s), Paragraph("", val_s)],
    ], colWidths=[page_w / 3, page_w / 3, page_w / 3])
    ft.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor("#cbd5e1")), ("TOPPADDING", (0, 0), (-1, -1), 10)]))
    elements.append(ft)

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()


def generate_report_pdf(rec: dict) -> bytes:
    buffer = io.BytesIO()
    margin = 10 * mm
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=10 * mm,
        bottomMargin=12 * mm,
    )
    page_w = A4[0] - 2 * margin
    styles = getSampleStyleSheet()

    title_s = ParagraphStyle("T", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=colors.white, alignment=1)
    sub_s = ParagraphStyle("S", parent=styles["Normal"], fontName="Helvetica", fontSize=8.5, leading=10.5, textColor=colors.HexColor("#cbd5e1"), alignment=1)
    sec_s = ParagraphStyle("Sec", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=9.5, leading=11.5, textColor=colors.HexColor("#133c4c"), spaceBefore=7, spaceAfter=3)
    lbl_s = ParagraphStyle("Lbl", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.2, leading=9, textColor=colors.HexColor("#0f172a"))
    val_s = ParagraphStyle("Val", parent=styles["Normal"], fontName="Helvetica", fontSize=7.2, leading=9, textColor=colors.HexColor("#1e293b"), wordWrap="CJK")
    th_s = ParagraphStyle("TH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7, leading=8.5, textColor=colors.white, alignment=1)

    report_type = (rec.get("report_type") or "monthly").lower()
    is_monthly = report_type == "monthly"
    payload = rec.get("payload_json") or {}
    if isinstance(payload, str):
        payload = json.loads(payload)

    month_name = calendar.month_name[rec["month"]]
    period_label = f"{month_name} {rec['year']}" if is_monthly else str(rec.get("report_date") or "")
    report_title = "MONTHLY EMPLOYEE WORK &amp; PERFORMANCE REPORT" if is_monthly else "DAILY EMPLOYEE WORK &amp; PERFORMANCE REPORT"
    dept_cat = get_dept_category(rec.get("department") or "")

    elements = []

    banner = Table(
        [
            [Paragraph("SARVAGYA INSTITUTE", sub_s)],
            [Paragraph(report_title, title_s)],
            [Paragraph(f"{'Monthly' if is_monthly else 'Daily'} Work &amp; Performance Reporting System", sub_s)],
        ],
        colWidths=[page_w],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#133c4c")),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 7),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    elements.append(banner)
    elements.append(Spacer(1, 5))

    def std_table(data, widths, header=False):
        # repeatRows=0 ensures table heading does NOT repeat on next page (boxes only)
        t = Table(data, colWidths=widths, repeatRows=0)
        ts = [
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ]
        if header:
            ts.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c4c63")))
            ts.append(("VALIGN", (0, 0), (-1, 0), "MIDDLE"))
        t.setStyle(TableStyle(ts))
        return t

    # 01 EMPLOYEE INFORMATION
    elements.append(Paragraph("01. EMPLOYEE INFORMATION", sec_s))
    info = payload.get("employee_info") or {}
    info_rows = [
        [Paragraph("Employee Name", lbl_s), Paragraph(_safe(rec.get("emp_name")), val_s), Paragraph("Employee ID", lbl_s), Paragraph(_safe(rec.get("emp_id")), val_s)],
        [Paragraph("Designation", lbl_s), Paragraph(_safe(rec.get("designation")), val_s), Paragraph("Department", lbl_s), Paragraph(_safe(rec.get("department")), val_s)],
        [Paragraph("Reporting Manager", lbl_s), Paragraph(_safe(info.get("reporting_manager")), val_s), Paragraph("Reporting Month" if is_monthly else "Reporting Date", lbl_s), Paragraph(_safe(period_label), val_s)],
    ]
    if is_monthly:
        info_rows.append([
            Paragraph("Date of Joining", lbl_s),
            Paragraph(_safe(info.get("date_of_joining")), val_s),
            Paragraph("Working / Leave Days", lbl_s),
            Paragraph(_safe(f"{info.get('working_days', '')} / Leave: {info.get('leave_days', '0')}"), val_s),
        ])
    else:
        info_rows.append([
            Paragraph("Working Hours", lbl_s),
            Paragraph(_safe(info.get("working_hours")), val_s),
            Paragraph("Attendance Status", lbl_s),
            Paragraph(_safe(info.get("attendance_status")), val_s),
        ])
    elements.append(std_table(info_rows, [page_w * 0.21, page_w * 0.29, page_w * 0.21, page_w * 0.29]))

    # 02 EXECUTIVE SUMMARY
    exec_sum = payload.get("executive_summary") or {}
    elements.append(Paragraph(f"02. {'MONTHLY' if is_monthly else 'DAILY'} EXECUTIVE SUMMARY", sec_s))
    elements.append(std_table([
        [Paragraph("Primary Focus &amp; Overall Work", lbl_s), Paragraph(_safe(exec_sum.get("summary")), val_s)],
        [Paragraph("Key Responsibilities", lbl_s), Paragraph(_safe(exec_sum.get("responsibilities")), val_s)],
    ], [page_w * 0.28, page_w * 0.72]))

    # 03 PROJECT / TASK PERFORMANCE
    elements.append(Paragraph("03. PROJECT / TASK PERFORMANCE", sec_s))
    proj_rows = [[
        Paragraph("S.No.", th_s), Paragraph("Project / Task", th_s), Paragraph("Your Responsibility", th_s),
        Paragraph("Work Completed", th_s), Paragraph("Status", th_s), Paragraph("Completion %", th_s),
    ]]
    for idx, r in enumerate(payload.get("projects") or [], 1):
        proj_rows.append([
            Paragraph(str(idx), val_s),
            Paragraph(_safe(r.get("project_name")), val_s),
            Paragraph(_safe(r.get("responsibility")), val_s),
            Paragraph(_safe(r.get("work_completed")), val_s),
            Paragraph(_safe(r.get("status")), val_s),
            Paragraph(f"{_safe(r.get('completion_pct', '0'))}%", val_s),
        ])
    elements.append(std_table(proj_rows, [page_w * 0.06, page_w * 0.19, page_w * 0.21, page_w * 0.30, page_w * 0.13, page_w * 0.11], header=True))

    # 04 MAJOR ACHIEVEMENTS (MONTHLY ONLY)
    if is_monthly:
        ach = payload.get("achievements") or {}
        elements.append(Paragraph("04. MAJOR ACHIEVEMENTS", sec_s))
        elements.append(std_table([
            [Paragraph("Achievement 1", lbl_s), Paragraph(_safe(ach.get("a1")), val_s)],
            [Paragraph("Achievement 2", lbl_s), Paragraph(_safe(ach.get("a2")), val_s)],
            [Paragraph("Achievement 3", lbl_s), Paragraph(_safe(ach.get("a3")), val_s)],
            [Paragraph("Quantifiable Output", lbl_s), Paragraph(_safe(ach.get("quantifiable_output")), val_s)],
        ], [page_w * 0.25, page_w * 0.75]))

    # DEPARTMENT-SPECIFIC PERFORMANCE
    dept_num = "05" if is_monthly else "04"
    dept_data = payload.get("dept_performance") or []
    if dept_cat == "xr_vr":
        dept_title = f"{dept_num}. DEPARTMENT-SPECIFIC PERFORMANCE — XR &amp; VR DEVELOPMENT"
        d_headers = ["Project", "Asset / Feature / Module", "Work Completed", "Status", "Completion %"]
        d_rows = [[Paragraph(h, th_s) for h in d_headers]]
        for r in dept_data:
            d_rows.append([Paragraph(_safe(r.get("col1")), val_s), Paragraph(_safe(r.get("col2")), val_s), Paragraph(_safe(r.get("col3")), val_s), Paragraph(_safe(r.get("col4")), val_s), Paragraph(_safe(r.get("col5")), val_s)])
        d_widths = [page_w * 0.18, page_w * 0.22, page_w * 0.36, page_w * 0.13, page_w * 0.11]
    elif dept_cat == "ui_ux":
        dept_title = f"{dept_num}. DEPARTMENT-SPECIFIC PERFORMANCE — UI/UX DESIGN"
        d_headers = ["Activity", "Quantity", "Completed", "Result / Performance"]
        d_rows = [[Paragraph(h, th_s) for h in d_headers]]
        for r in dept_data:
            d_rows.append([Paragraph(_safe(r.get("col1")), val_s), Paragraph(_safe(r.get("col2")), val_s), Paragraph(_safe(r.get("col3")), val_s), Paragraph(_safe(r.get("col4")), val_s)])
        d_widths = [page_w * 0.30, page_w * 0.14, page_w * 0.14, page_w * 0.42]
    else:
        dept_title = f"{dept_num}. DEPARTMENT-SPECIFIC PERFORMANCE — SOFTWARE DEVELOPMENT"
        d_headers = ["Project", "Module / Feature", "Work Done", "Status", "Completion %"]
        d_rows = [[Paragraph(h, th_s) for h in d_headers]]
        for r in dept_data:
            d_rows.append([Paragraph(_safe(r.get("col1")), val_s), Paragraph(_safe(r.get("col2")), val_s), Paragraph(_safe(r.get("col3")), val_s), Paragraph(_safe(r.get("col4")), val_s), Paragraph(_safe(r.get("col5")), val_s)])
        d_widths = [page_w * 0.18, page_w * 0.22, page_w * 0.36, page_w * 0.13, page_w * 0.11]

    elements.append(Paragraph(dept_title, sec_s))
    elements.append(std_table(d_rows, d_widths, header=True))

    # PENDING WORK
    pend_num = "06" if is_monthly else "05"
    elements.append(Paragraph(f"{pend_num}. PENDING WORK", sec_s))
    p_rows = [[Paragraph(h, th_s) for h in ["Pending Task", "Reason for Pending", "Current Status", "Support Required", "Expected Completion"]]]
    for r in payload.get("pending_work") or []:
        p_rows.append([Paragraph(_safe(r.get("task")), val_s), Paragraph(_safe(r.get("reason")), val_s), Paragraph(_safe(r.get("status")), val_s), Paragraph(_safe(r.get("support")), val_s), Paragraph(_safe(r.get("expected_date")), val_s)])
    elements.append(std_table(p_rows, [page_w * 0.21, page_w * 0.24, page_w * 0.16, page_w * 0.21, page_w * 0.18], header=True))

    # MONTHLY-ONLY MIDDLE SECTIONS
    if is_monthly:
        ch = payload.get("challenges") or {}
        elements.append(Paragraph("07. CHALLENGES &amp; PROBLEMS", sec_s))
        elements.append(std_table([
            [Paragraph("Technical", lbl_s), Paragraph(_safe(ch.get("technical")), val_s)],
            [Paragraph("Resource / Team", lbl_s), Paragraph(_safe(ch.get("resource_team")), val_s)],
            [Paragraph("Client / Project", lbl_s), Paragraph(_safe(ch.get("client_project")), val_s)],
            [Paragraph("Other", lbl_s), Paragraph(_safe(ch.get("other")), val_s)],
            [Paragraph("Solution Taken", lbl_s), Paragraph(_safe(ch.get("solution")), val_s)],
        ], [page_w * 0.25, page_w * 0.75]))

        sup = payload.get("support_required") or {}
        elements.append(Paragraph("08. SUPPORT REQUIRED FROM MANAGEMENT", sec_s))
        elements.append(std_table([
            [Paragraph("Type of Support", lbl_s), Paragraph(_safe(sup.get("type")), val_s)],
            [Paragraph("Requirement Explanation", lbl_s), Paragraph(_safe(sup.get("explanation")), val_s)],
            [Paragraph("Expected Impact", lbl_s), Paragraph(_safe(sup.get("impact")), val_s)],
        ], [page_w * 0.25, page_w * 0.75]))

        pi = payload.get("process_improvement") or {}
        elements.append(Paragraph("09. PROCESS IMPROVEMENT", sec_s))
        elements.append(std_table([
            [Paragraph("Identified Process Improvement?", lbl_s), Paragraph(_safe(pi.get("identified")), val_s)],
            [Paragraph("Current Problem", lbl_s), Paragraph(_safe(pi.get("current_problem")), val_s)],
            [Paragraph("Suggested Improvement", lbl_s), Paragraph(_safe(pi.get("suggestion")), val_s)],
            [Paragraph("Expected Benefit", lbl_s), Paragraph(_safe(pi.get("benefit")), val_s)],
        ], [page_w * 0.28, page_w * 0.72]))

        ld = payload.get("learning") or {}
        elements.append(Paragraph("10. LEARNING &amp; DEVELOPMENT", sec_s))
        elements.append(std_table([
            [Paragraph("New Skills / Knowledge Learned", lbl_s), Paragraph(_safe(ld.get("learned")), val_s)],
            [Paragraph("Skill to Improve Next", lbl_s), Paragraph(_safe(ld.get("improve_next")), val_s)],
            [Paragraph("Training Required?", lbl_s), Paragraph(_safe(f"{ld.get('training_required', 'No')} — {ld.get('training_details', '')}"), val_s)],
        ], [page_w * 0.30, page_w * 0.70]))

    # ACTION PLAN
    ap_num = "11" if is_monthly else "06"
    elements.append(Paragraph(f"{ap_num}. {'NEXT MONTH' if is_monthly else 'NEXT WORKING DAY'} ACTION PLAN", sec_s))
    ap_rows = [[Paragraph(h, th_s) for h in ["Priority", "Project / Task", "Expected Deliverable", "Target Date", "Priority Level"]]]
    for idx, r in enumerate(payload.get("action_plan") or [], 1):
        ap_rows.append([Paragraph(str(idx), val_s), Paragraph(_safe(r.get("task")), val_s), Paragraph(_safe(r.get("deliverable")), val_s), Paragraph(_safe(r.get("target_date")), val_s), Paragraph(_safe(r.get("level")), val_s)])
    elements.append(std_table(ap_rows, [page_w * 0.08, page_w * 0.26, page_w * 0.34, page_w * 0.16, page_w * 0.16], header=True))

    # MONTHLY-ONLY SELF REVIEW
    if is_monthly:
        sr = payload.get("self_review") or {}
        elements.append(Paragraph("12. EMPLOYEE SELF-REVIEW", sec_s))
        elements.append(std_table([
            [Paragraph("What went well?", lbl_s), Paragraph(_safe(sr.get("went_well")), val_s)],
            [Paragraph("What could be better?", lbl_s), Paragraph(_safe(sr.get("could_improve")), val_s)],
            [Paragraph("Additional responsibility ready to take", lbl_s), Paragraph(_safe(sr.get("additional_responsibility")), val_s)],
        ], [page_w * 0.30, page_w * 0.70]))

    # PDF-ONLY SIGN-OFF BLOCK (NOT SHOWN ON PORTAL)
    elements.append(Spacer(1, 14))
    signoff_table = Table(
        [
            [
                Paragraph("<b>Prepared By:</b> _____________________", val_s),
                Paragraph("<b>Reviewed By:</b> _____________________", val_s),
                Paragraph("<b>Review Date:</b> ___________________", val_s),
            ],
            [
                Paragraph("<b>Signature:</b> _______________________", val_s),
                Paragraph("<b>Approval:</b> ________________________", val_s),
                Paragraph("", val_s),
            ],
        ],
        colWidths=[page_w / 3, page_w / 3, page_w / 3],
    )
    signoff_table.setStyle(TableStyle([
        ("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("TOPPADDING", (0, 1), (-1, 1), 14),
        ("LEFTPADDING", (0, 0), (-1, -1), 2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 2),
    ]))
    elements.append(signoff_table)

    doc.build(elements, onFirstPage=draw_watermark, onLaterPages=draw_watermark)
    buffer.seek(0)
    return buffer.getvalue()


# --- 5. REQUEST MODELS ---
class CreateEmployeeRequest(BaseModel):
    emp_id: str
    name: str
    password: str
    designation: str = ""
    department: str = ""
    reporting_manager: str = ""
    date_of_joining: str = ""
    role: str = "employee"


class LoginRequest(BaseModel):
    emp_id: str
    password: str


class SaveReportRequest(BaseModel):
    report_type: str  # "daily" or "monthly"
    month: int
    year: int
    report_date: Optional[str] = None
    payload: dict


# --- 6. AUTH & STATUS ENDPOINTS ---
@app.post("/api/login")
def login(data: LoginRequest, response: Response):
    emp = get_employee_by_emp_id(data.emp_id.strip())
    if not emp or not hmac.compare_digest(emp["password_hash"], hash_pw(data.password)):
        raise HTTPException(status_code=401, detail="Invalid Employee ID or password")
    token = create_session_token(emp["id"])
    response.set_cookie(key="session", value=token, httponly=True, samesite="lax", secure=IS_PROD, max_age=86400 * 7)
    return {
        "id": emp["id"],
        "name": emp["name"],
        "designation": emp["designation"] or "",
        "department": emp["department"] or "",
        "dept_category": get_dept_category(emp["department"] or ""),
        "reporting_manager": emp["reporting_manager"] or "",
        "date_of_joining": emp["date_of_joining"] or "",
        "role": (emp["role"] or "employee").lower(),
    }


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session")
    return {"ok": True}


@app.get("/api/me")
def get_me(session: Optional[str] = Cookie(default=None)):
    return require_user(session)


@app.get("/api/status")
def get_status(session: Optional[str] = Cookie(default=None)):
    require_user(session)
    now = now_ist()
    unlocked, unlock_day, last_day, unlock_date = is_monthly_unlocked(now)
    date_range, working_days = get_working_days_count(now.year, now.month)
    return {
        "today": now.date().isoformat(),
        "month": now.month,
        "year": now.year,
        "month_name": calendar.month_name[now.month],
        "date_range": date_range,
        "working_days": working_days,
        "monthly_unlocked": unlocked,
        "unlock_day": unlock_day,
        "last_day": last_day,
        "unlock_date": unlock_date.isoformat(),
    }


# --- 7. EMPLOYEE REPORT ENDPOINTS ---
@app.get("/api/reports")
def my_reports(report_type: Optional[str] = None, session: Optional[str] = Cookie(default=None)):
    user = require_user(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            if report_type in ("daily", "monthly"):
                cur.execute(
                    """
                    SELECT id, emp_id, emp_name, designation, department, report_type,
                           report_date::text, month, year, payload_json, rows_json, footer_json,
                           ((payload_json IS NULL OR payload_json = '{}'::jsonb)
                            AND jsonb_array_length(COALESCE(rows_json, '[]'::jsonb)) > 0) AS is_legacy,
                           TO_CHAR(submitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') AS submitted_at
                    FROM reports
                    WHERE UPPER(emp_id) = UPPER(%s) AND report_type = %s
                    ORDER BY submitted_at DESC
                    """,
                    (user["id"], report_type),
                )
            else:
                cur.execute(
                    """
                    SELECT id, emp_id, emp_name, designation, department, report_type,
                           report_date::text, month, year, payload_json, rows_json, footer_json,
                           ((payload_json IS NULL OR payload_json = '{}'::jsonb)
                            AND jsonb_array_length(COALESCE(rows_json, '[]'::jsonb)) > 0) AS is_legacy,
                           TO_CHAR(submitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') AS submitted_at
                    FROM reports
                    WHERE UPPER(emp_id) = UPPER(%s)
                    ORDER BY submitted_at DESC
                    """,
                    (user["id"],),
                )
            return cur.fetchall()
    finally:
        if conn:
            conn.close()


@app.post("/api/reports")
def create_report(req: SaveReportRequest, session: Optional[str] = Cookie(default=None)):
    user = require_user(session)
    rtype = req.report_type.strip().lower()
    if rtype not in ("daily", "monthly"):
        raise HTTPException(status_code=400, detail="Invalid report_type")

    if rtype == "monthly" and user["role"] != "admin":
        unlocked, unlock_day, last_day, unlock_date = is_monthly_unlocked()
        if not unlocked:
            raise HTTPException(
                status_code=403,
                detail=f"Monthly report is locked until {unlock_date.strftime('%d %b %Y')} (last 3 days of the month).",
            )

    if rtype == "daily":
        rdate = now_ist().date().isoformat() if user["role"] != "admin" else (req.report_date or now_ist().date().isoformat())
    else:
        rdate = None

    # Enforce permanent Reporting Manager from DB
    payload_copy = dict(req.payload or {})
    emp_info = dict(payload_copy.get("employee_info") or {})
    emp_info["reporting_manager"] = user["reporting_manager"]
    payload_copy["employee_info"] = emp_info

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO reports (
                    emp_id, emp_name, designation, department, report_type,
                    report_date, month, year, payload_json, rows_json, footer_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, '[]'::jsonb, '{}'::jsonb)
                RETURNING id
                """,
                (
                    user["id"],
                    user["name"],
                    user["designation"],
                    user["department"],
                    rtype,
                    rdate,
                    req.month,
                    req.year,
                    json.dumps(payload_copy),
                ),
            )
            new_id = cur.fetchone()["id"]
            conn.commit()
            return {"ok": True, "id": new_id}
    finally:
        if conn:
            conn.close()


@app.put("/api/reports/{report_id}")
def update_report(report_id: int, req: SaveReportRequest, session: Optional[str] = Cookie(default=None)):
    user = require_user(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT emp_id, payload_json, rows_json FROM reports WHERE id = %s LIMIT 1", (report_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Report not found")
            if user["role"] != "admin" and existing["emp_id"].upper() != user["id"].upper():
                raise HTTPException(status_code=403, detail="Not authorized to edit this report")
            if is_legacy_record(existing):
                raise HTTPException(status_code=400, detail="Legacy reports are preserved read-only and cannot be modified")

            # Keep reporting_manager permanent
            existing_payload = existing["payload_json"] or {}
            if isinstance(existing_payload, str):
                existing_payload = json.loads(existing_payload)
            orig_mgr = (existing_payload.get("employee_info") or {}).get("reporting_manager", user["reporting_manager"])

            payload_copy = dict(req.payload or {})
            emp_info = dict(payload_copy.get("employee_info") or {})
            emp_info["reporting_manager"] = orig_mgr
            payload_copy["employee_info"] = emp_info

            cur.execute(
                """
                UPDATE reports
                SET payload_json = %s::jsonb, updated_at = NOW()
                WHERE id = %s
                """,
                (json.dumps(payload_copy), report_id),
            )
            conn.commit()
            return {"ok": True, "id": report_id}
    finally:
        if conn:
            conn.close()


@app.get("/api/reports/{report_id}/pdf")
def download_report_pdf(report_id: int, session: Optional[str] = Cookie(default=None)):
    user = require_user(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM reports WHERE id = %s LIMIT 1", (report_id,))
            rec = cur.fetchone()
    finally:
        if conn:
            conn.close()

    if not rec:
        raise HTTPException(status_code=404, detail="Report not found")
    if user["role"] != "admin" and rec["emp_id"].upper() != user["id"].upper():
        raise HTTPException(status_code=403, detail="Access denied")

    pdf_bytes = generate_legacy_pdf(rec) if is_legacy_record(rec) else generate_report_pdf(rec)
    suffix = str(rec.get("report_date") or f"{calendar.month_name[rec['month']]}_{rec['year']}")
    filename = f"Sarvagya_{rec['report_type'].title()}_Report_{rec['emp_id']}_{suffix}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- 8. ADMIN ENDPOINTS ---
@app.get("/api/admin/overview")
def admin_overview(session: Optional[str] = Cookie(default=None)):
    require_admin(session)
    now = now_ist()
    today_iso = now.date().isoformat()
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT emp_id AS id, name, designation, department, role,
                       COALESCE(reporting_manager, '') AS reporting_manager
                FROM employees
                WHERE LOWER(role) != 'admin'
                ORDER BY name ASC
                """
            )
            employees = cur.fetchall()

            cur.execute(
                "SELECT DISTINCT UPPER(emp_id) AS emp_id FROM reports WHERE report_type = 'daily' AND report_date = %s",
                (today_iso,),
            )
            daily_done = {r["emp_id"] for r in cur.fetchall()}

            cur.execute(
                "SELECT DISTINCT UPPER(emp_id) AS emp_id FROM reports WHERE report_type = 'monthly' AND month = %s AND year = %s",
                (now.month, now.year),
            )
            monthly_done = {r["emp_id"] for r in cur.fetchall()}

            emp_list = []
            for e in employees:
                eid_u = e["id"].upper()
                emp_list.append({
                    **e,
                    "daily_submitted_today": eid_u in daily_done,
                    "monthly_submitted_this_month": eid_u in monthly_done,
                })

            return {
                "today": today_iso,
                "month_label": f"{calendar.month_name[now.month]} {now.year}",
                "employees": emp_list,
                "daily_submitted": [e for e in emp_list if e["daily_submitted_today"]],
                "daily_pending": [e for e in emp_list if not e["daily_submitted_today"]],
                "monthly_submitted": [e for e in emp_list if e["monthly_submitted_this_month"]],
                "monthly_pending": [e for e in emp_list if not e["monthly_submitted_this_month"]],
            }
    finally:
        if conn:
            conn.close()


@app.post("/api/admin/employees")
def admin_create_employee(req: CreateEmployeeRequest, session: Optional[str] = Cookie(default=None)):
    require_admin(session)
    emp_id = req.emp_id.strip()
    name = req.name.strip()
    password = req.password

    if not emp_id or not name or not password:
        raise HTTPException(status_code=400, detail="Employee ID, Name, and Password are required")

    role = req.role.strip().lower()
    if role not in ("employee", "admin"):
        role = "employee"

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO employees (
                    emp_id, password_hash, name, designation, department,
                    reporting_manager, date_of_joining, role
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING emp_id AS id, name, designation, department, reporting_manager, date_of_joining, role
                """,
                (
                    emp_id,
                    hash_pw(password),
                    name,
                    req.designation.strip(),
                    req.department.strip(),
                    req.reporting_manager.strip(),
                    req.date_of_joining.strip(),
                    role,
                ),
            )
            created = cur.fetchone()
            conn.commit()
            return {"ok": True, "employee": created}
    except psycopg2.IntegrityError:
        if conn:
            conn.rollback()
        raise HTTPException(status_code=400, detail=f"Employee ID '{emp_id}' already exists")
    finally:
        if conn:
            conn.close()


@app.delete("/api/admin/employees/{emp_id}")
def admin_delete_employee(emp_id: str, session: Optional[str] = Cookie(default=None)):
    admin = require_admin(session)
    target_id = emp_id.strip()
    if target_id.upper() == admin["id"].upper():
        raise HTTPException(status_code=400, detail="You cannot delete your own admin account")

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("DELETE FROM employees WHERE UPPER(emp_id) = UPPER(%s)", (target_id,))
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Employee not found")
            conn.commit()
            return {"ok": True}
    finally:
        if conn:
            conn.close()


@app.get("/api/admin/employees/{emp_id}/reports")
def admin_employee_reports(emp_id: str, session: Optional[str] = Cookie(default=None)):
    require_admin(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, emp_id, emp_name, designation, department, report_type,
                       report_date::text, month, year, payload_json, rows_json, footer_json,
                       ((payload_json IS NULL OR payload_json = '{}'::jsonb)
                        AND jsonb_array_length(COALESCE(rows_json, '[]'::jsonb)) > 0) AS is_legacy,
                       TO_CHAR(submitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') AS submitted_at
                FROM reports
                WHERE UPPER(emp_id) = UPPER(%s)
                ORDER BY submitted_at DESC
                """,
                (emp_id.strip(),),
            )
            return cur.fetchall()
    finally:
        if conn:
            conn.close()


@app.delete("/api/admin/reports/{report_id}")
def admin_delete_report(report_id: int, session: Optional[str] = Cookie(default=None)):
    require_admin(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("DELETE FROM reports WHERE id = %s", (report_id,))
            conn.commit()
    finally:
        if conn:
            conn.close()
    return {"ok": True}


# --- 9. FRONTEND ---
HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sarvagya Institute — Work &amp; Performance Report</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-100 text-slate-800 min-h-screen">

<!-- LOGIN VIEW WITH LOGO BEHIND + PASSWORD EYE TOGGLE -->
<div id="login-view" class="relative min-h-screen flex items-center justify-center p-4 overflow-hidden bg-slate-900">
  <img src="/api/logo" alt="" class="pointer-events-none select-none absolute inset-0 m-auto max-h-[85vh] max-w-[85vw] object-contain opacity-20" />
  <div class="relative z-10 bg-white/95 backdrop-blur-sm w-full max-w-md rounded-xl shadow-2xl overflow-hidden border border-slate-200">
    <div class="bg-[#133c4c] text-white px-6 py-6 text-center">
      <p class="text-xs tracking-widest text-slate-300 uppercase">Sarvagya Institute</p>
      <h1 class="text-xl font-bold tracking-wide mt-1">EMPLOYEE PORTAL</h1>
      <p class="text-slate-300 text-sm mt-1">Daily &amp; Monthly Work Reporting System</p>
    </div>
    <form id="login-form" class="p-6 space-y-4">
      <div>
        <label class="block text-sm font-semibold mb-1">Employee ID</label>
        <input id="login-emp-id" type="text" required placeholder="e.g. EMP014"
               class="w-full border border-slate-300 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-[#133c4c]" />
      </div>
      <div>
        <label class="block text-sm font-semibold mb-1">Password</label>
        <div class="relative">
          <input id="login-password" type="password" required placeholder="Enter password"
                 class="w-full border border-slate-300 rounded-lg px-3 py-2 pr-10 focus:outline-none focus:ring-2 focus:ring-[#133c4c]" />
          <button type="button" id="toggle-pw-btn" aria-label="Toggle password visibility"
                  class="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 hover:text-slate-800">
            <svg id="eye-open" xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
              <path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
            </svg>
            <svg id="eye-closed" xmlns="http://www.w3.org/2000/svg" class="h-5 w-5 hidden" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21" />
            </svg>
          </button>
        </div>
      </div>
      <p id="login-error" class="text-red-600 text-sm hidden"></p>
      <button type="submit" class="w-full bg-[#133c4c] hover:bg-[#0f2f3c] text-white font-semibold py-2.5 rounded-lg transition">
        Login
      </button>
    </form>
  </div>
</div>

<!-- APP SHELL -->
<div id="app-view" class="hidden max-w-7xl mx-auto p-4 md:p-6">
  <div class="bg-white rounded-xl shadow-md overflow-hidden border border-slate-200">
    <!-- Top Bar with Logo on Left -->
    <div class="bg-[#133c4c] text-white px-6 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
      <div class="flex items-center gap-3">
        <img src="/api/logo" alt="Sarvagya Logo" class="h-11 w-11 rounded-lg object-contain bg-black p-1 border border-white/20 shrink-0" />
        <div>
          <p class="text-[11px] uppercase tracking-widest text-slate-300">Sarvagya Institute</p>
          <h1 class="text-xl font-bold leading-tight">Work &amp; Performance Reporting System</h1>
        </div>
      </div>
      <div class="flex items-center gap-2 flex-wrap">
        <span id="header-user" class="text-xs bg-white/10 px-3 py-1.5 rounded-lg"></span>
        <button id="home-btn" class="bg-white/15 hover:bg-white/25 text-sm px-3 py-1.5 rounded-lg">Dashboard</button>
        <button id="logout-btn" class="bg-red-500/80 hover:bg-red-600 text-sm px-3 py-1.5 rounded-lg">Logout</button>
      </div>
    </div>

    <!-- EMPLOYEE DASHBOARD -->
    <div id="emp-dashboard" class="hidden p-6 space-y-6">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <button id="open-daily-btn" class="text-left p-6 rounded-xl border-2 border-[#133c4c] bg-sky-50 hover:bg-sky-100 transition shadow-sm">
          <div class="text-xs font-bold text-[#133c4c] uppercase tracking-wider">Daily Reporting</div>
          <div class="text-2xl font-bold text-slate-900 mt-1">Daily Report</div>
          <p class="text-sm text-slate-600 mt-1">Submit or update your daily work log, tasks, pending work, and next-day plan.</p>
        </button>

        <button id="open-monthly-btn" class="text-left p-6 rounded-xl border-2 border-slate-300 bg-slate-50 hover:bg-slate-100 transition shadow-sm">
          <div class="flex items-center justify-between">
            <span class="text-xs font-bold text-slate-700 uppercase tracking-wider">Monthly Reporting</span>
            <span id="monthly-lock-badge" class="text-xs font-bold px-2.5 py-0.5 rounded-full"></span>
          </div>
          <div class="text-2xl font-bold text-slate-900 mt-1">Monthly Report</div>
          <p id="monthly-lock-desc" class="text-sm text-slate-600 mt-1"></p>
        </button>
      </div>

      <div>
        <h2 class="text-sm font-bold text-slate-900 border-b pb-2 mb-3">MY PREVIOUS REPORTS (View &amp; Edit — Admin Only Delete)</h2>
        <div class="overflow-x-auto border border-slate-300 rounded-lg">
          <table class="w-full text-sm border-collapse">
            <thead class="bg-[#2c4c63] text-white text-xs">
              <tr>
                <th class="p-2.5 text-left">Type</th>
                <th class="p-2.5 text-left">Period / Date</th>
                <th class="p-2.5 text-left">Submitted At</th>
                <th class="p-2.5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody id="emp-history-body" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
        <p id="emp-history-empty" class="text-center text-slate-500 text-sm py-4 hidden">No reports submitted yet.</p>
      </div>
    </div>

    <!-- REPORT FORM VIEW (DAILY OR MONTHLY) -->
    <div id="report-form-view" class="hidden p-6 space-y-6">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b pb-3">
        <div>
          <h2 id="form-main-title" class="text-lg font-bold text-[#133c4c]"></h2>
          <p id="form-mode-note" class="text-xs text-slate-500"></p>
        </div>
        <button id="back-to-dash-btn" class="text-sm bg-slate-200 hover:bg-slate-300 px-3 py-1.5 rounded-lg font-medium">
          ← Back to Dashboard
        </button>
      </div>

      <!-- 01 EMPLOYEE INFORMATION (Reporting Manager & Reporting Date are Permanent / Read-Only) -->
      <section class="space-y-2">
        <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">01. EMPLOYEE INFORMATION</h3>
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-sm bg-slate-50 p-4 rounded-lg border">
          <div><span class="block text-xs font-semibold text-slate-500">Employee Name</span><span id="fi-name" class="font-semibold"></span></div>
          <div><span class="block text-xs font-semibold text-slate-500">Employee ID</span><span id="fi-id" class="font-semibold"></span></div>
          <div><span class="block text-xs font-semibold text-slate-500">Designation</span><span id="fi-desig" class="font-semibold"></span></div>
          <div><span class="block text-xs font-semibold text-slate-500">Department</span><span id="fi-dept" class="font-semibold"></span></div>
          <div><span class="block text-xs font-semibold text-slate-500">Reporting Manager</span><span id="fi-manager" class="font-semibold block mt-1"></span></div>
          <div id="fi-date-wrap"><span class="block text-xs font-semibold text-slate-500">Reporting Date</span><span id="fi-date" class="font-semibold block mt-1"></span></div>
          <div id="fi-month-wrap" class="hidden"><span class="block text-xs font-semibold text-slate-500">Reporting Month</span><span id="fi-month-label" class="font-semibold block mt-1"></span></div>
          <div id="fi-doj-wrap" class="hidden"><span class="block text-xs font-semibold text-slate-500">Date of Joining</span><input id="fi-doj" type="text" class="w-full border rounded px-2 py-1 mt-0.5 text-sm bg-white" /></div>
          <div id="fi-wdays-wrap" class="hidden"><span class="block text-xs font-semibold text-slate-500">Working Days (6/wk) / Leave</span><div class="flex gap-2 mt-0.5"><input id="fi-wdays" type="text" class="w-20 border rounded px-2 py-1 text-sm bg-white" placeholder="Days" /><input id="fi-leave" type="text" class="w-20 border rounded px-2 py-1 text-sm bg-white" placeholder="Leave" /></div></div>
          <div id="fi-hours-wrap"><span class="block text-xs font-semibold text-slate-500">Working Hours</span><input id="fi-hours" type="text" placeholder="e.g. 9:30 AM - 6:30 PM" class="w-full border rounded px-2 py-1 mt-0.5 text-sm bg-white" /></div>
          <div id="fi-att-wrap"><span class="block text-xs font-semibold text-slate-500">Attendance / Leave Status</span><select id="fi-att" class="w-full border rounded px-2 py-1 mt-0.5 text-sm bg-white"><option>Present</option><option>Work From Home</option><option>Half Day</option><option>On Leave</option></select></div>
        </div>
      </section>

      <!-- 02 EXECUTIVE SUMMARY -->
      <section class="space-y-2">
        <h3 id="sec-02-title" class="text-sm font-bold text-[#133c4c] border-b pb-1">02. EXECUTIVE SUMMARY</h3>
        <div class="space-y-3 text-sm">
          <div>
            <label id="exec-summary-label" class="block font-semibold text-xs mb-1">Give a brief summary of your primary focus and overall work.</label>
            <textarea id="exec-summary" rows="4" class="w-full border rounded-lg p-2.5" placeholder="Write your answer here..."></textarea>
          </div>
          <div>
            <label id="exec-resp-label" class="block font-semibold text-xs mb-1">List your most important responsibilities:</label>
            <textarea id="exec-resp" rows="4" class="w-full border rounded-lg p-2.5" placeholder="1. &#10;2. &#10;3. "></textarea>
          </div>
        </div>
      </section>

      <!-- 03 PROJECT/TASK PERFORMANCE -->
      <section class="space-y-2">
        <div class="flex items-center justify-between border-b pb-1">
          <h3 class="text-sm font-bold text-[#133c4c]">03. PROJECT / TASK PERFORMANCE</h3>
          <button type="button" onclick="addProjectRow()" class="text-xs bg-[#2c4c63] text-white px-2.5 py-1 rounded">+ Add Row</button>
        </div>
        <div class="overflow-x-auto border rounded-lg">
          <table class="w-full text-xs border-collapse min-w-[800px]">
            <thead class="bg-[#2c4c63] text-white">
              <tr>
                <th class="p-2 text-left w-[20%]">Project / Task</th>
                <th class="p-2 text-left w-[22%]">Your Responsibility</th>
                <th class="p-2 text-left w-[30%]">Work Completed</th>
                <th class="p-2 text-center w-[14%]">Status</th>
                <th class="p-2 text-center w-[10%]">Completion %</th>
                <th class="p-2 w-[4%]"></th>
              </tr>
            </thead>
            <tbody id="proj-tbody"></tbody>
          </table>
        </div>
      </section>

      <!-- 04 MAJOR ACHIEVEMENTS (MONTHLY ONLY) -->
      <section id="sec-achievements" class="space-y-2">
        <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">04. MAJOR ACHIEVEMENTS</h3>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
          <div><label class="text-xs font-semibold">Achievement 1 (Accomplishment, Contribution &amp; Outcome)</label><textarea id="ach-1" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          <div><label class="text-xs font-semibold">Achievement 2</label><textarea id="ach-2" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          <div><label class="text-xs font-semibold">Achievement 3</label><textarea id="ach-3" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          <div><label class="text-xs font-semibold">Quantifiable Output (numbers/metrics)</label><textarea id="ach-qty" rows="2" class="w-full border rounded p-2 mt-1" placeholder="e.g., 4 modules, 7 bugs fixed, 3 designs"></textarea></div>
        </div>
      </section>

      <!-- DEPARTMENT-SPECIFIC PERFORMANCE -->
      <section class="space-y-2">
        <div class="flex items-center justify-between border-b pb-1">
          <h3 id="sec-05-title" class="text-sm font-bold text-[#133c4c]">05. DEPARTMENT-SPECIFIC PERFORMANCE</h3>
          <button type="button" onclick="addDeptRow()" class="text-xs bg-[#2c4c63] text-white px-2.5 py-1 rounded">+ Add Row</button>
        </div>
        <p id="dept-helper-text" class="text-xs text-slate-600"></p>
        <div class="overflow-x-auto border rounded-lg">
          <table class="w-full text-xs border-collapse min-w-[750px]">
            <thead id="dept-thead" class="bg-[#2c4c63] text-white"></thead>
            <tbody id="dept-tbody"></tbody>
          </table>
        </div>
      </section>

      <!-- PENDING WORK -->
      <section class="space-y-2">
        <div class="flex items-center justify-between border-b pb-1">
          <h3 id="sec-pending-title" class="text-sm font-bold text-[#133c4c]">06. PENDING WORK</h3>
          <button type="button" onclick="addPendingRow()" class="text-xs bg-[#2c4c63] text-white px-2.5 py-1 rounded">+ Add Row</button>
        </div>
        <div class="overflow-x-auto border rounded-lg">
          <table class="w-full text-xs border-collapse min-w-[800px]">
            <thead class="bg-[#2c4c63] text-white">
              <tr>
                <th class="p-2 text-left">Pending Task</th>
                <th class="p-2 text-left">Reason for Pending</th>
                <th class="p-2 text-left">Current Status</th>
                <th class="p-2 text-left">Support Required</th>
                <th class="p-2 text-left">Expected Completion</th>
                <th class="p-2 w-[4%]"></th>
              </tr>
            </thead>
            <tbody id="pending-tbody"></tbody>
          </table>
        </div>
      </section>

      <!-- MONTHLY-ONLY MIDDLE SECTIONS (REMOVED FROM DAILY) -->
      <div id="monthly-mid-sections" class="space-y-6">
        <section class="space-y-2">
          <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">07. CHALLENGES &amp; PROBLEMS</h3>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
            <div><label class="text-xs font-semibold">Technical</label><textarea id="ch-tech" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Resource / Team</label><textarea id="ch-team" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Client / Project</label><textarea id="ch-client" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Other</label><textarea id="ch-other" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div class="md:col-span-2"><label class="text-xs font-semibold">What solution did you take?</label><textarea id="ch-sol" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          </div>
        </section>

        <section class="space-y-2">
          <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">08. SUPPORT REQUIRED FROM MANAGEMENT</h3>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
            <div>
              <label class="text-xs font-semibold">Select Support Type</label>
              <select id="sup-type" class="w-full border rounded p-2 mt-1">
                <option>No</option><option>Hardware</option><option>Software</option><option>Additional Manpower</option>
                <option>Training</option><option>Budget</option><option>Inter-department Coordination</option>
                <option>Management Decision</option><option>Client Support</option><option>Other</option>
              </select>
            </div>
            <div><label class="text-xs font-semibold">Explain the requirement</label><textarea id="sup-exp" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">What impact will this support have?</label><textarea id="sup-imp" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          </div>
        </section>

        <section class="space-y-2">
          <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">09. PROCESS IMPROVEMENT</h3>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
            <div><label class="text-xs font-semibold">Did you identify any process that can be improved?</label><select id="pi-id" class="w-full border rounded p-2 mt-1"><option>No</option><option>Yes</option></select></div>
            <div><label class="text-xs font-semibold">Current Problem</label><input id="pi-prob" type="text" class="w-full border rounded p-2 mt-1" /></div>
            <div><label class="text-xs font-semibold">Suggested Improvement</label><textarea id="pi-sug" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Expected Benefit</label><textarea id="pi-ben" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          </div>
        </section>

        <section class="space-y-2">
          <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">10. LEARNING &amp; DEVELOPMENT</h3>
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
            <div><label class="text-xs font-semibold">New skills / knowledge learned</label><textarea id="ld-learned" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Skill to improve next</label><textarea id="ld-improve" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
            <div><label class="text-xs font-semibold">Do you require training?</label><select id="ld-req" class="w-full border rounded p-2 mt-1"><option>No</option><option>Yes</option></select></div>
            <div><label class="text-xs font-semibold">If yes, specify</label><input id="ld-spec" type="text" class="w-full border rounded p-2 mt-1" /></div>
          </div>
        </section>
      </div>

      <!-- ACTION PLAN -->
      <section class="space-y-2">
        <div class="flex items-center justify-between border-b pb-1">
          <h3 id="sec-11-title" class="text-sm font-bold text-[#133c4c]">11. ACTION PLAN</h3>
          <button type="button" onclick="addActionRow()" class="text-xs bg-[#2c4c63] text-white px-2.5 py-1 rounded">+ Add Row</button>
        </div>
        <div class="overflow-x-auto border rounded-lg">
          <table class="w-full text-xs border-collapse min-w-[700px]">
            <thead class="bg-[#2c4c63] text-white">
              <tr>
                <th class="p-2 text-left">Project / Task</th>
                <th class="p-2 text-left">Expected Deliverable</th>
                <th class="p-2 text-left">Target Date</th>
                <th class="p-2 text-center">Priority Level</th>
                <th class="p-2 w-[4%]"></th>
              </tr>
            </thead>
            <tbody id="action-tbody"></tbody>
          </table>
        </div>
      </section>

      <!-- EMPLOYEE SELF-REVIEW (MONTHLY ONLY — REMOVED FROM DAILY) -->
      <section id="sec-self-review" class="space-y-2">
        <h3 class="text-sm font-bold text-[#133c4c] border-b pb-1">12. EMPLOYEE SELF-REVIEW</h3>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
          <div><label class="text-xs font-semibold">What went well?</label><textarea id="sr-well" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          <div><label class="text-xs font-semibold">What could be better / improve next?</label><textarea id="sr-imp" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
          <div><label class="text-xs font-semibold">Additional responsibility ready to take</label><textarea id="sr-add" rows="2" class="w-full border rounded p-2 mt-1"></textarea></div>
        </div>
      </section>

      <div class="flex items-center justify-end gap-3 pt-3 border-t">
        <span id="save-msg" class="text-sm text-emerald-700 font-semibold hidden"></span>
        <button id="save-report-btn" class="bg-[#133c4c] hover:bg-[#0f2f3c] text-white font-semibold px-6 py-2.5 rounded-lg">
          Save Report
        </button>
        <button id="save-pdf-btn" class="bg-emerald-700 hover:bg-emerald-800 text-white font-semibold px-6 py-2.5 rounded-lg hidden">
          Download PDF
        </button>
      </div>
    </div>

    <!-- ADMIN DASHBOARD -->
    <div id="admin-dashboard" class="hidden p-6 space-y-6">
      <section class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div class="border border-sky-200 bg-sky-50 rounded-xl p-4 space-y-2">
          <h3 id="notif-daily-title" class="text-sm font-bold text-[#133c4c]">Daily Report Notifications (Today)</h3>
          <p class="text-xs"><span class="font-bold text-emerald-700">Submitted:</span> <span id="notif-daily-done" class="text-slate-700"></span></p>
          <p class="text-xs"><span class="font-bold text-red-700">Not Submitted:</span> <span id="notif-daily-miss" class="text-slate-700"></span></p>
        </div>
        <div class="border border-amber-200 bg-amber-50 rounded-xl p-4 space-y-2">
          <h3 id="notif-monthly-title" class="text-sm font-bold text-amber-900">Monthly Report Notifications</h3>
          <p class="text-xs"><span class="font-bold text-emerald-700">Submitted:</span> <span id="notif-monthly-done" class="text-slate-700"></span></p>
          <p class="text-xs"><span class="font-bold text-red-700">Not Submitted:</span> <span id="notif-monthly-miss" class="text-slate-700"></span></p>
        </div>
      </section>

      <section class="space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
          <h2 class="text-sm font-bold text-slate-900">ALL EMPLOYEES (Click an employee to view Daily &amp; Monthly logs)</h2>
          <button type="button" id="toggle-add-emp-btn" class="bg-emerald-700 hover:bg-emerald-800 text-white text-xs font-semibold px-3 py-1.5 rounded-lg">
            + Add New Employee
          </button>
        </div>

        <!-- ADD NEW EMPLOYEE FORM -->
        <form id="add-emp-form" class="hidden bg-slate-50 border border-slate-300 rounded-xl p-4 space-y-3 text-sm">
          <h3 class="text-xs font-bold text-[#133c4c] uppercase tracking-wide">Register New Employee</h3>
          <div class="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
            <div>
              <label class="block text-xs font-semibold mb-0.5">Employee ID *</label>
              <input id="ne-id" type="text" required placeholder="e.g. EMP025" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Full Name *</label>
              <input id="ne-name" type="text" required placeholder="Employee Name" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Password *</label>
              <input id="ne-pw" type="text" required placeholder="Temporary password" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Designation</label>
              <input id="ne-desig" type="text" placeholder="e.g. AI/ML Intern" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Department</label>
              <select id="ne-dept" class="w-full border rounded px-2.5 py-1.5 bg-white">
                <option value="Full Stack">Full Stack</option>
                <option value="AI/ML">AI/ML</option>
                <option value="Software Development">Software Development</option>
                <option value="XR & VR Development">XR &amp; VR Development</option>
                <option value="UI/UX Design">UI/UX Design</option>
              </select>
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Reporting Manager</label>
              <input id="ne-mgr" type="text" placeholder="e.g. Adnan Sir" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Date of Joining</label>
              <input id="ne-doj" type="date" class="w-full border rounded px-2.5 py-1.5 bg-white" />
            </div>
            <div>
              <label class="block text-xs font-semibold mb-0.5">Role</label>
              <select id="ne-role" class="w-full border rounded px-2.5 py-1.5 bg-white">
                <option value="employee">Employee</option>
                <option value="admin">Admin</option>
              </select>
            </div>
          </div>
          <p id="ne-msg" class="text-xs font-semibold hidden"></p>
          <div class="flex gap-2 justify-end">
            <button type="button" id="cancel-add-emp-btn" class="px-3 py-1.5 rounded-lg bg-slate-200 hover:bg-slate-300 text-xs font-semibold">Cancel</button>
            <button type="submit" class="px-4 py-1.5 rounded-lg bg-[#133c4c] hover:bg-[#0f2f3c] text-white text-xs font-semibold">Save Employee</button>
          </div>
        </form>

        <div id="admin-emp-grid" class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3"></div>
      </section>

      <section id="admin-log-section" class="hidden space-y-4 pt-2 border-t">
        <div class="flex items-center justify-between flex-wrap gap-2">
          <h2 id="admin-log-title" class="text-base font-bold text-[#133c4c]"></h2>
          <div class="flex items-center gap-2 text-xs flex-wrap">
            <button id="admin-filter-all" class="px-3 py-1 rounded bg-[#133c4c] text-white font-semibold">All</button>
            <button id="admin-filter-daily" class="px-3 py-1 rounded bg-slate-200 font-semibold">Daily</button>
            <button id="admin-filter-monthly" class="px-3 py-1 rounded bg-slate-200 font-semibold">Monthly</button>
            <button type="button" id="admin-del-emp-btn" class="ml-2 px-3 py-1 rounded bg-red-600 hover:bg-red-700 text-white font-semibold">
              Delete Employee Permanently
            </button>
          </div>
        </div>
        <div class="overflow-x-auto border border-slate-300 rounded-lg">
          <table class="w-full text-sm border-collapse">
            <thead class="bg-[#2c4c63] text-white text-xs">
              <tr>
                <th class="p-2.5 text-left">Type</th>
                <th class="p-2.5 text-left">Date / Month</th>
                <th class="p-2.5 text-left">Submitted At</th>
                <th class="p-2.5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody id="admin-log-body" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
        <p id="admin-log-empty" class="text-center text-slate-500 text-sm py-4 hidden">No reports found for this employee.</p>
      </section>
    </div>
  </div>
</div>

<!-- READ-ONLY LEGACY REPORT MODAL (PRESERVES OLD FORMAT UNTOUCHED) -->
<div id="legacy-modal" class="hidden fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
  <div class="bg-white rounded-xl shadow-2xl max-w-6xl w-full max-h-[85vh] overflow-hidden flex flex-col">
    <div class="bg-[#133c4c] text-white px-5 py-3 flex items-center justify-between">
      <h3 id="legacy-modal-title" class="font-bold text-base">Legacy Report (Read-Only)</h3>
      <div class="flex items-center gap-3">
        <a id="legacy-modal-pdf" href="#" class="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold px-3 py-1.5 rounded">Download PDF</a>
        <button onclick="document.getElementById('legacy-modal').classList.add('hidden')" class="text-white/80 hover:text-white text-2xl leading-none">&times;</button>
      </div>
    </div>
    <div id="legacy-modal-body" class="p-5 overflow-y-auto text-xs space-y-4"></div>
  </div>
</div>

<script>
let currentUser = null;
let appStatus = null;
let activeReportType = "daily";
let editingReportId = null;
let adminLogCache = [];
let adminLogFilter = "all";
let adminSelectedEmp = null;

const MONTHS = ["January","February","March","April","May","June","July","August","September","October","November","December"];

function esc(s) {
  return String(s || "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}

// Password eye toggle
document.getElementById("toggle-pw-btn").addEventListener("click", () => {
  const inp = document.getElementById("login-password");
  const isPw = inp.type === "password";
  inp.type = isPw ? "text" : "password";
  document.getElementById("eye-open").classList.toggle("hidden", isPw);
  document.getElementById("eye-closed").classList.toggle("hidden", !isPw);
});

function hideAllViews() {
  ["emp-dashboard", "report-form-view", "admin-dashboard"].forEach(id => document.getElementById(id).classList.add("hidden"));
}

async function initSession() {
  const res = await fetch("/api/me");
  if (!res.ok) return;
  currentUser = await res.json();
  appStatus = await (await fetch("/api/status")).json();
  openHome();
}

function openHome() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  document.getElementById("header-user").textContent = `${currentUser.name} (${currentUser.id})`;
  hideAllViews();
  if (currentUser.role === "admin") {
    document.getElementById("admin-dashboard").classList.remove("hidden");
    loadAdminOverview();
  } else {
    document.getElementById("emp-dashboard").classList.remove("hidden");
    renderEmployeeDashboard();
  }
}

document.getElementById("home-btn").onclick = openHome;
document.getElementById("back-to-dash-btn").onclick = openHome;
document.getElementById("logout-btn").onclick = async () => {
  await fetch("/api/logout", { method: "POST" });
  currentUser = null;
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
};

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      emp_id: document.getElementById("login-emp-id").value,
      password: document.getElementById("login-password").value,
    }),
  });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    errEl.textContent = d.detail || "Invalid Employee ID or password.";
    errEl.classList.remove("hidden");
    return;
  }
  currentUser = await res.json();
  appStatus = await (await fetch("/api/status")).json();
  openHome();
});

async function renderEmployeeDashboard() {
  const monthlyBtn = document.getElementById("open-monthly-btn");
  const badge = document.getElementById("monthly-lock-badge");
  const desc = document.getElementById("monthly-lock-desc");

  if (appStatus.monthly_unlocked || currentUser.role === "admin") {
    monthlyBtn.disabled = false;
    monthlyBtn.className = "text-left p-6 rounded-xl border-2 border-[#133c4c] bg-slate-50 hover:bg-slate-100 transition shadow-sm cursor-pointer";
    badge.textContent = "UNLOCKED";
    badge.className = "text-xs font-bold px-2.5 py-0.5 rounded-full bg-emerald-100 text-emerald-800";
    desc.textContent = `Open for ${appStatus.month_name} ${appStatus.year} (last 3 days of month).`;
  } else {
    monthlyBtn.disabled = true;
    monthlyBtn.className = "text-left p-6 rounded-xl border-2 border-slate-200 bg-slate-100 opacity-60 cursor-not-allowed";
    badge.textContent = "LOCKED";
    badge.className = "text-xs font-bold px-2.5 py-0.5 rounded-full bg-red-100 text-red-800";
    desc.textContent = `Locked until ${appStatus.unlock_date} (last 3 days of ${appStatus.month_name}).`;
  }

  const res = await fetch("/api/reports");
  const list = await res.json();
  const tbody = document.getElementById("emp-history-body");
  const empty = document.getElementById("emp-history-empty");
  tbody.innerHTML = "";
  if (!list.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");
  list.forEach(r => {
    const tr = document.createElement("tr");
    tr.className = "hover:bg-slate-50";
    const period = r.report_type === "monthly" ? `${MONTHS[r.month - 1]} ${r.year}` : (r.report_date || "");
    const oldTag = r.is_legacy ? `<span class="ml-1 px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px]">OLD</span>` : "";
    const viewBtn = r.is_legacy
      ? `<button class="text-amber-700 hover:underline font-semibold text-xs" onclick='viewLegacyReport(${JSON.stringify(r).replace(/'/g,"&#39;")})'>View (Old Format)</button>`
      : `<button class="text-[#133c4c] hover:underline font-semibold text-xs" onclick='editExistingReport(${JSON.stringify(r).replace(/'/g,"&#39;")})'>View / Edit</button>`;
    tr.innerHTML = `
      <td class="p-2.5 font-semibold uppercase text-xs">${esc(r.report_type)}${oldTag}</td>
      <td class="p-2.5">${esc(period)}</td>
      <td class="p-2.5 text-xs text-slate-500">${esc(r.submitted_at)}</td>
      <td class="p-2.5 text-center space-x-2">
        ${viewBtn}
        <a class="text-emerald-700 hover:underline font-semibold text-xs" href="/api/reports/${r.id}/pdf">PDF</a>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

document.getElementById("open-daily-btn").onclick = () => openReportForm("daily", null);
document.getElementById("open-monthly-btn").onclick = () => openReportForm("monthly", null);

function addProjectRow(d = {}) {
  const tr = document.createElement("tr");
  tr.className = "border-t";
  tr.innerHTML = `
    <td class="p-1"><textarea rows="2" class="p-name w-full border rounded p-1">${esc(d.project_name)}</textarea></td>
    <td class="p-1"><textarea rows="2" class="p-resp w-full border rounded p-1">${esc(d.responsibility)}</textarea></td>
    <td class="p-1"><textarea rows="2" class="p-done w-full border rounded p-1">${esc(d.work_completed)}</textarea></td>
    <td class="p-1"><select class="p-stat w-full border rounded p-1">
      <option ${d.status==="Completed"?"selected":""}>Completed</option>
      <option ${!d.status || d.status==="Ongoing"?"selected":""}>Ongoing</option>
      <option ${d.status==="Pending"?"selected":""}>Pending</option>
    </select></td>
    <td class="p-1"><input type="number" min="0" max="100" value="${esc(d.completion_pct ?? 0)}" class="p-pct w-full border rounded p-1 text-center"/></td>
    <td class="p-1 text-center"><button type="button" class="text-red-500 font-bold" onclick="this.closest('tr').remove()">&times;</button></td>
  `;
  document.getElementById("proj-tbody").appendChild(tr);
}

function setupDeptTable(deptCat, isMonthly) {
  const thead = document.getElementById("dept-thead");
  const title = document.getElementById("sec-05-title");
  const helper = document.getElementById("dept-helper-text");
  const num = isMonthly ? "05" : "04";
  if (deptCat === "xr_vr") {
    title.textContent = `${num}. DEPARTMENT-SPECIFIC PERFORMANCE — XR & VR DEVELOPMENT`;
    helper.textContent = "Include: 3D assets created/modified, Unity/Unreal development, Scenes/modules completed, Interactions implemented, Testing, Client/demo builds, Bugs/issues resolved.";
    thead.innerHTML = `<tr><th class="p-2 text-left">Project</th><th class="p-2 text-left">Asset / Feature / Module</th><th class="p-2 text-left">Work Completed</th><th class="p-2 text-center">Status</th><th class="p-2 text-center">Completion %</th><th class="p-2 w-[4%]"></th></tr>`;
  } else if (deptCat === "ui_ux") {
    title.textContent = `${num}. DEPARTMENT-SPECIFIC PERFORMANCE — UI/UX DESIGN`;
    helper.textContent = "Include: Wireframes, UI Mockups, Prototypes, Graphic Designs, Design Systems, Client / Brand UI Work.";
    thead.innerHTML = `<tr><th class="p-2 text-left">Activity</th><th class="p-2 text-center">Quantity</th><th class="p-2 text-center">Completed</th><th class="p-2 text-left">Result / Performance</th><th class="p-2 w-[4%]"></th></tr>`;
  } else {
    title.textContent = `${num}. DEPARTMENT-SPECIFIC PERFORMANCE — SOFTWARE DEVELOPMENT`;
    helper.textContent = "Include: Features/modules developed, Bugs/issues resolved, APIs developed/integrated, Database work, Deployments/releases, Testing completed, Documentation.";
    thead.innerHTML = `<tr><th class="p-2 text-left">Project</th><th class="p-2 text-left">Module / Feature</th><th class="p-2 text-left">Work Done</th><th class="p-2 text-center">Status</th><th class="p-2 text-center">Completion %</th><th class="p-2 w-[4%]"></th></tr>`;
  }
}

function addDeptRow(d = {}) {
  const cat = window._activeDeptCat || currentUser.dept_category;
  const tr = document.createElement("tr");
  tr.className = "border-t";
  if (cat === "ui_ux") {
    tr.innerHTML = `
      <td class="p-1"><input class="d-c1 w-full border rounded p-1" value="${esc(d.col1)}" placeholder="e.g. Wireframes / Prototypes" /></td>
      <td class="p-1"><input class="d-c2 w-full border rounded p-1 text-center" value="${esc(d.col2)}" /></td>
      <td class="p-1"><input class="d-c3 w-full border rounded p-1 text-center" value="${esc(d.col3)}" /></td>
      <td class="p-1"><textarea rows="2" class="d-c4 w-full border rounded p-1">${esc(d.col4)}</textarea></td>
      <td class="p-1 text-center"><button type="button" class="text-red-500 font-bold" onclick="this.closest('tr').remove()">&times;</button></td>
    `;
  } else {
    tr.innerHTML = `
      <td class="p-1"><input class="d-c1 w-full border rounded p-1" value="${esc(d.col1)}" /></td>
      <td class="p-1"><input class="d-c2 w-full border rounded p-1" value="${esc(d.col2)}" /></td>
      <td class="p-1"><textarea rows="2" class="d-c3 w-full border rounded p-1">${esc(d.col3)}</textarea></td>
      <td class="p-1"><select class="d-c4 w-full border rounded p-1"><option ${d.col4==="Completed"?"selected":""}>Completed</option><option ${!d.col4||d.col4==="Ongoing"?"selected":""}>Ongoing</option><option ${d.col4==="Pending"?"selected":""}>Pending</option></select></td>
      <td class="p-1"><input type="number" min="0" max="100" class="d-c5 w-full border rounded p-1 text-center" value="${esc(d.col5 ?? 0)}" /></td>
      <td class="p-1 text-center"><button type="button" class="text-red-500 font-bold" onclick="this.closest('tr').remove()">&times;</button></td>
    `;
  }
  document.getElementById("dept-tbody").appendChild(tr);
}

function addPendingRow(d = {}) {
  const tr = document.createElement("tr");
  tr.className = "border-t";
  tr.innerHTML = `
    <td class="p-1"><input class="pw-task w-full border rounded p-1" value="${esc(d.task)}" /></td>
    <td class="p-1"><input class="pw-reason w-full border rounded p-1" value="${esc(d.reason)}" /></td>
    <td class="p-1"><input class="pw-stat w-full border rounded p-1" value="${esc(d.status)}" /></td>
    <td class="p-1"><input class="pw-sup w-full border rounded p-1" value="${esc(d.support)}" /></td>
    <td class="p-1"><input type="date" class="pw-date w-full border rounded p-1" value="${esc(d.expected_date)}" /></td>
    <td class="p-1 text-center"><button type="button" class="text-red-500 font-bold" onclick="this.closest('tr').remove()">&times;</button></td>
  `;
  document.getElementById("pending-tbody").appendChild(tr);
}

function addActionRow(d = {}) {
  const tr = document.createElement("tr");
  tr.className = "border-t";
  tr.innerHTML = `
    <td class="p-1"><input class="ap-task w-full border rounded p-1" value="${esc(d.task)}" /></td>
    <td class="p-1"><input class="ap-del w-full border rounded p-1" value="${esc(d.deliverable)}" /></td>
    <td class="p-1"><input type="date" class="ap-date w-full border rounded p-1" value="${esc(d.target_date)}" /></td>
    <td class="p-1"><select class="ap-lvl w-full border rounded p-1"><option ${d.level==="High"?"selected":""}>High</option><option ${!d.level||d.level==="Medium"?"selected":""}>Medium</option><option ${d.level==="Low"?"selected":""}>Low</option></select></td>
    <td class="p-1 text-center"><button type="button" class="text-red-500 font-bold" onclick="this.closest('tr').remove()">&times;</button></td>
  `;
  document.getElementById("action-tbody").appendChild(tr);
}

function openReportForm(type, existingRec) {
  const isMonthly = type === "monthly";
  const locked = isMonthly && !existingRec && !appStatus.monthly_unlocked && currentUser.role !== "admin";
  if (locked) {
    alert(`Monthly Report is locked until ${appStatus.unlock_date} (last 3 days of ${appStatus.month_name}).`);
    return;
  }

  activeReportType = type;
  editingReportId = existingRec ? existingRec.id : null;
  hideAllViews();
  document.getElementById("report-form-view").classList.remove("hidden");
  document.getElementById("save-msg").classList.add("hidden");

  const saveBtn = document.getElementById("save-report-btn");
  const pdfBtn = document.getElementById("save-pdf-btn");
  saveBtn.disabled = false;
  saveBtn.className = "bg-[#133c4c] hover:bg-[#0f2f3c] text-white font-semibold px-6 py-2.5 rounded-lg";

  if (existingRec) {
    pdfBtn.classList.remove("hidden");
    pdfBtn.onclick = () => location.href = `/api/reports/${existingRec.id}/pdf`;
  } else {
    pdfBtn.classList.add("hidden");
  }

  document.getElementById("form-main-title").textContent = isMonthly ? "MONTHLY EMPLOYEE WORK & PERFORMANCE REPORT" : "DAILY EMPLOYEE WORK & PERFORMANCE REPORT";
  document.getElementById("form-mode-note").textContent = existingRec ? `Editing existing ${type} report (#${existingRec.id})` : `Creating new ${type} report`;

  const dept = existingRec ? existingRec.department : currentUser.department;
  const dLower = (dept || "").toLowerCase();
  window._activeDeptCat = (dLower.includes("xr") || dLower.includes("vr")) ? "xr_vr" : (dLower.includes("ui") || dLower.includes("ux") || dLower.includes("design")) ? "ui_ux" : "software";
  setupDeptTable(window._activeDeptCat, isMonthly);

  // Toggle Daily vs Monthly fields & sections
  document.getElementById("fi-date-wrap").classList.toggle("hidden", isMonthly);
  document.getElementById("fi-hours-wrap").classList.toggle("hidden", isMonthly);
  document.getElementById("fi-att-wrap").classList.toggle("hidden", isMonthly);
  document.getElementById("fi-month-wrap").classList.toggle("hidden", !isMonthly);
  document.getElementById("fi-doj-wrap").classList.toggle("hidden", !isMonthly);
  document.getElementById("fi-wdays-wrap").classList.toggle("hidden", !isMonthly);

  // Hide these sections completely in Daily Report
  document.getElementById("sec-achievements").classList.toggle("hidden", !isMonthly);
  document.getElementById("monthly-mid-sections").classList.toggle("hidden", !isMonthly);
  document.getElementById("sec-self-review").classList.toggle("hidden", !isMonthly);

  document.getElementById("sec-02-title").textContent = isMonthly ? "02. MONTHLY EXECUTIVE SUMMARY" : "02. DAILY EXECUTIVE SUMMARY";
  document.getElementById("sec-pending-title").textContent = isMonthly ? "06. PENDING WORK" : "05. PENDING WORK";
  document.getElementById("sec-11-title").textContent = isMonthly ? "11. NEXT MONTH ACTION PLAN" : "06. NEXT WORKING DAY ACTION PLAN";
  document.getElementById("exec-resp-label").textContent = isMonthly ? "List your 3-5 most important responsibilities this month:" : "List your 3 most important responsibilities today:";

  const p = existingRec ? (existingRec.payload_json || {}) : {};
  const info = p.employee_info || {};
  document.getElementById("fi-name").textContent = existingRec ? existingRec.emp_name : currentUser.name;
  document.getElementById("fi-id").textContent = existingRec ? existingRec.emp_id : currentUser.id;
  document.getElementById("fi-desig").textContent = existingRec ? existingRec.designation : currentUser.designation;
  document.getElementById("fi-dept").textContent = dept;
  document.getElementById("fi-manager").textContent = (info.reporting_manager || currentUser.reporting_manager || "—");
  document.getElementById("fi-date").textContent = (existingRec && existingRec.report_date) ? existingRec.report_date : appStatus.today;
  document.getElementById("fi-month-label").textContent = existingRec ? `${MONTHS[existingRec.month - 1]} ${existingRec.year}` : `${appStatus.month_name} ${appStatus.year}`;
  document.getElementById("fi-doj").value = info.date_of_joining ?? currentUser.date_of_joining ?? "";
  document.getElementById("fi-wdays").value = info.working_days ?? appStatus.working_days;
  document.getElementById("fi-leave").value = info.leave_days ?? "0";
  document.getElementById("fi-hours").value = info.working_hours ?? "";
  document.getElementById("fi-att").value = info.attendance_status ?? "Present";

  const ex = p.executive_summary || {};
  document.getElementById("exec-summary").value = ex.summary || "";
  document.getElementById("exec-resp").value = ex.responsibilities || "";

  document.getElementById("proj-tbody").innerHTML = "";
  (p.projects && p.projects.length ? p.projects : [{}]).forEach(addProjectRow);

  const ach = p.achievements || {};
  document.getElementById("ach-1").value = ach.a1 || "";
  document.getElementById("ach-2").value = ach.a2 || "";
  document.getElementById("ach-3").value = ach.a3 || "";
  document.getElementById("ach-qty").value = ach.quantifiable_output || "";

  document.getElementById("dept-tbody").innerHTML = "";
  (p.dept_performance && p.dept_performance.length ? p.dept_performance : [{}]).forEach(addDeptRow);

  document.getElementById("pending-tbody").innerHTML = "";
  (p.pending_work && p.pending_work.length ? p.pending_work : [{}]).forEach(addPendingRow);

  const ch = p.challenges || {};
  document.getElementById("ch-tech").value = ch.technical || "";
  document.getElementById("ch-team").value = ch.resource_team || "";
  document.getElementById("ch-client").value = ch.client_project || "";
  document.getElementById("ch-other").value = ch.other || "";
  document.getElementById("ch-sol").value = ch.solution || "";

  const sup = p.support_required || {};
  document.getElementById("sup-type").value = sup.type || "No";
  document.getElementById("sup-exp").value = sup.explanation || "";
  document.getElementById("sup-imp").value = sup.impact || "";

  const pi = p.process_improvement || {};
  document.getElementById("pi-id").value = pi.identified || "No";
  document.getElementById("pi-prob").value = pi.current_problem || "";
  document.getElementById("pi-sug").value = pi.suggestion || "";
  document.getElementById("pi-ben").value = pi.benefit || "";

  const ld = p.learning || {};
  document.getElementById("ld-learned").value = ld.learned || "";
  document.getElementById("ld-improve").value = ld.improve_next || "";
  document.getElementById("ld-req").value = ld.training_required || "No";
  document.getElementById("ld-spec").value = ld.training_details || "";

  document.getElementById("action-tbody").innerHTML = "";
  (p.action_plan && p.action_plan.length ? p.action_plan : [{}]).forEach(addActionRow);

  const sr = p.self_review || {};
  document.getElementById("sr-well").value = sr.went_well || "";
  document.getElementById("sr-imp").value = sr.could_improve || "";
  document.getElementById("sr-add").value = sr.additional_responsibility || "";
}

function editExistingReport(rec) {
  openReportForm(rec.report_type, rec);
}

function viewLegacyReport(rec) {
  document.getElementById("legacy-modal-title").textContent =
    `${rec.emp_name} (${rec.emp_id}) — ${MONTHS[rec.month - 1]} ${rec.year} (Legacy Format • Read-Only)`;
  document.getElementById("legacy-modal-pdf").href = `/api/reports/${rec.id}/pdf`;

  const rows = rec.rows_json || [];
  const f = rec.footer_json || {};
  const rowsHtml = rows.map(r => `
    <tr class="border-t border-slate-200 align-top">
      <td class="p-2 font-semibold">${esc(r.project_name)}</td>
      <td class="p-2">${esc(r.working_dates)}</td>
      <td class="p-2 whitespace-pre-line">${esc(r.target)}</td>
      <td class="p-2 whitespace-pre-line">${esc(r.actual_done)}</td>
      <td class="p-2 text-center font-bold">${esc(r.progress ?? 0)}%</td>
      <td class="p-2 text-center font-semibold">${esc(r.status || "AUTO")}</td>
      <td class="p-2 whitespace-pre-line">${esc(r.reason_for_pending)}</td>
      <td class="p-2 whitespace-pre-line">${esc(r.blockers)}</td>
    </tr>
  `).join("");

  document.getElementById("legacy-modal-body").innerHTML = `
    <div class="overflow-x-auto border border-slate-300 rounded">
      <table class="w-full border-collapse min-w-[900px]">
        <thead class="bg-[#2c4c63] text-white">
          <tr>
            <th class="p-2 text-left">Project Name</th>
            <th class="p-2 text-left">Working Dates</th>
            <th class="p-2 text-left">Target</th>
            <th class="p-2 text-left">Actual Done</th>
            <th class="p-2 text-center">Progress</th>
            <th class="p-2 text-center">Status</th>
            <th class="p-2 text-left">Reason for Pending</th>
            <th class="p-2 text-left">Blockers / Issues</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
    <div class="grid grid-cols-2 md:grid-cols-3 gap-3 pt-2 border-t border-slate-200 text-xs">
      <div><b>Prepared By:</b> ${esc(f.prepared_by || "—")}</div>
      <div><b>Reviewed By:</b> ${esc(f.reviewed_by || "—")}</div>
      <div><b>Date of Review:</b> ${esc(f.date_of_review || "—")}</div>
      <div><b>Signature:</b> ${esc(f.signature || "—")}</div>
      <div><b>Approval:</b> ${esc(f.approval || "—")}</div>
    </div>
  `;
  document.getElementById("legacy-modal").classList.remove("hidden");
}

function collectPayload() {
  const cat = window._activeDeptCat || currentUser.dept_category;
  const isMonthly = activeReportType === "monthly";
  const data = {
    employee_info: {
      reporting_manager: document.getElementById("fi-manager").textContent,
      date_of_joining: document.getElementById("fi-doj").value,
      working_days: document.getElementById("fi-wdays").value,
      leave_days: document.getElementById("fi-leave").value,
      working_hours: document.getElementById("fi-hours").value,
      attendance_status: document.getElementById("fi-att").value,
    },
    executive_summary: {
      summary: document.getElementById("exec-summary").value,
      responsibilities: document.getElementById("exec-resp").value,
    },
    projects: [...document.querySelectorAll("#proj-tbody tr")].map(tr => ({
      project_name: tr.querySelector(".p-name").value,
      responsibility: tr.querySelector(".p-resp").value,
      work_completed: tr.querySelector(".p-done").value,
      status: tr.querySelector(".p-stat").value,
      completion_pct: tr.querySelector(".p-pct").value,
    })),
    dept_performance: [...document.querySelectorAll("#dept-tbody tr")].map(tr => ({
      col1: tr.querySelector(".d-c1").value,
      col2: tr.querySelector(".d-c2").value,
      col3: tr.querySelector(".d-c3").value,
      col4: tr.querySelector(".d-c4").value,
      col5: cat === "ui_ux" ? "" : (tr.querySelector(".d-c5")?.value || ""),
    })),
    pending_work: [...document.querySelectorAll("#pending-tbody tr")].map(tr => ({
      task: tr.querySelector(".pw-task").value,
      reason: tr.querySelector(".pw-reason").value,
      status: tr.querySelector(".pw-stat").value,
      support: tr.querySelector(".pw-sup").value,
      expected_date: tr.querySelector(".pw-date").value,
    })),
    action_plan: [...document.querySelectorAll("#action-tbody tr")].map(tr => ({
      task: tr.querySelector(".ap-task").value,
      deliverable: tr.querySelector(".ap-del").value,
      target_date: tr.querySelector(".ap-date").value,
      level: tr.querySelector(".ap-lvl").value,
    })),
  };

  if (isMonthly) {
    data.achievements = {
      a1: document.getElementById("ach-1").value,
      a2: document.getElementById("ach-2").value,
      a3: document.getElementById("ach-3").value,
      quantifiable_output: document.getElementById("ach-qty").value,
    };
    data.challenges = {
      technical: document.getElementById("ch-tech").value,
      resource_team: document.getElementById("ch-team").value,
      client_project: document.getElementById("ch-client").value,
      other: document.getElementById("ch-other").value,
      solution: document.getElementById("ch-sol").value,
    };
    data.support_required = {
      type: document.getElementById("sup-type").value,
      explanation: document.getElementById("sup-exp").value,
      impact: document.getElementById("sup-imp").value,
    };
    data.process_improvement = {
      identified: document.getElementById("pi-id").value,
      current_problem: document.getElementById("pi-prob").value,
      suggestion: document.getElementById("pi-sug").value,
      benefit: document.getElementById("pi-ben").value,
    };
    data.learning = {
      learned: document.getElementById("ld-learned").value,
      improve_next: document.getElementById("ld-improve").value,
      training_required: document.getElementById("ld-req").value,
      training_details: document.getElementById("ld-spec").value,
    };
    data.self_review = {
      went_well: document.getElementById("sr-well").value,
      could_improve: document.getElementById("sr-imp").value,
      additional_responsibility: document.getElementById("sr-add").value,
    };
  }
  return data;
}

document.getElementById("save-report-btn").onclick = async () => {
  const msg = document.getElementById("save-msg");
  const body = {
    report_type: activeReportType,
    month: appStatus.month,
    year: appStatus.year,
    report_date: document.getElementById("fi-date").textContent.trim(),
    payload: collectPayload(),
  };
  const url = editingReportId ? `/api/reports/${editingReportId}` : "/api/reports";
  const method = editingReportId ? "PUT" : "POST";
  const res = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    alert(data.detail || "Could not save report.");
    return;
  }
  editingReportId = data.id;
  msg.textContent = "Saved successfully!";
  msg.classList.remove("hidden");
  const pdfBtn = document.getElementById("save-pdf-btn");
  pdfBtn.classList.remove("hidden");
  pdfBtn.onclick = () => location.href = `/api/reports/${editingReportId}/pdf`;
};

async function loadAdminOverview() {
  const res = await fetch("/api/admin/overview");
  const data = await res.json();
  document.getElementById("notif-daily-title").textContent = `Daily Report Notifications (${data.today})`;
  document.getElementById("notif-monthly-title").textContent = `Monthly Report Notifications (${data.month_label})`;
  document.getElementById("notif-daily-done").textContent = data.daily_submitted.map(e => `${e.name} (${e.id})`).join(", ") || "None yet";
  document.getElementById("notif-daily-miss").textContent = data.daily_pending.map(e => `${e.name} (${e.id})`).join(", ") || "All submitted!";
  document.getElementById("notif-monthly-done").textContent = data.monthly_submitted.map(e => `${e.name} (${e.id})`).join(", ") || "None yet";
  document.getElementById("notif-monthly-miss").textContent = data.monthly_pending.map(e => `${e.name} (${e.id})`).join(", ") || "All submitted!";

  const grid = document.getElementById("admin-emp-grid");
  grid.innerHTML = "";
  data.employees.forEach(emp => {
    const btn = document.createElement("button");
    btn.className = "text-left p-3.5 rounded-xl border border-slate-300 bg-white hover:bg-sky-50 hover:border-[#133c4c] transition shadow-sm";
    btn.innerHTML = `
      <div class="font-bold text-sm text-slate-900">${esc(emp.name)}</div>
      <div class="text-xs text-slate-500">${esc(emp.id)} • ${esc(emp.department)}</div>
      <div class="flex gap-1.5 mt-2 text-[10px] font-bold">
        <span class="px-2 py-0.5 rounded-full ${emp.daily_submitted_today ? 'bg-emerald-100 text-emerald-800' : 'bg-red-100 text-red-800'}">D: ${emp.daily_submitted_today ? '✓' : 'Pending'}</span>
        <span class="px-2 py-0.5 rounded-full ${emp.monthly_submitted_this_month ? 'bg-emerald-100 text-emerald-800' : 'bg-red-100 text-red-800'}">M: ${emp.monthly_submitted_this_month ? '✓' : 'Pending'}</span>
      </div>
    `;
    btn.onclick = () => selectAdminEmployee(emp);
    grid.appendChild(btn);
  });
}

async function selectAdminEmployee(emp) {
  adminSelectedEmp = emp;
  document.getElementById("admin-log-section").classList.remove("hidden");
  document.getElementById("admin-log-title").textContent = `${emp.name} (${emp.id}) — Report Logs`;
  const res = await fetch(`/api/admin/employees/${encodeURIComponent(emp.id)}/reports`);
  adminLogCache = await res.json();
  renderAdminLogTable();
}

function renderAdminLogTable() {
  const rows = adminLogFilter === "all" ? adminLogCache : adminLogCache.filter(r => r.report_type === adminLogFilter);
  const tbody = document.getElementById("admin-log-body");
  const empty = document.getElementById("admin-log-empty");
  tbody.innerHTML = "";
  if (!rows.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");
  rows.forEach(r => {
    const tr = document.createElement("tr");
    tr.className = "hover:bg-slate-50";
    const period = r.report_type === "monthly" ? `${MONTHS[r.month - 1]} ${r.year}` : (r.report_date || "");
    const oldTag = r.is_legacy ? `<span class="ml-1 px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 text-[10px]">OLD</span>` : "";
    const viewBtn = r.is_legacy
      ? `<button class="text-amber-700 hover:underline font-semibold text-xs" onclick='viewLegacyReport(${JSON.stringify(r).replace(/'/g,"&#39;")})'>View (Old Format)</button>`
      : `<button class="text-[#133c4c] hover:underline font-semibold text-xs" onclick='editExistingReport(${JSON.stringify(r).replace(/'/g,"&#39;")})'>View / Edit</button>`;
    tr.innerHTML = `
      <td class="p-2.5 font-semibold uppercase text-xs">${esc(r.report_type)}${oldTag}</td>
      <td class="p-2.5">${esc(period)}</td>
      <td class="p-2.5 text-xs text-slate-500">${esc(r.submitted_at)}</td>
      <td class="p-2.5 text-center space-x-3">
        ${viewBtn}
        <a class="text-emerald-700 hover:underline font-semibold text-xs" href="/api/reports/${r.id}/pdf">PDF</a>
        <button class="text-red-600 hover:underline font-semibold text-xs" onclick="adminDeleteReport(${r.id})">Delete</button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

async function adminDeleteReport(id) {
  if (!confirm("Delete this report permanently?")) return;
  await fetch(`/api/admin/reports/${id}`, { method: "DELETE" });
  adminLogCache = adminLogCache.filter(r => r.id !== id);
  renderAdminLogTable();
  loadAdminOverview();
}

// Toggle Add New Employee form
document.getElementById("toggle-add-emp-btn").onclick = () => {
  document.getElementById("add-emp-form").classList.toggle("hidden");
  document.getElementById("ne-msg").classList.add("hidden");
};
document.getElementById("cancel-add-emp-btn").onclick = () => {
  document.getElementById("add-emp-form").classList.add("hidden");
};

// Submit Add New Employee form
document.getElementById("add-emp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("ne-msg");
  msg.classList.add("hidden");

  const payload = {
    emp_id: document.getElementById("ne-id").value,
    name: document.getElementById("ne-name").value,
    password: document.getElementById("ne-pw").value,
    designation: document.getElementById("ne-desig").value,
    department: document.getElementById("ne-dept").value,
    reporting_manager: document.getElementById("ne-mgr").value,
    date_of_joining: document.getElementById("ne-doj").value,
    role: document.getElementById("ne-role").value,
  };

  const res = await fetch("/api/admin/employees", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    msg.textContent = data.detail || "Could not add employee.";
    msg.className = "text-xs font-semibold text-red-600";
    msg.classList.remove("hidden");
    return;
  }

  document.getElementById("add-emp-form").reset();
  msg.textContent = `Employee ${data.employee.name} (${data.employee.id}) added successfully!`;
  msg.className = "text-xs font-semibold text-emerald-700";
  msg.classList.remove("hidden");
  loadAdminOverview();
});

// Delete selected employee permanently
document.getElementById("admin-del-emp-btn").onclick = async () => {
  if (!adminSelectedEmp) return;
  const ok = confirm(
    `Permanently delete ${adminSelectedEmp.name} (${adminSelectedEmp.id})?\n\nThis will also delete all of their submitted daily and monthly reports.`
  );
  if (!ok) return;

  const res = await fetch(`/api/admin/employees/${encodeURIComponent(adminSelectedEmp.id)}`, {
    method: "DELETE",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    alert(data.detail || "Could not delete employee.");
    return;
  }

  adminSelectedEmp = null;
  document.getElementById("admin-log-section").classList.add("hidden");
  loadAdminOverview();
};

["all", "daily", "monthly"].forEach(f => {
  document.getElementById(`admin-filter-${f}`).onclick = () => {
    adminLogFilter = f;
    ["all", "daily", "monthly"].forEach(k => {
      document.getElementById(`admin-filter-${k}`).className = k === f ? "px-3 py-1 rounded bg-[#133c4c] text-white font-semibold" : "px-3 py-1 rounded bg-slate-200 font-semibold";
    });
    renderAdminLogTable();
  };
});

initSession();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE