import calendar
import datetime
import hashlib
import hmac
import io
import json
import os
import re
from typing import Optional
from xml.sax.saxutils import escape as xml_escape

import psycopg2
from dotenv import load_dotenv
from fastapi import Cookie, FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from psycopg2.extras import RealDictCursor
from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Flowable,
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


def hash_pw(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


# --- 1. NEON POSTGRESQL HELPERS ---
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
                SELECT emp_id AS id, password_hash, name, designation, department, role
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


# --- 2. STATELESS SIGNED SESSION HELPERS ---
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
        "role": (emp["role"] or "employee").lower(),
    }


def require_admin(session: Optional[str]) -> dict:
    user = verify_session_token(session)
    if not user:
        raise HTTPException(status_code=401, detail="Not logged in")
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# --- 3. REPORT & PDF HELPERS ---
STATUS_STYLES = {
    "COMPLETED": ("#15803d", "#dcfce7"),
    "ON TRACK": ("#166534", "#d1fae5"),
    "DELAYED": ("#b45309", "#fef3c7"),
    "AT RISK": ("#b91c1c", "#fee2e2"),
    "ON HOLD": ("#475569", "#e2e8f0"),
}


def get_working_days_info(year: int, month: int) -> tuple[str, int]:
    last_day = calendar.monthrange(year, month)[1]
    start_date = datetime.date(year, month, 1)
    end_date = datetime.date(year, month, last_day)
    working_days = sum(
        1
        for day in range(1, last_day + 1)
        if datetime.date(year, month, day).weekday() < 5
    )
    date_range = f"{start_date.strftime('%d %b')} - {end_date.strftime('%d %b %Y')}"
    return date_range, working_days


def calculate_status(progress: float) -> tuple[str, str, str]:
    if progress >= 100:
        return "COMPLETED", *STATUS_STYLES["COMPLETED"]
    elif progress >= 70:
        return "ON TRACK", *STATUS_STYLES["ON TRACK"]
    elif progress >= 40:
        return "DELAYED", *STATUS_STYLES["DELAYED"]
    return "AT RISK", *STATUS_STYLES["AT RISK"]


def resolve_status(progress: float, manual_status: str = "AUTO") -> tuple[str, str, str]:
    choice = (manual_status or "").strip().upper()
    if choice and choice != "AUTO" and choice in STATUS_STYLES:
        return choice, *STATUS_STYLES[choice]
    return calculate_status(progress)


def format_cell_text(text: str, as_bullets: bool = True) -> str:
    raw = (text or "").strip()
    if not raw:
        return ""
    if not as_bullets:
        return xml_escape(raw).replace("\n", "<br/>")
    parts = [p.strip() for p in re.split(r"[\n;]+", raw) if p.strip()]
    cleaned = []
    for p in parts:
        p = re.sub(r"^[•\-\*]\s*", "", p).strip()
        if p:
            cleaned.append(f"&bull;&nbsp;{xml_escape(p)}")
    return "<br/>".join(cleaned)


class ProgressBar(Flowable):
    def __init__(self, progress: float, width: float = 52, height: float = 7):
        super().__init__()
        self.progress = max(0.0, min(100.0, float(progress)))
        self.width = width
        self.height = height

    def draw(self):
        self.canv.setFillColor(colors.HexColor("#e2e8f0"))
        self.canv.roundRect(0, 0, self.width, self.height, 3, stroke=0, fill=1)
        if self.progress >= 100:
            bar_color = "#10b981"
        elif self.progress >= 70:
            bar_color = "#0284c7"
        elif self.progress >= 40:
            bar_color = "#f59e0b"
        else:
            bar_color = "#ef4444"
        fill_w = (self.progress / 100.0) * self.width
        if fill_w > 0:
            self.canv.setFillColor(colors.HexColor(bar_color))
            self.canv.roundRect(0, 0, fill_w, self.height, 3, stroke=0, fill=1)


def generate_pdf_bytes(emp, month_label, date_range, working_days, rows, footer, as_bullets=True) -> bytes:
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

    title_style = ParagraphStyle("Title", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.white, alignment=1)
    subtitle_style = ParagraphStyle("Subtitle", parent=styles["Normal"], fontName="Helvetica", fontSize=10, leading=13, textColor=colors.HexColor("#cbd5e1"), alignment=1)
    sec_style = ParagraphStyle("Section", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=colors.HexColor("#0f172a"), spaceAfter=4)
    th_style = ParagraphStyle("TH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=7.5, leading=9.5, textColor=colors.white, alignment=1)
    cell_style = ParagraphStyle("Cell", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=10.5, textColor=colors.HexColor("#1e293b"))
    cell_bold = ParagraphStyle("CellBold", parent=cell_style, fontName="Helvetica-Bold")
    cell_center = ParagraphStyle("CellCenter", parent=cell_bold, alignment=1)
    label_style = ParagraphStyle("Label", parent=cell_bold, fontSize=8.5)
    val_style = ParagraphStyle("Val", parent=cell_style, fontSize=8.5)

    elements = []

    banner = Table(
        [
            [Paragraph("MONTHLY EMPLOYEE PERFORMANCE REPORT", title_style)],
            [Paragraph("Project-Wise Progress &amp; Status Tracker", subtitle_style)],
        ],
        colWidths=[page_w],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#133c4c")),
                ("TOPPADDING", (0, 0), (-1, 0), 12),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                ("TOPPADDING", (0, 1), (-1, 1), 0),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    elements.append(banner)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("EMPLOYEE INFORMATION", sec_style))
    info_table = Table(
        [
            [Paragraph("Employee Name:", label_style), Paragraph(xml_escape(emp["name"]), val_style), Paragraph("Employee ID:", label_style), Paragraph(xml_escape(emp["id"]), val_style)],
            [Paragraph("Designation:", label_style), Paragraph(xml_escape(emp["designation"]), val_style), Paragraph("Department:", label_style), Paragraph(xml_escape(emp["department"]), val_style)],
            [Paragraph("Reporting Month:", label_style), Paragraph(xml_escape(month_label), val_style), Paragraph("Working Dates / Days:", label_style), Paragraph(xml_escape(f"{date_range} ({working_days} Working Days)"), val_style)],
        ],
        colWidths=[page_w * 0.16, page_w * 0.34, page_w * 0.18, page_w * 0.32],
    )
    info_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f8fafc")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(info_table)
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("PROJECT-WISE PROGRESS &amp; PERFORMANCE TRACKER", sec_style))
    col_widths = [page_w * 0.12, page_w * 0.11, page_w * 0.16, page_w * 0.15, page_w * 0.09, page_w * 0.09, page_w * 0.14, page_w * 0.14]
    table_data = [[
        Paragraph("PROJECT NAME", th_style),
        Paragraph("WORKING DATES", th_style),
        Paragraph("TARGET<br/>(KITNA KARNA THA)", th_style),
        Paragraph("ACTUAL DONE<br/>(KITNA KIYA)", th_style),
        Paragraph("PROGRESS", th_style),
        Paragraph("STATUS", th_style),
        Paragraph("REASON FOR PENDING<br/>(KYU BACHA)", th_style),
        Paragraph("BLOCKERS / ISSUES<br/>(KAHA PROBLEM HAI)", th_style),
    ]]

    for r in rows:
        progress = max(0.0, min(100.0, float(r.get("progress", 0) or 0)))
        status_label, status_color, status_bg = resolve_status(progress, r.get("status", "AUTO"))
        pct_text = f"{int(progress) if progress.is_integer() else round(progress, 1)}%"

        prog_cell = Table(
            [[Paragraph(pct_text, cell_center)], [ProgressBar(progress, width=col_widths[4] - 14, height=6)]],
            colWidths=[col_widths[4] - 8],
        )
        prog_cell.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 2), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))

        pill_style = ParagraphStyle("Pill", parent=cell_center, fontSize=6.8, leading=8.5, textColor=colors.HexColor(status_color))
        status_pill = Table([[Paragraph(status_label, pill_style)]], colWidths=[col_widths[5] - 10])
        status_pill.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(status_bg)), ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("ROUNDEDCORNERS", [4, 4, 4, 4])]))

        table_data.append([
            Paragraph(xml_escape(r.get("project_name", "") or ""), cell_bold),
            Paragraph(xml_escape(r.get("working_dates", "") or ""), cell_style),
            Paragraph(format_cell_text(r.get("target", ""), as_bullets), cell_style),
            Paragraph(format_cell_text(r.get("actual_done", ""), as_bullets), cell_style),
            prog_cell,
            status_pill,
            Paragraph(format_cell_text(r.get("reason_for_pending", ""), as_bullets), cell_style),
            Paragraph(format_cell_text(r.get("blockers", ""), as_bullets), cell_style),
        ])

    tracker_table = Table(table_data, colWidths=col_widths, repeatRows=1)
    tracker_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c4c63")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),
                ("VALIGN", (0, 1), (-1, -1), "TOP"),
                ("VALIGN", (4, 1), (5, -1), "MIDDLE"),
                ("ALIGN", (4, 1), (5, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(tracker_table)
    elements.append(Spacer(1, 20))

    def fmt_field(label: str, value: str) -> str:
        val_display = xml_escape(value.strip()) if value and value.strip() else "____________________________"
        return f"<b>{label}:</b> {val_display}"

    footer_table = Table(
        [
            [Paragraph(fmt_field("Prepared By", footer.get("prepared_by", "")), val_style), Paragraph(fmt_field("Reviewed By", footer.get("reviewed_by", "")), val_style), Paragraph(fmt_field("Date of Review", footer.get("date_of_review", "")), val_style)],
            [Paragraph(fmt_field("Signature", footer.get("signature", "")), val_style), Paragraph(fmt_field("Approval", footer.get("approval", "")), val_style), Paragraph("", val_style)],
        ],
        colWidths=[page_w / 3, page_w / 3, page_w / 3],
    )
    footer_table.setStyle(TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor("#cbd5e1")), ("TOPPADDING", (0, 0), (-1, 0), 10), ("TOPPADDING", (0, 1), (-1, 1), 12), ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2)]))
    elements.append(footer_table)

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()


# --- 4. REQUEST MODELS ---
class LoginRequest(BaseModel):
    emp_id: str
    password: str


class ProjectRow(BaseModel):
    project_name: str = ""
    working_dates: str = ""
    target: str = ""
    actual_done: str = ""
    progress: float = 0
    status: str = "AUTO"
    reason_for_pending: str = ""
    blockers: str = ""


class FooterData(BaseModel):
    prepared_by: str = ""
    signature: str = ""
    reviewed_by: str = ""
    approval: str = ""
    date_of_review: str = ""


class ReportRequest(BaseModel):
    month: int
    year: int
    as_bullets: bool = True
    rows: list[ProjectRow]
    footer: FooterData


# --- 5. AUTH & REPORT API ENDPOINTS ---
@app.post("/api/login")
def login(data: LoginRequest, response: Response):
    emp_id = data.emp_id.strip()
    emp = get_employee_by_emp_id(emp_id)
    if not emp or not hmac.compare_digest(emp["password_hash"], hash_pw(data.password)):
        raise HTTPException(status_code=401, detail="Invalid Employee ID or password")
    token = create_session_token(emp["id"])
    response.set_cookie(
        key="session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=IS_PROD,
        max_age=86400 * 7,
    )
    return {
        "id": emp["id"],
        "name": emp["name"],
        "designation": emp["designation"] or "",
        "department": emp["department"] or "",
        "role": (emp["role"] or "employee").lower(),
    }


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session")
    return {"ok": True}


@app.get("/api/me")
def get_me(session: Optional[str] = Cookie(default=None)):
    emp = verify_session_token(session)
    if not emp:
        raise HTTPException(status_code=401, detail="Not logged in")
    return emp


@app.post("/api/generate-pdf")
def generate_pdf(payload: ReportRequest, session: Optional[str] = Cookie(default=None)):
    emp = verify_session_token(session)
    if not emp:
        raise HTTPException(status_code=401, detail="Please log in first")

    rows_dicts = [r.model_dump() for r in payload.rows]
    footer_dict = payload.footer.model_dump()

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO reports (
                    emp_id, emp_name, designation, department,
                    month, year, as_bullets, rows_json, footer_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
                """,
                (
                    emp["id"],
                    emp["name"],
                    emp["designation"],
                    emp["department"],
                    payload.month,
                    payload.year,
                    payload.as_bullets,
                    json.dumps(rows_dicts),
                    json.dumps(footer_dict),
                ),
            )
            conn.commit()
    finally:
        if conn:
            conn.close()

    month_name = calendar.month_name[payload.month]
    month_label = f"{month_name} {payload.year}"
    date_range, working_days = get_working_days_info(payload.year, payload.month)

    pdf_bytes = generate_pdf_bytes(
        emp, month_label, date_range, working_days, rows_dicts, footer_dict, payload.as_bullets
    )
    filename = f"Performance_Report_{emp['id']}_{month_name}_{payload.year}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- EMPLOYEE: VIEW, EDIT AND DOWNLOAD OWN REPORTS ---
@app.get("/api/my/reports")
def list_my_reports(session: Optional[str] = Cookie(default=None)):
    emp = verify_session_token(session)
    if not emp:
        raise HTTPException(status_code=401, detail="Please log in first")

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, month, year, as_bullets, rows_json, footer_json,
                       TO_CHAR(submitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') AS submitted_at
                FROM reports
                WHERE emp_id = %s
                ORDER BY submitted_at DESC
                LIMIT 200
                """,
                (emp["id"],),
            )
            return cur.fetchall()
    finally:
        if conn:
            conn.close()


@app.put("/api/my/reports/{report_id}")
def update_my_report(
    report_id: int,
    payload: ReportRequest,
    session: Optional[str] = Cookie(default=None),
):
    emp = verify_session_token(session)
    if not emp:
        raise HTTPException(status_code=401, detail="Please log in first")
    if not 1 <= payload.month <= 12:
        raise HTTPException(status_code=400, detail="Month must be between 1 and 12")
    if not 2000 <= payload.year <= 2100:
        raise HTTPException(status_code=400, detail="Please enter a valid year")

    rows_dicts = [r.model_dump() for r in payload.rows]
    footer_dict = payload.footer.model_dump()
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE reports
                SET month = %s,
                    year = %s,
                    as_bullets = %s,
                    rows_json = %s::jsonb,
                    footer_json = %s::jsonb,
                    submitted_at = CURRENT_TIMESTAMP
                WHERE id = %s AND emp_id = %s
                RETURNING id
                """,
                (
                    payload.month,
                    payload.year,
                    payload.as_bullets,
                    json.dumps(rows_dicts),
                    json.dumps(footer_dict),
                    report_id,
                    emp["id"],
                ),
            )
            updated = cur.fetchone()
            if not updated:
                raise HTTPException(status_code=404, detail="Report not found")
            conn.commit()
    finally:
        if conn:
            conn.close()

    month_name = calendar.month_name[payload.month]
    month_label = f"{month_name} {payload.year}"
    date_range, working_days = get_working_days_info(payload.year, payload.month)
    pdf_bytes = generate_pdf_bytes(
        emp, month_label, date_range, working_days, rows_dicts, footer_dict, payload.as_bullets
    )
    filename = f"Performance_Report_{emp['id']}_{month_name}_{payload.year}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/my/reports/{report_id}/pdf")
def download_my_report_pdf(
    report_id: int,
    session: Optional[str] = Cookie(default=None),
):
    emp = verify_session_token(session)
    if not emp:
        raise HTTPException(status_code=401, detail="Please log in first")

    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM reports WHERE id = %s AND emp_id = %s LIMIT 1",
                (report_id, emp["id"]),
            )
            rec = cur.fetchone()
    finally:
        if conn:
            conn.close()

    if not rec:
        raise HTTPException(status_code=404, detail="Report not found")

    month_name = calendar.month_name[rec["month"]]
    month_label = f"{month_name} {rec['year']}"
    date_range, working_days = get_working_days_info(rec["year"], rec["month"])
    pdf_bytes = generate_pdf_bytes(
        emp, month_label, date_range, working_days,
        rec["rows_json"], rec["footer_json"], rec["as_bullets"]
    )
    filename = f"Performance_Report_{emp['id']}_{month_name}_{rec['year']}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- 6. ADMIN PANEL API ENDPOINTS ---
@app.get("/api/admin/reports")
def list_reports(
    month: Optional[int] = None,
    year: Optional[int] = None,
    q: Optional[str] = None,
    session: Optional[str] = Cookie(default=None),
):
    require_admin(session)
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            conditions = []
            params = []
            if month:
                conditions.append("month = %s")
                params.append(month)
            if year:
                conditions.append("year = %s")
                params.append(year)
            if q and q.strip():
                like_q = f"%{q.strip()}%"
                conditions.append("(emp_name ILIKE %s OR emp_id ILIKE %s)")
                params.extend([like_q, like_q])

            where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
            cur.execute(
                f"""
                SELECT id, emp_id, emp_name, designation, department,
                       month, year, as_bullets, rows_json, footer_json,
                       TO_CHAR(submitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI UTC') AS submitted_at
                FROM reports
                {where_clause}
                ORDER BY submitted_at DESC
                LIMIT 200
                """,
                tuple(params),
            )
            return cur.fetchall()
    finally:
        if conn:
            conn.close()


@app.get("/api/admin/reports/{report_id}/pdf")
def admin_download_report_pdf(report_id: int, session: Optional[str] = Cookie(default=None)):
    require_admin(session)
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

    emp = {
        "name": rec["emp_name"],
        "id": rec["emp_id"],
        "designation": rec["designation"] or "",
        "department": rec["department"] or "",
    }
    month_name = calendar.month_name[rec["month"]]
    month_label = f"{month_name} {rec['year']}"
    date_range, working_days = get_working_days_info(rec["year"], rec["month"])
    pdf_bytes = generate_pdf_bytes(
        emp, month_label, date_range, working_days, rec["rows_json"], rec["footer_json"], rec["as_bullets"]
    )
    filename = f"Performance_Report_{rec['emp_id']}_{month_name}_{rec['year']}.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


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


# --- 7. FRONTEND (LOGIN + EMPLOYEE FORM + ADMIN PANEL) ---
HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Monthly Employee Performance Report</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-100 text-slate-800 min-h-screen">

  <!-- LOGIN VIEW -->
  <div id="login-view" class="min-h-screen flex items-center justify-center p-4">
    <div class="bg-white w-full max-w-md rounded-xl shadow-lg overflow-hidden border border-slate-200">
      <div class="bg-[#133c4c] text-white px-6 py-6 text-center">
        <h1 class="text-xl font-bold tracking-wide">EMPLOYEE PORTAL</h1>
        <p class="text-slate-300 text-sm mt-1">Sign in to access monthly performance reports</p>
      </div>
      <form id="login-form" class="p-6 space-y-4">
        <div>
          <label class="block text-sm font-semibold mb-1">Employee ID</label>
          <input id="login-emp-id" type="text" required placeholder="e.g. EMP-001"
                 class="w-full border border-slate-300 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-[#133c4c]" />
        </div>
        <div>
          <label class="block text-sm font-semibold mb-1">Password</label>
          <input id="login-password" type="password" required placeholder="Enter password"
                 class="w-full border border-slate-300 rounded-lg px-3 py-2 focus:outline-none focus:ring-2 focus:ring-[#133c4c]" />
        </div>
        <p id="login-error" class="text-red-600 text-sm hidden"></p>
        <button type="submit" class="w-full bg-[#133c4c] hover:bg-[#0f2f3c] text-white font-semibold py-2.5 rounded-lg transition">
          Login
        </button>
      </form>
    </div>
  </div>

  <!-- MAIN APP VIEW -->
  <div id="app-view" class="hidden max-w-7xl mx-auto p-4 md:p-6">
    <div class="bg-white rounded-xl shadow-md overflow-hidden border border-slate-200">
      <div class="bg-[#133c4c] text-white px-6 py-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 class="text-2xl font-bold tracking-wide">MONTHLY EMPLOYEE PERFORMANCE REPORT</h1>
          <p class="text-slate-300 text-sm">Project-Wise Progress &amp; Status Tracker</p>
        </div>
        <div class="flex items-center gap-2">
          <button id="tab-form-btn" class="hidden bg-white/15 hover:bg-white/25 text-white text-sm font-medium px-3 py-1.5 rounded-lg">
            Report Form
          </button>
          <button id="tab-admin-btn" class="hidden bg-amber-500 hover:bg-amber-600 text-white text-sm font-semibold px-3 py-1.5 rounded-lg">
            Admin Panel
          </button>
          <button id="logout-btn" class="bg-white/15 hover:bg-white/25 text-white text-sm font-medium px-4 py-1.5 rounded-lg">
            Logout
          </button>
        </div>
      </div>

      <!-- EMPLOYEE REPORT FORM SECTION -->
      <div id="form-section" class="p-6 space-y-6">
        <section>
          <h2 class="text-sm font-bold text-slate-900 border-b-2 border-slate-200 pb-1 mb-3 tracking-wide">EMPLOYEE INFORMATION</h2>
          <div class="grid grid-cols-1 md:grid-cols-2 border border-slate-300 rounded-lg overflow-hidden text-sm">
            <div class="flex border-b border-slate-200 md:border-r">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Employee Name:</div>
              <div id="emp-name" class="px-3 py-2 flex-1"></div>
            </div>
            <div class="flex border-b border-slate-200">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Employee ID:</div>
              <div id="emp-id" class="px-3 py-2 flex-1"></div>
            </div>
            <div class="flex border-b border-slate-200 md:border-r">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Designation:</div>
              <div id="emp-designation" class="px-3 py-2 flex-1"></div>
            </div>
            <div class="flex border-b border-slate-200">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Department:</div>
              <div id="emp-department" class="px-3 py-2 flex-1"></div>
            </div>
            <div class="flex md:border-r items-center">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Reporting Month:</div>
              <div class="px-3 py-1.5 flex gap-2 flex-1">
                <select id="report-month" class="border border-slate-300 rounded px-2 py-1 text-sm"></select>
                <input id="report-year" type="number" min="2020" max="2035" class="border border-slate-300 rounded px-2 py-1 text-sm w-20" />
              </div>
            </div>
            <div class="flex items-center">
              <div class="w-40 bg-slate-50 font-semibold px-3 py-2">Working Dates / Days:</div>
              <div id="emp-working-days" class="px-3 py-2 flex-1"></div>
            </div>
          </div>
        </section>

        <section>
          <div class="flex flex-wrap items-center justify-between gap-3 border-b-2 border-slate-200 pb-2 mb-3">
            <h2 class="text-sm font-bold text-slate-900 tracking-wide">PROJECT-WISE PROGRESS &amp; PERFORMANCE TRACKER</h2>
            <div class="flex items-center gap-4">
              <label class="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input id="bullet-toggle" type="checkbox" checked class="rounded border-slate-300" />
                Bullet Points (separate with <code>;</code> or new line)
              </label>
              <button id="add-row-btn" class="bg-[#2c4c63] hover:bg-[#1f3748] text-white text-xs font-semibold px-3 py-1.5 rounded-lg">
                + Add Project Row
              </button>
            </div>
          </div>

          <div class="overflow-x-auto border border-slate-300 rounded-lg">
            <table class="w-full text-xs border-collapse min-w-[1000px]">
              <thead class="bg-[#2c4c63] text-white">
                <tr>
                  <th class="p-2 text-left w-[12%]">PROJECT NAME</th>
                  <th class="p-2 text-left w-[10%]">WORKING DATES</th>
                  <th class="p-2 text-left w-[16%]">TARGET<br/><span class="font-normal text-[10px]">(KITNA KARNA THA)</span></th>
                  <th class="p-2 text-left w-[15%]">ACTUAL DONE<br/><span class="font-normal text-[10px]">(KITNA KIYA)</span></th>
                  <th class="p-2 text-center w-[10%]">PROGRESS (%)</th>
                  <th class="p-2 text-center w-[10%]">STATUS</th>
                  <th class="p-2 text-left w-[12%]">REASON FOR PENDING<br/><span class="font-normal text-[10px]">(KYU BACHA)</span></th>
                  <th class="p-2 text-left w-[12%]">BLOCKERS / ISSUES<br/><span class="font-normal text-[10px]">(KAHA PROBLEM HAI)</span></th>
                  <th class="p-2 text-center w-[3%]"></th>
                </tr>
              </thead>
              <tbody id="tracker-body"></tbody>
            </table>
          </div>
        </section>

        <section class="pt-2 border-t border-slate-200">
          <h2 class="text-sm font-bold text-slate-900 mb-3 tracking-wide">SIGN-OFF &amp; APPROVAL</h2>
          <div class="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <div>
              <label class="block font-semibold text-xs mb-1">Prepared By</label>
              <input id="f-prepared" type="text" placeholder="Enter name" class="w-full border border-slate-300 rounded-lg px-3 py-1.5" />
            </div>
            <div>
              <label class="block font-semibold text-xs mb-1">Reviewed By</label>
              <input id="f-reviewed" type="text" placeholder="Enter reviewer name" class="w-full border border-slate-300 rounded-lg px-3 py-1.5" />
            </div>
            <div>
              <label class="block font-semibold text-xs mb-1">Date of Review</label>
              <input id="f-date" type="text" placeholder="e.g. 29 Dec 2026" class="w-full border border-slate-300 rounded-lg px-3 py-1.5" />
            </div>
            <div>
              <label class="block font-semibold text-xs mb-1">Signature</label>
              <input id="f-signature" type="text" placeholder="Leave blank or type signature" class="w-full border border-slate-300 rounded-lg px-3 py-1.5" />
            </div>
            <div>
              <label class="block font-semibold text-xs mb-1">Approval</label>
              <input id="f-approval" type="text" placeholder="Leave blank or type status" class="w-full border border-slate-300 rounded-lg px-3 py-1.5" />
            </div>
          </div>
        </section>

        <div class="flex items-center justify-end gap-3 pt-2">
          <span id="submit-status" class="text-sm text-emerald-700 font-medium hidden">Saved to database!</span>
          <button id="download-pdf-btn" class="bg-[#133c4c] hover:bg-[#0f2f3c] text-white font-semibold px-6 py-2.5 rounded-lg shadow transition">
            Submit &amp; Download PDF Report
          </button>
        </div>
      </div>

      <!-- EMPLOYEE SUBMITTED REPORTS -->
      <section id="my-reports-section" class="px-6 pb-6 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b-2 border-slate-200 pb-2">
          <div>
            <h2 class="text-sm font-bold text-slate-900">MY SUBMITTED REPORTS</h2>
            <p class="text-xs text-slate-500 mt-1">Open a previous report to edit it, or download its PDF.</p>
          </div>
          <button id="refresh-my-reports-btn" type="button" class="bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold px-3 py-2 rounded-lg">Refresh</button>
        </div>
        <div class="overflow-x-auto border border-slate-300 rounded-lg">
          <table class="w-full text-sm border-collapse">
            <thead class="bg-[#2c4c63] text-white text-xs">
              <tr>
                <th class="p-2.5 text-left">Reporting Month</th>
                <th class="p-2.5 text-center">Projects</th>
                <th class="p-2.5 text-left">Last Submitted</th>
                <th class="p-2.5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody id="my-reports-body" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
        <p id="my-reports-empty" class="text-center text-slate-500 text-sm py-4 hidden">You have not submitted any reports yet.</p>
        <p id="my-reports-error" class="text-sm text-red-600 hidden"></p>
      </section>

      <!-- ADMIN PANEL SECTION -->
      <div id="admin-section" class="hidden p-6 space-y-5">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b-2 border-slate-200 pb-3">
          <h2 class="text-base font-bold text-slate-900 tracking-wide">ADMIN PANEL — SUBMITTED SHEETS</h2>
          <div class="flex flex-wrap items-center gap-2 text-sm">
            <input id="admin-search" type="text" placeholder="Search name or Employee ID..." class="border border-slate-300 rounded-lg px-3 py-1.5" />
            <select id="admin-month" class="border border-slate-300 rounded-lg px-2 py-1.5">
              <option value="">All Months</option>
            </select>
            <input id="admin-year" type="number" placeholder="Year" class="border border-slate-300 rounded-lg px-2 py-1.5 w-24" />
            <button id="admin-filter-btn" class="bg-[#2c4c63] hover:bg-[#1f3748] text-white font-semibold px-4 py-1.5 rounded-lg">
              Filter
            </button>
          </div>
        </div>

        <div class="overflow-x-auto border border-slate-300 rounded-lg">
          <table class="w-full text-sm border-collapse">
            <thead class="bg-[#2c4c63] text-white text-xs">
              <tr>
                <th class="p-2.5 text-left">Employee</th>
                <th class="p-2.5 text-left">ID</th>
                <th class="p-2.5 text-left">Department</th>
                <th class="p-2.5 text-left">Month</th>
                <th class="p-2.5 text-center">Projects</th>
                <th class="p-2.5 text-left">Submitted At</th>
                <th class="p-2.5 text-center">Actions</th>
              </tr>
            </thead>
            <tbody id="admin-reports-body" class="divide-y divide-slate-200"></tbody>
          </table>
        </div>
        <p id="admin-empty" class="text-center text-slate-500 text-sm py-6 hidden">No submitted reports found.</p>
      </div>
    </div>
  </div>

  <!-- REPORT PREVIEW MODAL (ADMIN) -->
  <div id="preview-modal" class="hidden fixed inset-0 bg-black/50 flex items-center justify-center p-4 z-50">
    <div class="bg-white rounded-xl shadow-2xl max-w-5xl w-full max-h-[85vh] overflow-hidden flex flex-col">
      <div class="bg-[#133c4c] text-white px-5 py-3 flex items-center justify-between">
        <h3 id="modal-title" class="font-bold text-base">Report Details</h3>
        <button id="modal-close" class="text-white/80 hover:text-white text-2xl leading-none">&times;</button>
      </div>
      <div id="modal-body" class="p-5 overflow-y-auto text-xs space-y-4"></div>
    </div>
  </div>

<script>
const MONTHS = ["January","February","March","April","May","June","July","August","September","October","November","December"];
const monthSel = document.getElementById("report-month");
const yearInp = document.getElementById("report-year");
const adminMonthSel = document.getElementById("admin-month");
const now = new Date();

MONTHS.forEach((m, i) => {
  const opt = document.createElement("option");
  opt.value = i + 1;
  opt.textContent = m;
  if (i === now.getMonth()) opt.selected = true;
  monthSel.appendChild(opt);

  const aOpt = document.createElement("option");
  aOpt.value = i + 1;
  aOpt.textContent = m;
  adminMonthSel.appendChild(aOpt);
});
yearInp.value = now.getFullYear();

let currentUser = null;
let cachedReports = [];
let editingReportId = null;

function updateWorkingDays() {
  const y = parseInt(yearInp.value, 10) || now.getFullYear();
  const m = parseInt(monthSel.value, 10) || (now.getMonth() + 1);
  const lastDay = new Date(y, m, 0).getDate();
  let wd = 0;
  for (let d = 1; d <= lastDay; d++) {
    const day = new Date(y, m - 1, d).getDay();
    if (day !== 0 && day !== 6) wd++;
  }
  const shortM = MONTHS[m - 1].slice(0, 3);
  document.getElementById("emp-working-days").textContent = `01 ${shortM} - ${String(lastDay).padStart(2, "0")} ${shortM} ${y} (${wd} Working Days)`;
}
monthSel.addEventListener("change", updateWorkingDays);
yearInp.addEventListener("change", updateWorkingDays);
updateWorkingDays();

function getAutoStatus(pct) {
  if (pct >= 100) return { label: "COMPLETED", bg: "#dcfce7", fg: "#15803d", bar: "#10b981" };
  if (pct >= 70) return { label: "ON TRACK", bg: "#d1fae5", fg: "#166534", bar: "#0284c7" };
  if (pct >= 40) return { label: "DELAYED", bg: "#fef3c7", fg: "#b45309", bar: "#f59e0b" };
  return { label: "AT RISK", bg: "#fee2e2", fg: "#b91c1c", bar: "#ef4444" };
}

function getStatusColors(status, pct) {
  const map = {
    "COMPLETED": { bg: "#dcfce7", fg: "#15803d" },
    "ON TRACK": { bg: "#d1fae5", fg: "#166534" },
    "DELAYED": { bg: "#fef3c7", fg: "#b45309" },
    "AT RISK": { bg: "#fee2e2", fg: "#b91c1c" },
    "ON HOLD": { bg: "#e2e8f0", fg: "#475569" },
  };
  const auto = getAutoStatus(pct);
  return (status && status !== "AUTO" && map[status]) ? { label: status, ...map[status], bar: auto.bar } : auto;
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}

function addProjectRow() {
  const tr = document.createElement("tr");
  tr.className = "border-t border-slate-200 align-top";
  tr.innerHTML = `
    <td class="p-1.5"><textarea rows="2" class="r-name w-full border border-slate-300 rounded p-1"></textarea></td>
    <td class="p-1.5"><textarea rows="2" class="r-dates w-full border border-slate-300 rounded p-1"></textarea></td>
    <td class="p-1.5"><textarea rows="2" class="r-target w-full border border-slate-300 rounded p-1" placeholder="Point 1; Point 2"></textarea></td>
    <td class="p-1.5"><textarea rows="2" class="r-done w-full border border-slate-300 rounded p-1" placeholder="Point 1; Point 2"></textarea></td>
    <td class="p-1.5 text-center">
      <input type="number" min="0" max="100" value="0" class="r-prog w-16 border border-slate-300 rounded p-1 text-center font-semibold" />
      <div class="w-full h-2 bg-slate-200 rounded-full mt-1.5 overflow-hidden">
        <div class="r-bar h-full rounded-full transition-all" style="width:0%; background:#ef4444;"></div>
      </div>
    </td>
    <td class="p-1.5 text-center">
      <select class="r-status w-full border border-slate-300 rounded p-1 text-[11px] font-semibold">
        <option value="AUTO">AUTO</option>
        <option value="COMPLETED">COMPLETED</option>
        <option value="ON TRACK">ON TRACK</option>
        <option value="DELAYED">DELAYED</option>
        <option value="AT RISK">AT RISK</option>
        <option value="ON HOLD">ON HOLD</option>
      </select>
      <div class="r-pill mt-1.5 text-[10px] font-bold px-2 py-0.5 rounded-full inline-block" style="background:#fee2e2; color:#b91c1c;">AT RISK</div>
    </td>
    <td class="p-1.5"><textarea rows="2" class="r-reason w-full border border-slate-300 rounded p-1" placeholder="Point 1; Point 2"></textarea></td>
    <td class="p-1.5"><textarea rows="2" class="r-blockers w-full border border-slate-300 rounded p-1" placeholder="Point 1; Point 2"></textarea></td>
    <td class="p-1.5 text-center"><button type="button" class="r-del text-slate-400 hover:text-red-600 font-bold text-base">&times;</button></td>
  `;
  const progInp = tr.querySelector(".r-prog");
  const statusSel = tr.querySelector(".r-status");
  const bar = tr.querySelector(".r-bar");
  const pill = tr.querySelector(".r-pill");

  function refresh() {
    let pct = parseFloat(progInp.value) || 0;
    pct = Math.max(0, Math.min(100, pct));
    const st = getStatusColors(statusSel.value, pct);
    bar.style.width = `${pct}%`;
    bar.style.background = st.bar;
    pill.textContent = st.label;
    pill.style.background = st.bg;
    pill.style.color = st.fg;
  }

  progInp.addEventListener("input", refresh);
  statusSel.addEventListener("change", refresh);
  tr.querySelector(".r-del").addEventListener("click", () => {
    if (document.querySelectorAll("#tracker-body tr").length > 1) tr.remove();
  });
  document.getElementById("tracker-body").appendChild(tr);
}

document.getElementById("add-row-btn").addEventListener("click", addProjectRow);
addProjectRow();

function showFormTab() {
  document.getElementById("form-section").classList.remove("hidden");
  document.getElementById("admin-section").classList.add("hidden");
}

function showAdminTab() {
  document.getElementById("form-section").classList.add("hidden");
  document.getElementById("admin-section").classList.remove("hidden");
  loadAdminReports();
}

document.getElementById("tab-form-btn").addEventListener("click", showFormTab);
document.getElementById("tab-admin-btn").addEventListener("click", showAdminTab);

function showApp(emp) {
  currentUser = emp;
  document.getElementById("emp-name").textContent = emp.name;
  document.getElementById("emp-id").textContent = emp.id;
  document.getElementById("emp-designation").textContent = emp.designation;
  document.getElementById("emp-department").textContent = emp.department;
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");

  if (emp.role === "admin") {
    document.getElementById("my-reports-section").classList.add("hidden");
    document.getElementById("tab-form-btn").classList.remove("hidden");
    document.getElementById("tab-admin-btn").classList.remove("hidden");
    showAdminTab();
  } else {
    document.getElementById("my-reports-section").classList.remove("hidden");
    document.getElementById("tab-form-btn").classList.add("hidden");
    document.getElementById("tab-admin-btn").classList.add("hidden");
    showFormTab();
    loadMyReports();
  }
}

function showLogin() {
  currentUser = null;
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
}

function setFormForEditing(report) {
  editingReportId = report.id;
  monthSel.value = String(report.month);
  yearInp.value = report.year;
  updateWorkingDays();
  document.getElementById("bullet-toggle").checked = !!report.as_bullets;

  const body = document.getElementById("tracker-body");
  body.innerHTML = "";
  const rows = Array.isArray(report.rows_json) ? report.rows_json : [];
  (rows.length ? rows : [{}]).forEach(row => {
    addProjectRow();
    const tr = body.lastElementChild;
    tr.querySelector(".r-name").value = row.project_name || "";
    tr.querySelector(".r-dates").value = row.working_dates || "";
    tr.querySelector(".r-target").value = row.target || "";
    tr.querySelector(".r-done").value = row.actual_done || "";
    tr.querySelector(".r-prog").value = row.progress ?? 0;
    tr.querySelector(".r-status").value = row.status || "AUTO";
    tr.querySelector(".r-reason").value = row.reason_for_pending || "";
    tr.querySelector(".r-blockers").value = row.blockers || "";
    tr.querySelector(".r-prog").dispatchEvent(new Event("input"));
  });

  const footer = report.footer_json || {};
  document.getElementById("f-prepared").value = footer.prepared_by || "";
  document.getElementById("f-reviewed").value = footer.reviewed_by || "";
  document.getElementById("f-date").value = footer.date_of_review || "";
  document.getElementById("f-signature").value = footer.signature || "";
  document.getElementById("f-approval").value = footer.approval || "";

  const btn = document.getElementById("download-pdf-btn");
  btn.textContent = "Save Changes & Download Updated PDF";
  document.getElementById("submit-status").classList.add("hidden");
  document.getElementById("form-section").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function loadMyReports() {
  const tbody = document.getElementById("my-reports-body");
  const empty = document.getElementById("my-reports-empty");
  const error = document.getElementById("my-reports-error");
  tbody.innerHTML = "";
  empty.classList.add("hidden");
  error.classList.add("hidden");

  try {
    const res = await fetch("/api/my/reports");
    if (res.status === 401) { showLogin(); return; }
    if (!res.ok) throw new Error("Could not load your reports.");
    const reports = await res.json();
    if (!reports.length) {
      empty.classList.remove("hidden");
      return;
    }

    reports.forEach(report => {
      const tr = document.createElement("tr");
      tr.className = "hover:bg-slate-50";
      const monthName = MONTHS[report.month - 1] || "Unknown month";
      tr.innerHTML = `
        <td class="p-2.5 font-semibold">${monthName} ${report.year}</td>
        <td class="p-2.5 text-center">${Array.isArray(report.rows_json) ? report.rows_json.length : 0}</td>
        <td class="p-2.5 text-xs text-slate-600">${escapeHtml(report.submitted_at || "")}</td>
        <td class="p-2.5 text-center whitespace-nowrap space-x-3">
          <button type="button" class="my-edit text-[#2c4c63] hover:underline font-semibold text-xs">Edit</button>
          <a class="text-emerald-700 hover:underline font-semibold text-xs" href="/api/my/reports/${report.id}/pdf">Download PDF</a>
        </td>`;
      tr.querySelector(".my-edit").addEventListener("click", () => setFormForEditing(report));
      tbody.appendChild(tr);
    });
  } catch (err) {
    error.textContent = err.message || "Unable to load reports.";
    error.classList.remove("hidden");
  }
}

document.getElementById("refresh-my-reports-btn").addEventListener("click", loadMyReports);

async function loadAdminReports() {
  const params = new URLSearchParams();
  const q = document.getElementById("admin-search").value.trim();
  const m = document.getElementById("admin-month").value;
  const y = document.getElementById("admin-year").value;
  if (q) params.set("q", q);
  if (m) params.set("month", m);
  if (y) params.set("year", y);

  const res = await fetch(`/api/admin/reports?${params.toString()}`);
  if (res.status === 401) { showLogin(); return; }
  cachedReports = await res.json();

  const tbody = document.getElementById("admin-reports-body");
  const empty = document.getElementById("admin-empty");
  tbody.innerHTML = "";

  if (!cachedReports.length) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  cachedReports.forEach((rep, idx) => {
    const tr = document.createElement("tr");
    tr.className = "hover:bg-slate-50";
    tr.innerHTML = `
      <td class="p-2.5 font-semibold">${escapeHtml(rep.emp_name)}</td>
      <td class="p-2.5">${escapeHtml(rep.emp_id)}</td>
      <td class="p-2.5">${escapeHtml(rep.department)}</td>
      <td class="p-2.5">${MONTHS[rep.month - 1]} ${rep.year}</td>
      <td class="p-2.5 text-center">${(rep.rows_json || []).length}</td>
      <td class="p-2.5 text-xs text-slate-600">${escapeHtml(rep.submitted_at)}</td>
      <td class="p-2.5 text-center space-x-2">
        <button class="a-view text-[#2c4c63] hover:underline font-semibold text-xs" data-idx="${idx}">View</button>
        <a class="text-emerald-700 hover:underline font-semibold text-xs" href="/api/admin/reports/${rep.id}/pdf">PDF</a>
        <button class="a-del text-red-600 hover:underline font-semibold text-xs" data-id="${rep.id}">Delete</button>
      </td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll(".a-view").forEach(btn => {
    btn.addEventListener("click", () => openReportModal(cachedReports[parseInt(btn.dataset.idx, 10)]));
  });
  tbody.querySelectorAll(".a-del").forEach(btn => {
    btn.addEventListener("click", async () => {
      if (!confirm("Delete this submitted report?")) return;
      await fetch(`/api/admin/reports/${btn.dataset.id}`, { method: "DELETE" });
      loadAdminReports();
    });
  });
}

function openReportModal(rep) {
  document.getElementById("modal-title").textContent = `${rep.emp_name} (${rep.emp_id}) — ${MONTHS[rep.month - 1]} ${rep.year}`;
  const rows = rep.rows_json || [];
  const f = rep.footer_json || {};
  let rowsHtml = rows.map(r => {
    const pct = Math.max(0, Math.min(100, parseFloat(r.progress) || 0));
    const st = getStatusColors(r.status, pct);
    return `
      <tr class="border-t border-slate-200 align-top">
        <td class="p-2 font-semibold">${escapeHtml(r.project_name)}</td>
        <td class="p-2">${escapeHtml(r.working_dates)}</td>
        <td class="p-2 whitespace-pre-line">${escapeHtml(r.target)}</td>
        <td class="p-2 whitespace-pre-line">${escapeHtml(r.actual_done)}</td>
        <td class="p-2 text-center font-bold">${pct}%</td>
        <td class="p-2 text-center"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold" style="background:${st.bg}; color:${st.fg};">${st.label}</span></td>
        <td class="p-2 whitespace-pre-line">${escapeHtml(r.reason_for_pending)}</td>
        <td class="p-2 whitespace-pre-line">${escapeHtml(r.blockers)}</td>
      </tr>
    `;
  }).join("");

  document.getElementById("modal-body").innerHTML = `
    <div class="overflow-x-auto border border-slate-300 rounded">
      <table class="w-full border-collapse">
        <thead class="bg-[#2c4c63] text-white">
          <tr>
            <th class="p-2 text-left">Project</th>
            <th class="p-2 text-left">Dates</th>
            <th class="p-2 text-left">Target</th>
            <th class="p-2 text-left">Actual Done</th>
            <th class="p-2 text-center">Progress</th>
            <th class="p-2 text-center">Status</th>
            <th class="p-2 text-left">Reason</th>
            <th class="p-2 text-left">Blockers</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
    <div class="grid grid-cols-3 gap-3 pt-2 border-t border-slate-200 text-xs">
      <div><b>Prepared By:</b> ${escapeHtml(f.prepared_by || "—")}</div>
      <div><b>Reviewed By:</b> ${escapeHtml(f.reviewed_by || "—")}</div>
      <div><b>Date of Review:</b> ${escapeHtml(f.date_of_review || "—")}</div>
      <div><b>Signature:</b> ${escapeHtml(f.signature || "—")}</div>
      <div><b>Approval:</b> ${escapeHtml(f.approval || "—")}</div>
    </div>
  `;
  document.getElementById("preview-modal").classList.remove("hidden");
}

document.getElementById("modal-close").addEventListener("click", () => {
  document.getElementById("preview-modal").classList.add("hidden");
});
document.getElementById("admin-filter-btn").addEventListener("click", loadAdminReports);

fetch("/api/me").then(r => r.ok ? r.json() : null).then(emp => {
  if (emp) showApp(emp);
});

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
    const errData = await res.json().catch(() => ({}));
    errEl.textContent = errData.detail || "Invalid Employee ID or password.";
    errEl.classList.remove("hidden");
    return;
  }
  showApp(await res.json());
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST" });
  showLogin();
});

document.getElementById("download-pdf-btn").addEventListener("click", async () => {
  const statusEl = document.getElementById("submit-status");
  const submitBtn = document.getElementById("download-pdf-btn");
  statusEl.classList.add("hidden");
  submitBtn.disabled = true;
  const originalLabel = editingReportId ? "Save Changes & Download Updated PDF" : "Submit & Download PDF Report";
  submitBtn.textContent = "Saving...";

  try {
    const rows = [...document.querySelectorAll("#tracker-body tr")].map(tr => ({
      project_name: tr.querySelector(".r-name").value,
      working_dates: tr.querySelector(".r-dates").value,
      target: tr.querySelector(".r-target").value,
      actual_done: tr.querySelector(".r-done").value,
      progress: parseFloat(tr.querySelector(".r-prog").value) || 0,
      status: tr.querySelector(".r-status").value,
      reason_for_pending: tr.querySelector(".r-reason").value,
      blockers: tr.querySelector(".r-blockers").value,
    }));

    const payload = {
      month: parseInt(monthSel.value, 10),
      year: parseInt(yearInp.value, 10),
      as_bullets: document.getElementById("bullet-toggle").checked,
      rows,
      footer: {
        prepared_by: document.getElementById("f-prepared").value,
        reviewed_by: document.getElementById("f-reviewed").value,
        date_of_review: document.getElementById("f-date").value,
        signature: document.getElementById("f-signature").value,
        approval: document.getElementById("f-approval").value,
      },
    };

    const isEditing = editingReportId !== null;
    const endpoint = isEditing ? `/api/my/reports/${editingReportId}` : "/api/generate-pdf";
    const res = await fetch(endpoint, {
      method: isEditing ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (res.status === 401) { showLogin(); return; }
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || "Could not save the report.");
    }

    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `Performance_Report_${document.getElementById("emp-id").textContent}_${MONTHS[payload.month - 1]}_${payload.year}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);

    editingReportId = null;
    submitBtn.textContent = "Submit & Download PDF Report";
    statusEl.textContent = isEditing ? "Changes saved successfully!" : "Report submitted successfully!";
    statusEl.classList.remove("hidden");
    await loadMyReports();
  } catch (err) {
    alert(err.message || "Something went wrong while saving the report.");
  } finally {
    submitBtn.disabled = false;
    if (editingReportId !== null) submitBtn.textContent = originalLabel;
  }
});
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE