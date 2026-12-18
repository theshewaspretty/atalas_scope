"""Reporting engine: the same report definition renders to Excel and PDF.

Reports are built from the table registry, so they always show exactly what
the inventory screens show (including the ``데이터 출처`` column that marks
sample rows).
"""
from __future__ import annotations

import io
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable
from xml.sax.saxutils import escape

from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from ..models import utcnow
from . import tables

PDF_MAX_ROWS = 1000
Columns = list[tuple[str, str, str]]  # (key, label, type)


@dataclass
class Section:
    title: str
    columns: Columns
    rows: list[dict]
    note: str | None = None
    pdf_keys: list[str] | None = None  # subset of columns printed in the PDF


@dataclass
class ReportDef:
    id: str
    title: str
    description: str
    build: Callable[[Session, bool], list[Section]]
    order: int = field(default=0)


REPORTS: dict[str, ReportDef] = {}


def _report(report_id: str, title: str, description: str):
    def deco(fn):
        REPORTS[report_id] = ReportDef(report_id, title, description, fn, len(REPORTS))
        return fn

    return deco


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _table(db: Session, table_id: str, title: str | None = None, real_only: bool = False, pdf_keys=None,
           note: str | None = None, **params) -> Section:
    td = tables.get_table(table_id)
    p = {k: str(v) for k, v in params.items()}
    if real_only and "data_source" in td.by_key:
        p["f_data_source__ne"] = "sample"
    rows = tables.fetch_rows(db, td, p)
    return Section(title or td.title, tables.export_columns(td), rows, note or td.description or None, pdf_keys)


def _count_section(title: str, rows: list[dict], keys: list[tuple[str, str]], count_label: str = "건수",
                   extra: list[tuple[str, str, Callable[[list[dict]], object]]] | None = None) -> Section:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[tuple(r.get(k) if r.get(k) not in (None, "") else "(미확인)" for k, _ in keys)].append(r)
    out = []
    for gkey, items in sorted(groups.items(), key=lambda kv: (-len(kv[1]), [str(x) for x in kv[0]])):
        row = {k: v for (k, _), v in zip(keys, gkey)}
        row["count"] = len(items)
        for ekey, _, fn in extra or []:
            row[ekey] = fn(items)
        out.append(row)
    cols: Columns = [(k, label, "text") for k, label in keys] + [("count", count_label, "number")]
    cols += [(ekey, label, "number") for ekey, label, _ in extra or []]
    return Section(title, cols, out)


def _distinct(key: str):
    return lambda items: len({i.get(key) for i in items})


SERVER_PDF = ["hostname", "environment", "primary_ip", "os_name", "os_version", "cpu_logical", "memory_total_mb",
              "agent_health", "vuln_open", "last_collected_at", "data_source"]
FINDING_PDF = ["cve_id", "severity", "cvss_score", "is_kev", "hostname", "environment", "component_name",
               "component_version", "match_status", "fixed_version", "status", "assignee", "data_source"]
MW_PDF = ["hostname", "environment", "primary_ip", "display_name", "version", "status", "ports", "install_path", "data_source"]
DB_PDF = ["hostname", "environment", "primary_ip", "display_name", "version", "edition", "instance_name", "sid", "port",
          "status", "data_source"]


# --------------------------------------------------------------------------
# report definitions
# --------------------------------------------------------------------------
@_report("all_servers", "전체 서버 자산 리포트", "전체 서버의 기본·OS·하드웨어 정보")
def _all_servers(db: Session, real_only: bool) -> list[Section]:
    servers = _table(db, "servers", real_only=real_only, pdf_keys=SERVER_PDF)
    return [
        _count_section("요약(환경·OS 계열별)", servers.rows, [("environment", "환경"), ("os_family", "OS 계열")], "서버 수"),
        servers,
        _table(db, "os_details", real_only=real_only,
               pdf_keys=["hostname", "environment", "os_name", "os_version", "kernel_version", "architecture",
                         "firewall_status", "eol_status", "data_source"]),
        _table(db, "hardware", real_only=real_only,
               pdf_keys=["hostname", "environment", "manufacturer", "model", "virtualization", "cpu_model",
                         "cpu_logical", "memory_total_mb", "disk_total_gb", "data_source"]),
    ]


@_report("by_os", "OS별 서버 리포트", "OS 종류·버전별 서버 현황과 지원 종료(EOL) 상태")
def _by_os(db: Session, real_only: bool) -> list[Section]:
    os_rows = _table(db, "os_details", real_only=real_only, sort="os_name",
                     pdf_keys=["hostname", "environment", "primary_ip", "os_name", "os_version", "os_build",
                               "kernel_version", "eol_status", "data_source"])
    return [
        _count_section("OS별 요약", os_rows.rows, [("os_family", "OS 계열"), ("os_name", "OS"), ("os_version", "버전"),
                                                 ("eol_status", "지원 상태")], "서버 수"),
        os_rows,
    ]


@_report("by_middleware", "미들웨어별 리포트", "미들웨어 제품·버전별 설치 현황")
def _by_middleware(db: Session, real_only: bool) -> list[Section]:
    mw = _table(db, "middleware", real_only=real_only, sort="display_name", pdf_keys=MW_PDF)
    return [
        _count_section("미들웨어 요약", mw.rows, [("display_name", "제품"), ("version", "버전")], "인스턴스 수",
                       [("servers", "서버 수", _distinct("server_id"))]),
        mw,
    ]


@_report("by_database", "DB별 리포트", "데이터베이스 제품·버전별 설치 현황")
def _by_database(db: Session, real_only: bool) -> list[Section]:
    dbs = _table(db, "databases", real_only=real_only, sort="display_name", pdf_keys=DB_PDF)
    return [
        _count_section("DB 요약", dbs.rows, [("display_name", "제품"), ("version", "버전")], "인스턴스 수",
                       [("servers", "서버 수", _distinct("server_id"))]),
        dbs,
    ]


@_report("onprem_cloud", "온프레미스/클라우드별 리포트", "온프레미스와 클라우드 환경별 서버 현황")
def _onprem_cloud(db: Session, real_only: bool) -> list[Section]:
    servers = _table(db, "servers", real_only=real_only)
    out = [_count_section("구분별 요약", servers.rows, [("env_type", "구분"), ("os_family", "OS 계열")], "서버 수")]
    for env_type, label in (("onprem", "온프레미스 서버"), ("cloud", "클라우드 서버")):
        out.append(_table(db, "servers", label, real_only, SERVER_PDF, f_env_type=env_type))
    return out


@_report("by_vpc", "VPC별 리포트", "환경(On-Premises, VPC)별 서버·서브넷 현황")
def _by_vpc(db: Session, real_only: bool) -> list[Section]:
    servers = _table(db, "servers", real_only=real_only)
    out = [_count_section("환경·서브넷별 요약", servers.rows, [("environment", "환경"), ("subnet", "서브넷")], "서버 수")]
    for env in sorted({r["environment"] for r in servers.rows if r["environment"]}):
        out.append(_table(db, "servers", env, real_only, SERVER_PDF, f_environment=env))
    return out


@_report("vuln_results", "취약점 진단 결과 리포트", "자산별 취약점 진단 결과(확정/추가 확인 필요 구분)")
def _vuln_results(db: Session, real_only: bool) -> list[Section]:
    f = _table(db, "findings", real_only=real_only, pdf_keys=FINDING_PDF, f_is_present="true")
    return [
        _count_section("위험도·판정별 요약", f.rows, [("severity", "위험도"), ("match_status", "판정"), ("status", "조치 상태")]),
        _table(db, "vulnerable_assets", real_only=real_only),
        f,
    ]


def _band(score) -> str:
    if score is None:
        return "점수 없음"
    for low, label in ((9.0, "9.0–10.0 (Critical)"), (7.0, "7.0–8.9 (High)"), (4.0, "4.0–6.9 (Medium)"), (0.1, "0.1–3.9 (Low)")):
        if score >= low:
            return label
    return "0.0 (None)"


@_report("by_cvss", "CVSS 위험도별 리포트", "CVSS 점수 구간별 미조치 취약점")
def _by_cvss(db: Session, real_only: bool) -> list[Section]:
    f = _table(db, "findings", "미조치 취약점(CVSS 순)", real_only, FINDING_PDF, f_is_present="true",
               f_status="open,in_progress", sort="cvss_score", order="desc")
    banded = [{**r, "band": _band(r.get("cvss_score"))} for r in f.rows]
    return [
        _count_section("CVSS 구간별 요약", banded, [("band", "CVSS 구간"), ("match_status", "판정")], "건수",
                       [("servers", "서버 수", _distinct("server_id")), ("cves", "CVE 수", _distinct("cve_id"))]),
        f,
    ]


@_report("open_vulns", "미조치 취약점 리포트", "조치되지 않은(open/in_progress) 취약점과 담당자·기한")
def _open_vulns(db: Session, real_only: bool) -> list[Section]:
    f = _table(db, "findings", "미조치 취약점", real_only,
               ["cve_id", "severity", "cvss_score", "hostname", "component_name", "component_version", "match_status",
                "fixed_version", "status", "assignee", "due_date", "data_source"],
               f_is_present="true", f_status="open,in_progress")
    return [
        _count_section("담당자·상태별 요약", f.rows, [("assignee", "담당자"), ("status", "조치 상태"), ("severity", "위험도")]),
        f,
    ]


@_report("agent_status", "Agent 설치 및 수집 현황 리포트", "Agent 상태, 미설치 서버, 최근 7일 수집 이력")
def _agent_status(db: Session, real_only: bool) -> list[Section]:
    agents = _table(db, "agents", real_only=real_only,
                    pdf_keys=["hostname", "environment", "health", "status", "version", "last_seen_at",
                              "last_collect_at", "last_error", "data_source"])
    return [
        _count_section("Agent 상태 요약", agents.rows, [("environment", "환경"), ("health", "상태")], "Agent 수"),
        agents,
        _table(db, "servers", "Agent 미설치 서버", real_only, SERVER_PDF, f_agent_health="none"),
        _table(db, "discovered_hosts", "미등록 서버(Agent 없음)", real_only, f_status="unmanaged"),
        _table(db, "collection_runs", "최근 7일 수집 이력", real_only,
               ["run_id", "hostname", "received_at", "status", "duration_ms", "integrity_verified", "changes_count",
                "data_source"], f_received_at__days=7),
    ]


def list_reports() -> list[dict]:
    return [
        {"id": r.id, "title": r.title, "description": r.description, "formats": ["xlsx", "pdf"]}
        for r in sorted(REPORTS.values(), key=lambda x: x.order)
    ]


# --------------------------------------------------------------------------
# Excel
# --------------------------------------------------------------------------
def _sheet_name(title: str, used: set[str]) -> str:
    base = "".join("-" if ch in '[]:*?/\\' else ch for ch in title)[:28] or "Sheet"
    name, i = base, 2
    while name in used:
        name, i = f"{base}_{i}", i + 1
    used.add(name)
    return name


def render_xlsx(rep: ReportDef, sections: list[Section], username: str | None, real_only: bool) -> bytes:
    wb = Workbook()
    wb.remove(wb.active)
    used: set[str] = set()
    for sec in sections:
        ws = wb.create_sheet(_sheet_name(sec.title, used))
        tables.write_sheet(ws, sec.columns, sec.rows)
    tables.info_sheet(
        wb, rep.title, username,
        [("설명", rep.description), ("샘플 데이터", "제외" if real_only else "포함(데이터 출처 열로 구분)")]
        + [(f"시트: {s.title}", f"{len(s.rows)}행" + (f" / {s.note}" if s.note else "")) for s in sections],
    )
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------
_FONT: str | None = None
_FONT_CANDIDATES = [
    r"C:\Windows\Fonts\malgun.ttf",
    "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
    "/usr/share/fonts/nanum/NanumGothic.ttf",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    "/System/Library/Fonts/Supplemental/AppleGothic.ttf",
]


def pdf_font() -> str:
    """Embeds a Korean TrueType font when one is installed; otherwise a built-in CID font."""
    global _FONT
    if _FONT:
        return _FONT
    for path in _FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                pdfmetrics.registerFont(TTFont("KoreanUI", path))
                _FONT = "KoreanUI"
                return _FONT
            except Exception:
                continue
    pdfmetrics.registerFont(UnicodeCIDFont("HYGothic-Medium"))
    _FONT = "HYGothic-Medium"
    return _FONT


_SEV_COLORS = {"Critical": "#B91C1C", "High": "#EA580C", "Medium": "#CA8A04", "Low": "#2563EB"}


def _pdf_text(v, ctype: str) -> str:
    if v is None or v == "":
        return "-"
    if isinstance(v, bool):
        return "Y" if v else "N"
    if ctype == "datetime" and hasattr(v, "strftime"):
        return v.strftime("%Y-%m-%d %H:%M")
    if ctype == "mb" and isinstance(v, (int, float)):
        return f"{v / 1024:.1f} GB" if v >= 1024 else f"{v} MB"
    if ctype == "gb" and isinstance(v, (int, float)):
        return f"{v:,.1f} GB"
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v)
    text = str(v)
    return text if len(text) <= 90 else text[:87] + "..."


def render_pdf(rep: ReportDef, sections: list[Section], username: str | None, real_only: bool) -> bytes:
    font = pdf_font()
    title_style = ParagraphStyle("t", fontName=font, fontSize=18, leading=24, textColor=colors.HexColor("#0F2747"))
    h_style = ParagraphStyle("h", fontName=font, fontSize=11.5, leading=16, textColor=colors.HexColor("#0F2747"), spaceBefore=6)
    meta_style = ParagraphStyle("m", fontName=font, fontSize=8.5, leading=12, textColor=colors.HexColor("#475569"))
    cell = ParagraphStyle("c", fontName=font, fontSize=6.8, leading=8.6, wordWrap="CJK")
    head = ParagraphStyle("ch", parent=cell, textColor=colors.white)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=10 * mm, rightMargin=10 * mm,
                            topMargin=12 * mm, bottomMargin=12 * mm, title=rep.title, author="Infra Inventory")
    width = landscape(A4)[0] - 20 * mm
    generated = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    story = [
        Paragraph(escape(rep.title), title_style),
        Spacer(1, 3 * mm),
        Paragraph(escape(rep.description), meta_style),
        Paragraph(escape(f"생성: {generated} · 생성자: {username or '-'} · 샘플 데이터: {'제외' if real_only else '포함'}"), meta_style),
        Paragraph("'데이터 출처'가 sample 인 행은 테스트용 샘플 데이터이며 실제 수집 데이터가 아닙니다.", meta_style),
        Spacer(1, 4 * mm),
    ]
    for idx, sec in enumerate(sections):
        cols = [c for c in sec.columns if (sec.pdf_keys is None or c[0] in sec.pdf_keys)]
        if sec.pdf_keys:
            cols.sort(key=lambda c: sec.pdf_keys.index(c[0]))
        cols = cols[:14]
        rows = sec.rows[:PDF_MAX_ROWS]
        if idx and len(rows) > 12:
            story.append(PageBreak())
        story.append(Paragraph(escape(f"{sec.title} ({len(sec.rows):,}건)"), h_style))
        if sec.note:
            story.append(Paragraph(escape(sec.note), meta_style))
        if len(sec.rows) > PDF_MAX_ROWS:
            story.append(Paragraph(f"PDF에는 상위 {PDF_MAX_ROWS:,}건만 표시합니다. 전체 내역은 Excel 리포트를 사용하세요.", meta_style))
        story.append(Spacer(1, 2 * mm))
        if not rows:
            story.append(Paragraph("해당 데이터가 없습니다.", meta_style))
            story.append(Spacer(1, 4 * mm))
            continue
        weights = []
        for key, label, ctype in cols:
            longest = max([len(label) * 1.6] + [len(_pdf_text(r.get(key), ctype)) for r in rows[:200]])
            weights.append(min(34.0, max(5.0, longest)))
        scale = width / sum(weights)
        data = [[Paragraph(escape(label), head) for _, label, _ in cols]]
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A5F")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 2.5), ("RIGHTPADDING", (0, 0), (-1, -1), 2.5),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]
        for r in rows:
            line = []
            for key, _, ctype in cols:
                text = escape(_pdf_text(r.get(key), ctype))
                if ctype == "severity" and r.get(key) in _SEV_COLORS:
                    text = f'<font color="{_SEV_COLORS[r[key]]}"><b>{text}</b></font>'
                elif key == "data_source" and r.get(key) == "sample":
                    text = f'<font color="#7C3AED">{text}</font>'
                line.append(Paragraph(text, cell))
            data.append(line)
        story.append(Table(data, colWidths=[w * scale for w in weights], repeatRows=1, style=TableStyle(style)))
        story.append(Spacer(1, 5 * mm))

    def footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont(font, 7.5)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.drawString(10 * mm, 6 * mm, f"{rep.title} · {generated}")
        canvas.drawRightString(landscape(A4)[0] - 10 * mm, 6 * mm, f"{canvas.getPageNumber()}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def generate(db: Session, report_id: str, fmt: str, username: str | None, real_only: bool = False) -> tuple[bytes, str, str]:
    rep = REPORTS.get(report_id)
    if rep is None:
        raise KeyError(report_id)
    sections = rep.build(db, real_only)
    stamp = utcnow().strftime("%Y%m%d_%H%M")
    if fmt == "pdf":
        return render_pdf(rep, sections, username, real_only), f"{rep.title}_{stamp}.pdf", "application/pdf"
    return (
        render_xlsx(rep, sections, username, real_only), f"{rep.title}_{stamp}.xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
