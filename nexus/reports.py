"""Report engine: technical & executive reports in HTML / PDF / JSON / CSV.

Every generated report is recorded in the `reports` table and signed:
    signature = HMAC-SHA256(server_secret, report_id + ":" + sha256(content))
Anyone holding the file can re-hash it and verify authenticity via the API.
Arabic PDFs are rendered with the bundled Noto Sans Arabic font (OFL 1.1).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import io
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import Asset, EvidenceRow, Project, ReportRow, Scan, Vulnerability
from .models import SEVERITY_RANK

L = {
    "ar": {
        "title_t": "تقرير فني", "title_e": "تقرير تنفيذي", "platform": "NEXUS Recon - منصة استطلاع أمني",
        "project": "المشروع", "generated": "وقت الإصدار", "findings": "النتائج", "assets": "الأصول",
        "severity": "الخطورة", "asset": "الأصل", "port": "المنفذ", "confidence": "الثقة",
        "verification": "التحقق", "risk": "المخاطر", "status": "الحالة", "description": "الوصف",
        "remediation": "الإصلاح", "retest": "إعادة الاختبار", "evidence": "الأدلة", "refs": "المراجع",
        "summary": "الملخص", "top_risks": "أعلى المخاطر", "recommendations": "التوصيات",
        "open": "مفتوحة", "resolved": "محلولة", "fp": "إيجابية كاذبة", "accepted": "مقبولة",
        "disclaimer": "أُجري هذا الاستطلاع على أصول ضمن النطاق المصرّح به فقط.",
        "sig_note": "التقرير موقّع بتوقيع HMAC؛ تحقق منه عبر واجهة API باستخدام معرّف التقرير وبصمة SHA-256.",
        "report_id": "معرّف التقرير", "collected": "وقت الجمع", "kind": "النوع",
        "rec1": "أغلق الثغرات الحرجة والعالية أولًا ثم أعد الفحص للتأكد من الإصلاح.",
        "rec2": "راجع الخدمات المكشوفة وقيّد الوصول إليها بجدران الحماية.",
        "rec3": "فعّل TLS الحديث ورؤوس الأمان على كل خدمات الويب.",
        "rec4": "جدول فحصًا دوريًا وراقب تقرير التغييرات لاكتشاف أي توسع في سطح الهجوم.",
        "status_line": "نتيجة مفتوحة", "pages": "صفحة",
    },
    "en": {
        "title_t": "Technical report", "title_e": "Executive report", "platform": "NEXUS Recon - security reconnaissance",
        "project": "Project", "generated": "Generated", "findings": "Findings", "assets": "Assets",
        "severity": "Severity", "asset": "Asset", "port": "Port", "confidence": "Confidence",
        "verification": "Verification", "risk": "Risk", "status": "Status", "description": "Description",
        "remediation": "Remediation", "retest": "Retest", "evidence": "Evidence", "refs": "References",
        "summary": "Summary", "top_risks": "Top risks", "recommendations": "Recommendations",
        "open": "open", "resolved": "resolved", "fp": "false positive", "accepted": "accepted",
        "disclaimer": "This reconnaissance ran against in-scope, authorized assets only.",
        "sig_note": "This report is HMAC-signed; verify it through the API with the report ID and its SHA-256 digest.",
        "report_id": "Report ID", "collected": "Collected", "kind": "Kind",
        "rec1": "Remediate critical and high findings first, then rescan to confirm the fix.",
        "rec2": "Review exposed services and restrict them with firewall rules.",
        "rec3": "Enable modern TLS and security headers on every web service.",
        "rec4": "Schedule periodic scans and watch the change report for attack-surface growth.",
        "status_line": "open finding", "pages": "page",
    },
}

_FONT_AR = Path(__file__).resolve().parent / "assets" / "fonts" / "NotoSansArabic-Regular.ttf"
_FONT_LAT = Path(__file__).resolve().parent / "assets" / "fonts" / "NotoSans-Regular.ttf"


def report_data(s: Session, project_id: str) -> dict:
    p = s.get(Project, project_id)
    assets = list(s.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.address)))
    vulns = list(s.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)))
    vulns.sort(key=lambda v: (-SEVERITY_RANK[v.severity], -v.risk_score, v.asset_label))
    ev = {}
    for e in s.scalars(select(EvidenceRow).join(Vulnerability, EvidenceRow.vulnerability_id == Vulnerability.id)
                       .where(Vulnerability.project_id == project_id)):
        ev.setdefault(e.vulnerability_id, []).append({"kind": e.kind, "data": e.data[:500],
                                                      "source": e.source, "collected_at": e.collected_at})
    scans = s.scalars(select(func.count(Scan.id)).where(Scan.project_id == project_id, Scan.status == "completed")).one()
    sev = {k: 0 for k in SEVERITY_RANK}
    status = {"open": 0, "resolved": 0, "false_positive": 0, "accepted": 0}
    for v in vulns:
        if v.status == "open":
            sev[v.severity] += 1
        status[v.status] = status.get(v.status, 0) + 1
    return {
        "project": {"id": p.id, "name": p.name, "description": p.description or ""},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "assets_total": len(assets), "assets_active": sum(a.status == "active" for a in assets),
        "scans_completed": scans, "severity": sev, "status": status,
        "assets": [{"address": a.address, "hostnames": a.hostnames, "risk_score": a.risk_score, "status": a.status} for a in assets],
        "findings": [{"id": v.id, "asset": v.asset_label, "port": v.port, "severity": v.severity,
                      "confidence": v.confidence, "verification": v.verification, "risk_score": v.risk_score,
                      "status": v.status, "title": v.title, "description": v.description,
                      "remediation": v.remediation, "retest": v.retest, "refs": v.refs,
                      "first_seen": v.first_seen.isoformat(), "last_seen": v.last_seen.isoformat(),
                      "evidence": ev.get(v.id, [])} for v in vulns],
    }


# ---------------------------------------------------------------- HTML
_CSS = ("body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;margin:32px;color:#101828;background:#fff}"
        "h1{color:#2455e6;margin:0}h2{border-bottom:2px solid #e4e7ec;padding-bottom:4px;margin-top:28px}"
        "table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #d0d5dd;padding:6px 10px;text-align:start;font-size:14px}"
        "th{background:#f2f4f7}.meta{color:#667085;font-size:14px}.sev{padding:2px 10px;border-radius:10px;color:#fff;font-size:12px}"
        ".critical{background:#b42318}.high{background:#e04e16}.medium{background:#d99100}.low{background:#0e9384}.info{background:#475467}"
        ".card{border:1px solid #e4e7ec;border-radius:8px;padding:16px;margin:12px 0;page-break-inside:avoid}"
        ".foot{margin-top:32px;color:#98a2b3;font-size:12px;border-top:1px solid #e4e7ec;padding-top:8px}"
        "pre{background:#f9fafb;border:1px solid #e4e7ec;padding:8px;border-radius:6px;white-space:pre-wrap;font-size:12px}")


def render_html(d: dict, kind: str, lang: str, report_id: str = "") -> str:
    t = L[lang]
    rtl = lang == "ar"
    e = html.escape
    sev = d["severity"]
    rows = "".join(
        f"<tr><td><span class='sev {v['severity']}'>{e(v['severity'])}</span></td><td>{e(v['asset'])}{':' + str(v['port']) if v['port'] else ''}</td>" +
        (f"<td>{e(v['title'])}</td><td>{e(v['confidence'])}</td><td>{e(v['verification'])}</td><td>{v['risk_score']}</td><td>{e(v['status'])}</td></tr>")
        for v in d["findings"])
    parts = [(f"<html dir={'rtl' if rtl else 'ltr'} lang='{lang}'><head><meta charset='utf-8'><style>{_CSS}</style>"
              f"<title>{e(d['project']['name'])} - {e(t['title_t'] if kind == 'technical' else t['title_e'])}</title></head><body>"),
             f"<h1>NEXUS Recon</h1><div class='meta'>{e(t['title_t'] if kind == 'technical' else t['title_e'])}</div>",
             (f"<p><b>{t['project']}:</b> {e(d['project']['name'])} &nbsp; <b>{t['generated']}:</b> {d['generated_at']} &nbsp; "
              f"<b>{t['assets']}:</b> {d['assets_active']}/{d['assets_total']} &nbsp; <b>{t['findings']}:</b> {sum(sev.values())} {t['open']}</p>"),
             f"<h2>{t['severity']}</h2><table><tr>" + "".join(f"<th><span class='sev {k}'>{k}</span></th>" for k in sev) + "</tr><tr>"
             + "".join(f"<td>{n}</td>" for n in sev.values()) + "</tr></table>"]
    if kind == "executive":
        top = d["findings"][:10]
        parts.append(f"<h2>{t['top_risks']}</h2><table><tr><th>{t['severity']}</th><th>{t['asset']}</th><th>{t['findings']}</th><th>{t['risk']}</th></tr>"
                     + "".join(f"<tr><td><span class='sev {v['severity']}'>{v['severity']}</span></td><td>{e(v['asset'])}</td><td>{e(v['title'])}</td><td>{v['risk_score']}</td></tr>" for v in top)
                     + "</table>")
        parts.append(f"<h2>{t['recommendations']}</h2><ol>" + "".join(f"<li>{t[k]}</li>" for k in ("rec1", "rec2", "rec3", "rec4")) + "</ol>")
    else:
        parts.append(f"<h2>{t['findings']}</h2><table><tr><th>{t['severity']}</th><th>{t['asset']}</th><th>{t['findings']}</th>"
                     f"<th>{t['confidence']}</th><th>{t['verification']}</th><th>{t['risk']}</th><th>{t['status']}</th></tr>{rows}</table>")
        for v in d["findings"]:
            evx = "".join(f"<pre>{e(x['data'])}</pre><div class='meta'>{e(x['kind'])} · {e(x['source'])} · {t['collected']}: {e(x['collected_at'])}</div>"
                          for x in v["evidence"])
            refs = " ".join(f"<a href='{e(r)}'>{e(r)}</a>" for r in v["refs"])
            parts.append(f"<div class='card'><h3><span class='sev {v['severity']}'>{v['severity']}</span> {e(v['title'])}</h3>"
                         f"<p class='meta'>{e(v['asset'])}{':' + str(v['port']) if v['port'] else ''} · {t['confidence']}: {e(v['confidence'])} · "
                         f"{t['verification']}: {e(v['verification'])} · {t['risk']}: {v['risk_score']}</p>"
                         f"<p><b>{t['description']}:</b> {e(v['description'])}</p>"
                         f"<p><b>{t['remediation']}:</b> {e(v['remediation'])}</p>"
                         + (f"<p><b>{t['retest']}:</b> <code>{e(v['retest'])}</code></p>" if v["retest"] else "")
                         + (f"<p><b>{t['evidence']}:</b></p>{evx}" if evx else "")
                         + (f"<p><b>{t['refs']}:</b> {refs}</p>" if refs else "") + "</div>")
    parts.append(f"<div class='foot'>{t['disclaimer']}<br>{t['sig_note']}<br>{t['report_id']}: {report_id}</div></body></html>")
    return "".join(parts)


# ---------------------------------------------------------------- PDF
def _shape(txt: str, lang: str) -> str:
    def _ar(ch: str) -> bool:
        o = ord(ch)
        return 0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0xFB50 <= o <= 0xFDFF or 0xFE70 <= o <= 0xFEFF
    if lang != "ar" or not any(_ar(ch) for ch in txt):
        return txt
    import arabic_reshaper
    from bidi.algorithm import get_display
    return get_display(arabic_reshaper.reshape(txt))


def render_pdf(d: dict, kind: str, lang: str, report_id: str = "") -> bytes:
    import re

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    font = "Helvetica"
    lat_font = "Helvetica"
    if _FONT_AR.is_file():
        pdfmetrics.registerFont(TTFont("NotoAr", str(_FONT_AR)))
        font = "NotoAr"
    if _FONT_LAT.is_file():
        pdfmetrics.registerFont(TTFont("NotoLat", str(_FONT_LAT)))
        lat_font = "NotoLat"
    from xml.sax.saxutils import escape as _esc  # nosec B406 - string escaping only, no XML parsing
    t = L[lang]
    rtl = lang == "ar"
    _lat_run = re.compile(r"[!-~][!-~ ]*")          # printable ASCII runs (keep spaces inside the run)
    def sh(x):
        out = _shape(_esc(str(x)), lang)
        if lat_font != font:                         # route Latin runs to the Latin font
            out = _lat_run.sub(lambda m: f'<font name="{lat_font}">{m.group(0)}</font>', out)
        return out
    sev_col = {"critical": "#b42318", "high": "#e04e16", "medium": "#d99100", "low": "#0e9384", "info": "#475467"}
    base = ParagraphStyle("b", fontName=font, fontSize=10, leading=15, alignment=2 if rtl else 0)
    h1 = ParagraphStyle("h1", parent=base, fontSize=20, textColor=colors.HexColor("#2455e6"), spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=base, fontSize=14, spaceBefore=14, spaceAfter=6, textColor=colors.HexColor("#101828"))
    meta = ParagraphStyle("m", parent=base, textColor=colors.HexColor("#667085"), fontSize=9)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    story = [Paragraph(sh("NEXUS Recon"), h1), Paragraph(sh(t["title_t"] if kind == "technical" else t["title_e"]), h2),
             Paragraph(sh(f"{t['project']}: {d['project']['name']}"), base),
             Paragraph(sh(f"{t['generated']}: {d['generated_at']}  |  {t['assets']}: {d['assets_active']}/{d['assets_total']}  |  "
                          f"{t['findings']}: {sum(d['severity'].values())} {t['open']}"), base), Spacer(1, 8)]

    def tbl(header, rows, widths=None):
        data = [[Paragraph(sh(c), meta) for c in header]] + [[Paragraph(sh(c), base) for c in r] for r in rows]
        tb = Table(data, colWidths=widths, repeatRows=1)
        tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f2f4f7")),
                                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d0d5dd")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return tb

    story.append(Paragraph(sh(t["severity"]), h2))
    story.append(tbl(list(d["severity"]), [[str(n) for n in d["severity"].values()]]))
    story.append(Spacer(1, 6))
    findings = d["findings"] if kind == "technical" else d["findings"][:15]
    hdr = [t["severity"], t["asset"], t["port"], t["findings"], t["confidence"], t["risk"], t["status"]]
    rows = [[v["severity"], v["asset"], str(v["port"] or ""), v["title"], v["confidence"], str(v["risk_score"]), v["status"]] for v in findings]
    story.append(Paragraph(sh(t["top_risks"] if kind == "executive" else t["findings"]), h2))
    story.append(tbl(hdr, rows, widths=[20 * mm, 30 * mm, 16 * mm, 64 * mm, 18 * mm, 12 * mm, 16 * mm]))
    if kind == "executive":
        story.append(Paragraph(sh(t["recommendations"]), h2))
        for k in ("rec1", "rec2", "rec3", "rec4"):
            story.append(Paragraph(sh("• " + t[k]), base))
    else:
        story.append(Spacer(1, 10))
        for v in d["findings"][:40]:
            story.append(Paragraph(sh(f"[{v['severity']}] {v['title']}"), h2))
            story.append(Paragraph(sh(f"{v['asset']}{':' + str(v['port']) if v['port'] else ''} | {t['confidence']}: {v['confidence']} | "
                                      f"{t['verification']}: {v['verification']} | {t['risk']}: {v['risk_score']}"), meta))
            story.append(Paragraph(sh(f"{t['description']}: {v['description']}"), base))
            story.append(Paragraph(sh(f"{t['remediation']}: {v['remediation']}"), base))
            if v["retest"]:
                story.append(Paragraph(sh(f"{t['retest']}: {v['retest']}"), base))
            for x in v["evidence"][:3]:
                story.append(Paragraph(sh(f"{t['evidence']} ({x['kind']}, {t['collected']}: {x['collected_at']}): {x['data'][:300]}"), meta))
            story.append(Spacer(1, 4))
    story.append(Spacer(1, 14))
    story.append(Paragraph(sh(t["disclaimer"]), meta))
    story.append(Paragraph(sh(t["sig_note"]), meta))
    story.append(Paragraph(f"{sh(t['report_id'])}: {report_id}", meta))
    doc.build(story)
    return buf.getvalue()


# ---------------------------------------------------------------- signing & records
def sign(secret: str, report_id: str, sha256_hex: str) -> str:
    return hmac.new(secret.encode(), f"{report_id}:{sha256_hex}".encode(), hashlib.sha256).hexdigest()


def issue(s: Session, secret: str, project_id: str, kind: str, fmt: str, lang: str, actor: str,
          content: bytes, findings: int, report_id: str | None = None) -> ReportRow:
    r = ReportRow(project_id=project_id, kind=kind, fmt=fmt, lang=lang, created_by=actor,
               sha256=hashlib.sha256(content).hexdigest(), findings=findings)
    if report_id:
        r.id = report_id
    s.add(r)
    s.flush()                                   # assigns r.id
    r.signature = sign(secret, r.id, r.sha256)
    s.commit()
    return r


def verify(s: Session, secret: str, report_id: str, sha256_hex: str) -> dict:
    r = s.get(ReportRow, report_id)
    if not r:
        return {"found": False, "authentic": False}
    expected = sign(secret, r.id, sha256_hex)
    ok = hmac.compare_digest(expected, r.signature) and sha256_hex == r.sha256
    return {"found": True, "authentic": ok, "kind": r.kind, "fmt": r.fmt, "lang": r.lang,
            "created_by": r.created_by, "created_at": r.created_at.isoformat()}
