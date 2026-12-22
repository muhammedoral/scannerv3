import html
import io
import json
import logging
import re
import smtplib
import textwrap
import threading
import zipfile
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from app.config import settings

logger = logging.getLogger(__name__)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
MAX_EMAIL_ATTACHMENT_BYTES = 15 * 1024 * 1024

_STATUS_META: dict[str, tuple[str, str]] = {
    "completed": ("Denetim Tamamlandı", "#059669"),
    "cancelled": ("Tarama İptal Edildi", "#d97706"),
    "failed": ("Tarama Hatayla Sonlandı", "#e11d48"),
    "blocked": ("Politika Nedeniyle Engellendi", "#e11d48"),
}

_DEJAVU_FONT_CANDIDATES: tuple[tuple[str, str], ...] = (
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    (
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    ),
)

_ASCII_MAP = str.maketrans(
    {
        "ç": "c",
        "Ç": "C",
        "ğ": "g",
        "Ğ": "G",
        "ı": "i",
        "İ": "I",
        "ö": "o",
        "Ö": "O",
        "ş": "s",
        "Ş": "S",
        "ü": "u",
        "Ü": "U",
        "—": "-",
        "–": "-",
        "•": "*",
        "“": '"',
        "”": '"',
        "’": "'",
        "‘": "'",
        "…": "...",
    }
)


def normalize_email(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if not cleaned or len(cleaned) > 254 or "\r" in cleaned or "\n" in cleaned:
        return None
    if not _EMAIL_RE.fullmatch(cleaned):
        return None
    return cleaned


def _to_ascii_safe(text: str) -> str:
    return text.translate(_ASCII_MAP).encode("ascii", errors="ignore").decode("ascii")


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pure_python_pdf(lines: Sequence[tuple[str, bool]]) -> bytes:
    """Harici kütüphane olmadan geçerli çok sayfalı PDF 1.4 üretir."""
    page_width = 595
    page_height = 842
    margin_x = 45
    top_y = 795
    bottom_y = 55
    line_height = 14

    pages: list[list[str]] = []
    current_ops: list[str] = []
    y = top_y

    for raw_text, is_bold in lines:
        safe = _to_ascii_safe(raw_text)
        wrap_width = 76 if is_bold else 88
        wrapped = textwrap.wrap(safe, width=wrap_width) or [""]
        font_tag = "/F2" if is_bold else "/F1"
        font_size = 11 if is_bold else 9

        for segment in wrapped:
            if y < bottom_y:
                pages.append(current_ops)
                current_ops = []
                y = top_y
            escaped = _pdf_escape(segment)
            current_ops.append(
                f"BT {font_tag} {font_size} Tf {margin_x} {y} Td ({escaped}) Tj ET"
            )
            y -= line_height
        if is_bold:
            y -= 2

    if current_ops or not pages:
        pages.append(current_ops)

    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    ]

    page_obj_ids: list[int] = []
    for page_ops in pages:
        stream_bytes = ("\n".join(page_ops) + "\n").encode("ascii", errors="ignore")
        content_id = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream"
        )
        page_id = len(objects) + 1
        page_obj_ids.append(page_id)
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>".encode(
        "ascii"
    )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def _find_dejavu_fonts() -> tuple[str, str] | None:
    for regular, bold in _DEJAVU_FONT_CANDIDATES:
        if Path(regular).is_file():
            return regular, bold if Path(bold).is_file() else regular
    return None


def _build_fpdf_turkish_pdf(
    *,
    scan_id: str,
    target_url: str,
    status_label: str,
    progress: int,
    message: str,
    security_score: int | None,
    risk_level: str | None,
    executive_summary: str | None,
    detected_stack: Sequence[str],
    findings: Sequence[Mapping[str, Any]],
    engines: Sequence[Mapping[str, Any]],
) -> bytes | None:
    try:
        import importlib

        fpdf_module = importlib.import_module("fpdf")
        pdf_cls = getattr(fpdf_module, "FPDF", None)
        if pdf_cls is None:
            return None
    except Exception:
        return None

    try:
        pdf = pdf_cls()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        fonts = _find_dejavu_fonts()
        if fonts is not None:
            regular_path, bold_path = fonts
            pdf.add_font("DejaVu", "", regular_path)
            pdf.add_font("DejaVu", "B", bold_path)
            family = "DejaVu"
            use_ascii = False
        else:
            family = "Helvetica"
            use_ascii = True

        def clean(val: Any) -> str:
            s = str(val or "").replace("\r", "")
            return _to_ascii_safe(s) if use_ascii else s

        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
        score_str = f"{security_score}/100" if security_score is not None else "-"
        risk_str = risk_level or "Değerlendirildi"

        pdf.set_fill_color(15, 23, 42)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font(family, "B", 14)
        pdf.cell(
            0,
            10,
            clean(
                "BERSEZ GUVENLIK DENETIM RAPORU"
                if use_ascii
                else "BERSEZ GÜVENLİK DENETİM RAPORU"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
            fill=True,
        )
        pdf.set_font(family, "", 10)
        pdf.cell(
            0,
            7,
            clean(f"Hedef: {target_url}  |  ID: {scan_id[:12]}  |  {now_str}"),
            new_x="LMARGIN",
            new_y="NEXT",
            fill=True,
        )
        pdf.ln(4)

        pdf.set_text_color(15, 23, 42)
        pdf.set_font(family, "B", 11)
        pdf.cell(
            0,
            8,
            clean(
                f"Durum: {status_label} (%{progress})  |  Skor: {score_str}  |  "
                f"ISO 27005 Risk: {risk_str}  |  Bulgu: {len(findings)}"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font(family, "", 9)
        pdf.multi_cell(0, 5, clean(message))
        if detected_stack:
            pdf.multi_cell(
                0,
                5,
                clean("Tespit Edilen Teknoloji Yığını: " + ", ".join(detected_stack[:10])),
            )
        pdf.ln(3)

        if executive_summary:
            pdf.set_font(family, "B", 11)
            pdf.cell(0, 7, clean("YÖNETİCİ ÖZETİ"), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font(family, "", 9)
            pdf.multi_cell(0, 5, clean(executive_summary))
            pdf.ln(3)

        pdf.set_font(family, "B", 11)
        pdf.cell(
            0,
            7,
            clean(f"TESPİT EDİLEN ZAFİYETLER VE ÇÖZÜM KODLARI ({len(findings)})"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        if not findings:
            pdf.set_font(family, "", 9)
            pdf.multi_cell(0, 5, clean("Raporlanan zafiyet bulgusu bulunmamaktadır."))
        else:
            for idx, item in enumerate(findings, start=1):
                sev = str(item.get("severity", "unknown")).upper()
                title = str(item.get("title", "Bulgu"))
                owasp = str(item.get("owasp_category", "-"))
                tool = str(item.get("source_tool", "-"))
                loc = str(item.get("location", "-"))
                desc = str(item.get("description", ""))
                impact = str(item.get("impact", ""))
                rem_code = str(item.get("remediation_code") or "").strip()
                cia = (
                    f"Olasılık: {item.get('risk_likelihood', '-')} | "
                    f"İşleme: {item.get('risk_treatment', '-')} | "
                    f"Gizlilik: {item.get('confidentiality_impact', '-')} | "
                    f"Bütünlük: {item.get('integrity_impact', '-')} | "
                    f"Erişilebilirlik: {item.get('availability_impact', '-')}"
                )
                pdf.set_font(family, "B", 10)
                pdf.multi_cell(0, 6, clean(f"{idx}. [{sev}] {title}"))
                pdf.set_font(family, "", 8)
                pdf.multi_cell(0, 5, clean(f"OWASP: {owasp} | Motor: {tool} | Konum: {loc}"))
                pdf.multi_cell(0, 5, clean(cia))
                if impact:
                    pdf.multi_cell(0, 5, clean(f"Etki: {impact}"))
                if desc:
                    pdf.multi_cell(0, 5, clean(desc))
                raw_short = item.get("short_term_actions")
                if isinstance(raw_short, list) and raw_short:
                    actions_text = "; ".join(str(a) for a in raw_short[:4])
                    pdf.multi_cell(0, 5, clean(f"Kısa Vadeli Aksiyon: {actions_text}"))
                if rem_code:
                    pdf.set_font(family, "B", 8)
                    pdf.cell(0, 5, clean("Önerilen Çözüm Kodu:"), new_x="LMARGIN", new_y="NEXT")
                    pdf.set_fill_color(241, 245, 249)
                    pdf.set_font("Courier", "", 8)
                    pdf.multi_cell(0, 4, _to_ascii_safe(rem_code[:2000]), fill=True)
                    pdf.set_font(family, "", 8)
                pdf.ln(3)

        if engines:
            pdf.ln(2)
            pdf.set_font(family, "B", 11)
            pdf.cell(0, 7, clean("MOTOR TELEMETRİ ÖZETİ"), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font(family, "", 8)
            for eng in engines:
                tool_name = str(eng.get("tool_name", "-"))
                eng_status = str(eng.get("status", "-"))
                eng_findings = eng.get("findings")
                count = len(eng_findings) if isinstance(eng_findings, list) else 0
                raw_sum = eng.get("raw_summary")
                eng_msg = (
                    str(raw_sum.get("message", ""))
                    if isinstance(raw_sum, Mapping)
                    else ""
                )
                pdf.multi_cell(
                    0,
                    5,
                    clean(f"- {tool_name} [{eng_status}] ({count} ham bulgu): {eng_msg}"),
                )

        raw_out = pdf.output()
        if isinstance(raw_out, (bytes, bytearray)):
            return bytes(raw_out)
        if isinstance(raw_out, str):
            return raw_out.encode("latin-1", errors="ignore")
        return None
    except Exception as exc:
        logger.warning("fpdf2 PDF üretimi başarısız oldu, yerleşik PDF'e dönülüyor: %s", exc)
        return None


def _build_report_pdf_bytes(
    *,
    scan_id: str,
    target_url: str,
    status_label: str,
    progress: int,
    message: str,
    security_score: int | None,
    risk_level: str | None,
    executive_summary: str | None,
    detected_stack: Sequence[str],
    findings: Sequence[Mapping[str, Any]],
    engines: Sequence[Mapping[str, Any]],
) -> bytes:
    fpdf_bytes = _build_fpdf_turkish_pdf(
        scan_id=scan_id,
        target_url=target_url,
        status_label=status_label,
        progress=progress,
        message=message,
        security_score=security_score,
        risk_level=risk_level,
        executive_summary=executive_summary,
        detected_stack=detected_stack,
        findings=findings,
        engines=engines,
    )
    if fpdf_bytes:
        return fpdf_bytes

    now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    score_str = f"{security_score}/100" if security_score is not None else "-"
    lines: list[tuple[str, bool]] = [
        ("BERSEZ GUVENLIK DENETIM RAPORU", True),
        (f"Hedef: {target_url}", False),
        (f"Tarama ID: {scan_id[:12]} | Tarih: {now_str}", False),
        (
            f"Durum: {status_label} (%{progress}) | Skor: {score_str} | "
            f"ISO 27005 Risk: {risk_level or '-'} | Toplam Bulgu: {len(findings)}",
            True,
        ),
        (message, False),
    ]
    if detected_stack:
        lines.append(("Tespit Edilen Teknoloji Yigini: " + ", ".join(detected_stack[:10]), False))
    lines.append(("", False))

    if executive_summary:
        lines.append(("YONETICI OZETI", True))
        lines.append((executive_summary, False))
        lines.append(("", False))

    lines.append((f"TESPIT EDILEN ZAFIYETLER VE COZUM KODLARI ({len(findings)})", True))
    if not findings:
        lines.append(("Raporlanan zafiyet bulgusu bulunmamaktadir.", False))
    else:
        for idx, item in enumerate(findings, start=1):
            sev = str(item.get("severity", "unknown")).upper()
            title = str(item.get("title", "Bulgu"))
            lines.append((f"{idx}. [{sev}] {title}", True))
            lines.append(
                (
                    f"OWASP: {item.get('owasp_category', '-')} | "
                    f"Motor: {item.get('source_tool', '-')} | "
                    f"Konum: {item.get('location', '-')}",
                    False,
                )
            )
            lines.append(
                (
                    f"Olasilik: {item.get('risk_likelihood', '-')} | "
                    f"Isleme: {item.get('risk_treatment', '-')} | "
                    f"CIA: G={item.get('confidentiality_impact', '-')}, "
                    f"B={item.get('integrity_impact', '-')}, "
                    f"E={item.get('availability_impact', '-')}",
                    False,
                )
            )
            if item.get("impact"):
                lines.append((f"Etki: {item.get('impact')}", False))
            if item.get("description"):
                lines.append((str(item.get("description")), False))
            raw_short = item.get("short_term_actions")
            if isinstance(raw_short, list) and raw_short:
                lines.append(
                    ("Kisa Vadeli Aksiyon: " + "; ".join(str(a) for a in raw_short[:4]), False)
                )
            rem_code = str(item.get("remediation_code") or "").strip()
            if rem_code:
                lines.append(("Onerilen Cozum Kodu:", True))
                for code_line in rem_code[:2000].splitlines():
                    lines.append((f"  {code_line}", False))
            lines.append(("", False))

    if engines:
        lines.append(("MOTOR TELEMETRI OZETI", True))
        for eng in engines:
            tool_name = str(eng.get("tool_name", "-"))
            eng_status = str(eng.get("status", "-"))
            eng_findings = eng.get("findings")
            count = len(eng_findings) if isinstance(eng_findings, list) else 0
            raw_sum = eng.get("raw_summary")
            eng_msg = str(raw_sum.get("message", "")) if isinstance(raw_sum, Mapping) else ""
            lines.append((f"- {tool_name} [{eng_status}] ({count} ham bulgu): {eng_msg}", False))

    return _build_pure_python_pdf(lines)


def _build_artifacts_zip_bytes(
    report_data: Mapping[str, Any] | None,
    engines: Sequence[Mapping[str, Any]],
) -> bytes | None:
    if not report_data and not engines:
        return None
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        if report_data:
            zf.writestr(
                "ozet-rapor/rapor.json",
                json.dumps(report_data, ensure_ascii=False, indent=2),
            )
        for idx, eng in enumerate(engines, start=1):
            raw_tool = str(eng.get("tool_name") or f"motor-{idx}").strip()
            safe_folder = "".join(
                ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in raw_tool
            )
            zf.writestr(
                f"{safe_folder}/{safe_folder}-ham.json",
                json.dumps(eng, ensure_ascii=False, indent=2),
            )
            raw_summary = eng.get("raw_summary")
            if isinstance(raw_summary, Mapping) and isinstance(raw_summary.get("raw_xml"), str):
                zf.writestr(f"{safe_folder}/{safe_folder}-ham.xml", raw_summary["raw_xml"])
    return buf.getvalue()


def _build_email_bodies(
    *,
    scan_id: str,
    target_url: str,
    status: str,
    progress: int,
    message: str,
    security_score: int | None,
    risk_level: str | None,
    findings_count: int | None,
    executive_summary: str | None,
    top_findings: Sequence[Mapping[str, Any]] | None,
    attached_files: Sequence[str],
) -> tuple[str, str]:
    status_label, badge_color = _STATUS_META.get(status, (status.upper(), "#0284c7"))
    now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M UTC")
    score_str = f"{security_score}/100" if security_score is not None else "Hesaplanmadı"
    risk_str = risk_level or "Belirtilmedi"
    count_str = str(findings_count) if findings_count is not None else "-"

    lines = [
        f"BERSEZ Güvenlik Denetim Bildirimi — {status_label}",
        f"Hedef: {target_url}",
        f"Tarama ID: {scan_id[:12]}",
        f"Durum: {status_label} (%{progress})",
        f"Tarih: {now_str}",
        f"Güvenlik Skoru: {score_str} | Risk Seviyesi: {risk_str} | Bulgu Sayısı: {count_str}",
        f"Açıklama: {message}",
    ]
    if attached_files:
        lines.append(f"Ekli Dosyalar: {', '.join(attached_files)}")
    if executive_summary:
        lines.extend(["", "YÖNETİCİ ÖZETİ:", executive_summary])
    if top_findings:
        lines.extend(["", "ÖNE ÇIKAN BULGULAR:"])
        for idx, item in enumerate(top_findings[:8], start=1):
            lines.append(
                f"{idx}. [{str(item.get('severity', '')).upper()}] {item.get('title', 'Bulgu')}"
            )
    plain_body = "\n".join(lines)

    findings_html = ""
    if top_findings:
        items_html = "".join(
            f"<li style='margin-bottom:6px;'><strong>[{html.escape(str(item.get('severity', '')).upper())}]</strong> "
            f"{html.escape(str(item.get('title', 'Bulgu')))}</li>"
            for item in top_findings[:8]
        )
        findings_html = f"""
        <div style="margin-top:16px;">
          <div style="font-size:12px;font-weight:700;color:#475569;margin-bottom:6px;">ÖNE ÇIKAN BULGULAR</div>
          <ul style="margin:0;padding-left:18px;font-size:13px;color:#1e293b;">{items_html}</ul>
        </div>
        """

    attachments_html = (
        "<div style='margin-top:14px;padding:10px 12px;background:#eff6ff;border:1px solid #bfdbfe;"
        "border-radius:8px;font-size:12.5px;color:#1e3a8a;'>"
        f"<strong>Ekli Rapor ve Ham Veriler:</strong> {html.escape(', '.join(attached_files))}</div>"
        if attached_files
        else ""
    )

    summary_html = (
        f"<div style='margin-top:14px;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font-size:13px;line-height:1.55;color:#1e293b;'>"
        f"<strong>Yönetici Özeti:</strong><br/>{html.escape(executive_summary)}</div>"
        if executive_summary
        else ""
    )

    html_body = f"""
    <html>
      <body style="font-family:Segoe UI,Arial,sans-serif;background:#f1f5f9;padding:20px;color:#0f172a;">
        <div style="max-width:640px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #cbd5e1;overflow:hidden;">
          <div style="background:#0f172a;color:#ffffff;padding:18px 22px;">
            <div style="font-size:11px;letter-spacing:1.4px;color:#38bdf8;font-weight:700;">BERSEZ GÜVENLİK PLATFORMU</div>
            <div style="font-size:19px;font-weight:700;margin-top:4px;">{html.escape(target_url)}</div>
          </div>
          <div style="padding:20px 22px;">
            <span style="display:inline-block;padding:4px 10px;border-radius:99px;background:{badge_color};color:#ffffff;font-size:12px;font-weight:700;">
              {html.escape(status_label)} (%{progress})
            </span>
            <table style="width:100%;border-collapse:collapse;margin-top:14px;font-size:13px;">
              <tr><td style="padding:6px 0;color:#64748b;">Tarama ID</td><td style="padding:6px 0;font-weight:600;">{html.escape(scan_id[:12])}</td></tr>
              <tr><td style="padding:6px 0;color:#64748b;">Güvenlik Skoru</td><td style="padding:6px 0;font-weight:700;">{html.escape(score_str)}</td></tr>
              <tr><td style="padding:6px 0;color:#64748b;">ISO 27005 Risk Seviyesi</td><td style="padding:6px 0;font-weight:700;">{html.escape(risk_str)}</td></tr>
              <tr><td style="padding:6px 0;color:#64748b;">Toplam Bulgu</td><td style="padding:6px 0;font-weight:600;">{html.escape(count_str)}</td></tr>
              <tr><td style="padding:6px 0;color:#64748b;">Tarih</td><td style="padding:6px 0;">{html.escape(now_str)}</td></tr>
            </table>
            <p style="margin-top:14px;font-size:13px;color:#334155;">{html.escape(message)}</p>
            {attachments_html}
            {summary_html}
            {findings_html}
          </div>
        </div>
      </body>
    </html>
    """
    return plain_body, html_body


def _send_smtp_sync(
    subject: str,
    plain_body: str,
    html_body: str,
    recipient: str,
    attachments: Sequence[tuple[str, str, str, bytes]],
) -> tuple[bool, str]:
    password = (
        settings.smtp_password.get_secret_value().strip()
        if settings.smtp_password is not None
        else ""
    )
    sender = (settings.smtp_from_email or settings.smtp_username or "").strip()
    username = (settings.smtp_username or "").strip()
    if not sender or not username or not password:
        detail = "SMTP_USERNAME, SMTP_PASSWORD veya SMTP_FROM_EMAIL eksik."
        logger.warning("E-posta gönderimi atlandı: %s", detail)
        return False, detail

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"BERSEZ Güvenlik <{sender}>"
    msg["To"] = recipient
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    for filename, maintype, subtype, payload in attachments:
        msg.add_attachment(
            payload,
            maintype=maintype,
            subtype=subtype,
            filename=filename,
        )

    try:
        if settings.smtp_port == 465:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=25) as server:
                server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=25) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(username, password)
                server.send_message(msg)
        detail = f"E-posta başarıyla gönderildi -> {recipient}"
        logger.info("BERSEZ bildirim e-postası gönderildi: %s -> %s", subject, recipient)
        return True, detail
    except Exception as exc:
        detail = f"SMTP gönderim hatası ({type(exc).__name__}): {exc}"
        logger.warning("E-posta gönderimi başarısız oldu (%s): %s", recipient, detail)
        return False, detail


def send_scan_notification(
    *,
    scan_id: str,
    target_url: str,
    status: str,
    progress: int,
    message: str,
    recipient: str | None,
    security_score: int | None = None,
    risk_level: str | None = None,
    findings_count: int | None = None,
    executive_summary: str | None = None,
    top_findings: Sequence[Mapping[str, Any]] | None = None,
    report_data: Mapping[str, Any] | None = None,
    partial_engines: Sequence[Mapping[str, Any]] | None = None,
    async_send: bool = True,
) -> tuple[bool, str]:
    if not settings.smtp_enabled:
        detail = "SMTP_ENABLED=false; .env veya docker-compose.yml içinde SMTP_ENABLED=true tanımlı değil."
        logger.warning("E-posta gönderimi atlandı: %s", detail)
        return False, detail

    clean_recipient = normalize_email(recipient)
    if clean_recipient is None:
        detail = f"Geçersiz veya boş alıcı e-posta adresi: {recipient!r}"
        logger.warning("E-posta gönderimi atlandı: %s", detail)
        return False, detail

    status_label = _STATUS_META.get(status, (status.upper(), "#0284c7"))[0]
    score_tag = f" [Skor: {security_score}/100]" if security_score is not None else ""
    subject = f"[BERSEZ] {status_label}: {target_url}{score_tag}"

    engines_list: list[Mapping[str, Any]] = []
    raw_engines = report_data.get("engines") if isinstance(report_data, Mapping) else None
    if isinstance(raw_engines, list):
        engines_list = [e for e in raw_engines if isinstance(e, Mapping)]
    elif partial_engines:
        engines_list = [e for e in partial_engines if isinstance(e, Mapping)]

    findings_list: list[Mapping[str, Any]] = [
        f for f in (top_findings or ()) if isinstance(f, Mapping)
    ]
    raw_findings = report_data.get("findings") if isinstance(report_data, Mapping) else None
    if not findings_list and isinstance(raw_findings, list):
        findings_list = [f for f in raw_findings if isinstance(f, Mapping)]

    stack_list: list[str] = []
    raw_stack = report_data.get("detected_stack") if isinstance(report_data, Mapping) else None
    if isinstance(raw_stack, list):
        stack_list = [str(item) for item in raw_stack if isinstance(item, str) and item.strip()]

    attachments: list[tuple[str, str, str, bytes]] = []
    total_attached_size = 0

    try:
        pdf_bytes = _build_report_pdf_bytes(
            scan_id=scan_id,
            target_url=target_url,
            status_label=status_label,
            progress=progress,
            message=message,
            security_score=security_score,
            risk_level=risk_level,
            executive_summary=executive_summary,
            detected_stack=stack_list,
            findings=findings_list,
            engines=engines_list,
        )
        if len(pdf_bytes) <= MAX_EMAIL_ATTACHMENT_BYTES:
            attachments.append(
                (f"bersez-rapor-{scan_id[:8]}.pdf", "application", "pdf", pdf_bytes)
            )
            total_attached_size += len(pdf_bytes)
    except Exception as exc:
        logger.warning("E-posta PDF eki oluşturulamadı: %s", exc)

    try:
        zip_bytes = _build_artifacts_zip_bytes(report_data, engines_list)
        if zip_bytes and (total_attached_size + len(zip_bytes)) <= MAX_EMAIL_ATTACHMENT_BYTES:
            attachments.append(
                (f"bersez-ham-veriler-{scan_id[:8]}.zip", "application", "zip", zip_bytes)
            )
    except Exception as exc:
        logger.warning("E-posta ZIP eki oluşturulamadı: %s", exc)

    attached_names = [item[0] for item in attachments]
    plain_body, html_body = _build_email_bodies(
        scan_id=scan_id,
        target_url=target_url,
        status=status,
        progress=progress,
        message=message,
        security_score=security_score,
        risk_level=risk_level,
        findings_count=findings_count if findings_count is not None else len(findings_list),
        executive_summary=executive_summary,
        top_findings=findings_list,
        attached_files=attached_names,
    )

    if async_send:
        threading.Thread(
            target=_send_smtp_sync,
            args=(subject, plain_body, html_body, clean_recipient, attachments),
            daemon=True,
        ).start()
        return True, f"E-posta arka planda gönderime alındı -> {clean_recipient}"
    return _send_smtp_sync(subject, plain_body, html_body, clean_recipient, attachments)