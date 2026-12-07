import re
import secrets
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from app.engines.base import EngineFinding, EngineResult
from app.target_policy import validate_allowed_target_url

SENSITIVE_PATHS: list[tuple[str, str, str]] = [
    ("/.env", "critical", "Ortam Değişkenleri Dosyası (.env) Dışa Açık"),
    ("/.git/HEAD", "high", "Git Depo Meta Verisi (.git/HEAD) Dışa Açık"),
    ("/phpinfo.php", "medium", "PHP Bilgi Sayfası (phpinfo.php) Erişilebilir"),
    ("/backup.zip", "high", "Yedek Arşiv Dosyası (backup.zip) Erişilebilir"),
    ("/config.php.bak", "high", "Yedek Yapılandırma Dosyası Erişilebilir"),
    ("/robots.txt", "info", "robots.txt Dizin Kuralları Tespit Edildi"),
]

SQL_ERROR_SIGNATURES = (
    "sql syntax",
    "mysql_fetch",
    "mysqli_",
    "pg_query",
    "postgresql",
    "ora-01756",
    "sqlite3::",
    "unclosed quotation mark",
    "odbc sql server driver",
)


class _PageSurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.forms: list[dict[str, object]] = []
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and attr_map.get("href"):
            self.links.add(attr_map["href"])
        elif tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method") or "get").lower(),
                "enctype": (attr_map.get("enctype") or "").lower(),
                "inputs": [],
            }
        elif tag == "input" and self._current_form is not None:
            inputs = self._current_form["inputs"]
            if isinstance(inputs, list):
                inputs.append(
                    {
                        "name": attr_map.get("name", ""),
                        "type": (attr_map.get("type") or "text").lower(),
                    }
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def _http_fetch(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> tuple[int, dict[str, str], str]:
    req_headers = {"User-Agent": "BersezSecurityAudit/1.0", **(headers or {})}
    req = Request(url, data=data, headers=req_headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(250_000).decode("utf-8", errors="ignore")
            return status, resp_headers, body
    except Exception as exc:
        code = getattr(exc, "code", 0)
        body = ""
        reader = getattr(exc, "read", None)
        if callable(reader):
            try:
                raw_err = reader(120_000)
                if isinstance(raw_err, bytes):
                    body = raw_err.decode("utf-8", errors="ignore")
                elif isinstance(raw_err, str):
                    body = raw_err
            except Exception:
                body = ""
        return int(code or 0), {}, body


def _inject_query_param(url: str, param: str, payload: str) -> str:
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query[param] = payload
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def run_active_web_engine(target_url: str) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    base_host = urlsplit(canonical_target).hostname or ""
    findings: list[EngineFinding] = []
    stage_logs: list[str] = []

    status, _, root_html = _http_fetch(canonical_target)
    if status == 0:
        return EngineResult(
            tool_name="active_web",
            status="failed",
            findings=[],
            raw_summary={"message": "Hedef HTTP/HTTPS yanıt vermediği için aktif web kontrolleri çalıştırılamadı."},
        )

    parser = _PageSurfaceParser()
    parser.feed(root_html)

    # 1. Link ve Hassas Dosya Keşfi
    discovered_urls: set[str] = {canonical_target}
    for href in list(parser.links)[:60]:
        full = urljoin(canonical_target + "/", href)
        parsed = urlsplit(full)
        if parsed.hostname == base_host and parsed.scheme in {"http", "https"}:
            discovered_urls.add(full)
    stage_logs.append(f"Sayfa içi {len(discovered_urls)} dahili bağlantı keşfedildi.")

    for path, sev, title in SENSITIVE_PATHS:
        probe_url = urljoin(canonical_target, path)
        p_status, _, p_body = _http_fetch(probe_url)
        if p_status == 200 and len(p_body.strip()) > 0:
            if path == "/.env" and "=" not in p_body:
                continue
            if path == "/.git/HEAD" and "ref:" not in p_body:
                continue
            if path == "/phpinfo.php" and "php version" not in p_body.lower():
                continue
            findings.append(
                EngineFinding(
                    finding_id=f"active-file-{path.strip('/').replace('/', '-')}",
                    title=title,
                    severity=sev,  # type: ignore[arg-type]
                    description=f"Hassas veya yapılandırma dosyası ({probe_url}) HTTP 200 yanıtı ile erişilebilir durumda.",
                    url=probe_url,
                    confidence="High",
                    evidence={"path": path, "http_status": p_status},
                )
            )
    stage_logs.append("Hassas dosya ve gizli dizin kontrolleri tamamlandı.")

    # 2. Zararsız Canary ile XSS & HTML Injection Yoklaması
    param_targets: list[tuple[str, str]] = []
    for link in discovered_urls:
        q = parse_qsl(urlsplit(link).query, keep_blank_values=True)
        for k, _ in q:
            param_targets.append((link, k))

    for form in parser.forms:
        action_url = urljoin(canonical_target + "/", str(form.get("action") or ""))
        if urlsplit(action_url).hostname != base_host:
            continue
        if form.get("method") == "get":
            for inp in form.get("inputs", []):  # type: ignore[attr-defined]
                if isinstance(inp, dict) and inp.get("name") and inp.get("type") != "file":
                    param_targets.append((action_url, str(inp["name"])))

    canary = f"bsz{secrets.token_hex(4)}"
    xss_probe = f'"{canary}><b id={canary}>'
    for test_url, param_name in param_targets[:15]:
        injected_url = _inject_query_param(test_url, param_name, xss_probe)
        _, resp_headers, resp_body = _http_fetch(injected_url)
        ctype = resp_headers.get("content-type", "")
        if "text/html" in ctype and f"<b id={canary}>" in resp_body:
            findings.append(
                EngineFinding(
                    finding_id=f"active-xss-{param_name}",
                    title=f"Reflected XSS / HTML Injection Sinyali ('{param_name}' parametresi)",
                    severity="high",
                    description=(
                        f"'{param_name}' parametresine gönderilen zararsız HTML/XSS belirteci yanıt gövdesinde encode edilmeden yansıdı."
                    ),
                    url=injected_url,
                    confidence="High",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )
        elif "text/html" in ctype and canary in resp_body and re.search(rf'["\']{canary}', resp_body):
            findings.append(
                EngineFinding(
                    finding_id=f"active-html-attr-{param_name}",
                    title=f"HTML Attribute Kaçış Eksikliği ('{param_name}' parametresi)",
                    severity="medium",
                    description=(
                        f"'{param_name}' parametresinde tırnak işareti kaçırılmadan HTML özniteliği içine yansıdı."
                    ),
                    url=injected_url,
                    confidence="Medium",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )

        # 3. Zararsız SQL Injection Sözdizimi Sinyali
        sqli_url = _inject_query_param(test_url, param_name, f"{canary}'")
        _, _, sqli_body = _http_fetch(sqli_url)
        lower_sqli = sqli_body.lower()
        matched_sig = next((sig for sig in SQL_ERROR_SIGNATURES if sig in lower_sqli), None)
        if matched_sig:
            findings.append(
                EngineFinding(
                    finding_id=f"active-sqli-{param_name}",
                    title=f"Veritabanı Hata İmzası / Olası SQL Injection ('{param_name}')",
                    severity="critical",
                    description=(
                        f"'{param_name}' parametresine gönderilen zararsız tek tırnak yoklaması veritabanı hata mesajı ('{matched_sig}') tetikledi."
                    ),
                    url=sqli_url,
                    confidence="High",
                    evidence={"parameter": param_name, "db_signature": matched_sig},
                )
            )
    stage_logs.append("XSS, HTML Injection ve SQLi zararsız canary testleri tamamlandı.")

    # 4. Dosya Yükleme (File Upload) Formu Kontrolü
    for idx, form in enumerate(parser.forms):
        raw_inputs = form.get("inputs")
        inputs_list = raw_inputs if isinstance(raw_inputs, list) else []
        file_inputs = [
            inp for inp in inputs_list if isinstance(inp, dict) and inp.get("type") == "file"
        ]  # type: ignore[union-attr]
        if not file_inputs:
            continue
        upload_url = urljoin(canonical_target + "/", str(form.get("action") or ""))
        field_name = str(file_inputs[0].get("name") or "file")
        boundary = f"----BersezAudit{secrets.token_hex(6)}"
        benign_html = f"<!-- bersez benign upload audit {canary} -->".encode("utf-8")
        body_bytes = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="audit_{canary}.html"\r\n'
            f"Content-Type: text/html\r\n\r\n"
        ).encode("utf-8") + benign_html + f"\r\n--{boundary}--\r\n".encode("utf-8")

        up_status, _, up_body = _http_fetch(
            upload_url,
            method="POST",
            data=body_bytes,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        if up_status in {200, 201} and canary in up_body:
            findings.append(
                EngineFinding(
                    finding_id=f"active-upload-{idx}",
                    title="Kısıtlanmamış HTML Dosya Yükleme Davranışı",
                    severity="high",
                    description=(
                        "Dosya yükleme uç noktası zararsız .html uzantılı test dosyasını kabul etti; uzantı/MIME beyaz listesi ve harici depolama uygulanmalıdır."
                    ),
                    url=upload_url,
                    confidence="Medium",
                    evidence={"upload_url": upload_url, "field": field_name, "http_status": up_status},
                )
            )
    stage_logs.append("Dosya yükleme uç noktası kontrolleri tamamlandı.")

    return EngineResult(
        tool_name="active_web",
        status="completed",
        findings=findings,
        raw_summary={
            "message": "Aktif OWASP Top 10 web güvenlik kontrolleri (dosya keşfi, XSS, HTML, SQLi, upload) tamamlandı.",
            "stages": stage_logs,
            "discovered_links_count": len(discovered_urls),
            "tested_parameters_count": len(param_targets),
        },
        severity_hints={"xss": "high", "sqli": "critical", "upload": "high"},
    )