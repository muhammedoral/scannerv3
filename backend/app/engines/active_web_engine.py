import re
import secrets
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from app.engines.base import EngineFinding, EngineResult, Severity
from app.target_policy import validate_allowed_target_url

SENSITIVE_PATHS: list[tuple[str, Severity, str]] = [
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

_KNOWN_VULN_VERSIONS: tuple[tuple[str, tuple[int, ...], str, str], ...] = (
    (
        "jquery",
        (3, 5, 0),
        "CVE-2020-11022 / CVE-2020-11023",
        "Eski jQuery sürümünde HTML işleme kaynaklı XSS riski bulunur.",
    ),
    (
        "nginx",
        (1, 20, 0),
        "CVE-2021-23017",
        "Eski Nginx sürümü bilinen DNS çözümleyici bellek hatasından etkilenebilir.",
    ),
    (
        "apache",
        (2, 4, 50),
        "CVE-2021-41773 / CVE-2021-42013",
        "Eski Apache HTTPD sürümleri yol geçişi (path traversal) riski taşıyabilir.",
    ),
    (
        "php",
        (8, 1, 0),
        "Eski PHP Dalı",
        "Destek süresi dolmuş veya eski PHP sürümü güvenlik yamalarından yoksun olabilir.",
    ),
    (
        "wordpress",
        (6, 4, 0),
        "WordPress Güncel Olmayan Sürüm",
        "Eski WordPress çekirdeği bilinen eklenti/çekirdek zafiyetlerine açık olabilir.",
    ),
)


def _parse_version_tuple(raw: str) -> tuple[int, ...] | None:
    nums = re.findall(r"\d+", raw)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


def _looks_like_html(headers_map: dict[str, str], body_text: str) -> bool:
    ctype = headers_map.get("content-type", "").lower()
    sample = body_text.lstrip()[:400].lower()
    return "text/html" in ctype or sample.startswith("<!doctype html") or "<html" in sample


class _PageSurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: set[str] = set()
        self.forms: list[dict[str, object]] = []
        self.generators: list[str] = []
        self.scripts: list[str] = []
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and attr_map.get("href"):
            self.links.add(attr_map["href"])
        elif tag == "meta" and attr_map.get("name", "").lower() == "generator" and attr_map.get("content"):
            self.generators.append(attr_map["content"])
        elif tag == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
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
    req_headers = {"User-Agent": "BersezSecurityAudit/1.3", **(headers or {})}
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


def _check_versions_and_cves(
    canonical_target: str,
    resp_headers: dict[str, str],
    parser: _PageSurfaceParser,
    findings: list[EngineFinding],
) -> dict[str, str]:
    detected: dict[str, str] = {}
    server = resp_headers.get("server", "").strip()
    powered = resp_headers.get("x-powered-by", "").strip()

    if server:
        detected["server"] = server
        if re.search(r"/\d+\.\d+", server):
            findings.append(
                EngineFinding(
                    finding_id="active-header-server-version",
                    title="Sunucu Sürüm Bilgisi İfşası (Server Başlığı)",
                    severity="low",
                    description=f"HTTP Server başlığı sürüm bilgisi döndürüyor: '{server}'.",
                    url=canonical_target,
                    confidence="High",
                    evidence={"header": "Server", "server_banner": server},
                )
            )
    if powered:
        detected["x_powered_by"] = powered
        findings.append(
            EngineFinding(
                finding_id="active-header-x-powered-by",
                title="Teknoloji/Sürüm Bilgisi İfşası (X-Powered-By)",
                severity="low",
                description=f"X-Powered-By başlığı arka uç teknolojisini ifşa ediyor: '{powered}'.",
                url=canonical_target,
                confidence="High",
                evidence={"header": "X-Powered-By", "version": powered},
            )
        )

    candidates = [server, powered, *parser.generators, *parser.scripts]
    seen_cves: set[str] = set()
    for text in candidates:
        low = text.lower()
        for product, max_ver, cve_ref, note in _KNOWN_VULN_VERSIONS:
            if product not in low or cve_ref in seen_cves:
                continue
            ver_match = re.search(rf"{product}[/\-@\s]*v?(\d+\.\d+(?:\.\d+)?)", low)
            if not ver_match:
                continue
            ver_str = ver_match.group(1)
            ver_tuple = _parse_version_tuple(ver_str)
            detected[product] = ver_str
            if ver_tuple and ver_tuple < max_ver:
                seen_cves.add(cve_ref)
                findings.append(
                    EngineFinding(
                        finding_id=f"active-cve-{product}",
                        title=f"Eski {product.title()} Sürümü Tespit Edildi ({ver_str})",
                        severity="medium",
                        description=f"{note} İlgili referans: {cve_ref}.",
                        url=canonical_target,
                        confidence="Medium",
                        evidence={"product": product, "version": ver_str, "cve": cve_ref},
                    )
                )
    return detected


def run_active_web_engine(target_url: str) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    base_host = urlsplit(canonical_target).hostname or ""
    findings: list[EngineFinding] = []
    stage_logs: list[str] = []

    status, root_headers, root_html = _http_fetch(canonical_target)
    if status == 0:
        return EngineResult(
            tool_name="active_web",
            status="failed",
            findings=[],
            raw_summary={"message": "Hedef HTTP/HTTPS yanıt vermediği için aktif web kontrolleri çalıştırılamadı."},
        )

    parser = _PageSurfaceParser()
    parser.feed(root_html)

    # 1. Teknoloji / Sürüm & Bilinen CVE Kontrolü
    detected_versions = _check_versions_and_cves(canonical_target, root_headers, parser, findings)
    stage_logs.append(f"Teknoloji/sürüm tespiti tamamlandı ({len(detected_versions)} bileşen).")

    # 2. Güvenli CORS Yansıma Kontrolü
    evil_origin = "https://bersez-audit-origin.invalid"
    _, cors_headers, _ = _http_fetch(canonical_target, headers={"Origin": evil_origin})
    acao = cors_headers.get("access-control-allow-origin", "")
    acac = cors_headers.get("access-control-allow-credentials", "").lower()
    if acao == evil_origin and acac == "true":
        findings.append(
            EngineFinding(
                finding_id="active-cors-reflect",
                title="Aşırı İzinli CORS Yapılandırması (Origin Yansıması)",
                severity="high",
                description="Sunucu güvenilmeyen Origin başlığını Access-Control-Allow-Origin olarak yansıtıyor ve credentials izni veriyor.",
                url=canonical_target,
                confidence="High",
                evidence={"header": "Access-Control-Allow-Origin", "category": "CORS"},
            )
        )
    stage_logs.append("CORS origin kontrolü tamamlandı.")

    # 3. Link ve Hassas Dosya Keşfi (SPA soft-404 yanlış pozitif korumalı)
    discovered_urls: set[str] = {canonical_target}
    for href in list(parser.links)[:60]:
        full = urljoin(canonical_target + "/", href)
        parsed = urlsplit(full)
        if parsed.hostname == base_host and parsed.scheme in {"http", "https"}:
            discovered_urls.add(full)

    for path, sev, title in SENSITIVE_PATHS:
        probe_url = urljoin(canonical_target, path)
        p_status, p_headers, p_body = _http_fetch(probe_url)
        if p_status != 200 or not p_body.strip():
            continue

        is_html = _looks_like_html(p_headers, p_body)
        if path == "/.env":
            if is_html or not re.search(r"^[A-Z0-9_]{2,}\s*=\s*.+", p_body, re.MULTILINE):
                continue
        elif path == "/.git/HEAD":
            if is_html or not p_body.lstrip().startswith("ref: refs/"):
                continue
        elif path == "/phpinfo.php":
            low_body = p_body.lower()
            if "php version" not in low_body or "phpinfo()" not in low_body:
                continue
        elif path == "/backup.zip":
            ctype = p_headers.get("content-type", "").lower()
            if is_html or (
                not p_body.startswith("PK")
                and "zip" not in ctype
                and "octet-stream" not in ctype
            ):
                continue
        elif path == "/config.php.bak":
            if is_html and "<?php" not in p_body.lower():
                continue
        elif path == "/robots.txt":
            low_body = p_body.lower()
            if is_html or not any(
                k in low_body for k in ("user-agent:", "disallow:", "sitemap:")
            ):
                continue

        findings.append(
            EngineFinding(
                finding_id=f"active-file-{path.strip('/').replace('/', '-')}",
                title=title,
                severity=sev,
                description=f"Hassas veya yapılandırma dosyası ({probe_url}) HTTP 200 yanıtı ile erişilebilir durumda.",
                url=probe_url,
                confidence="High",
                evidence={"path": path, "http_status": p_status},
            )
        )
    stage_logs.append("Hassas dosya ve gizli dizin kontrolleri tamamlandı.")

    # 4. Zararsız Canary ile XSS, HTML Injection ve SQLi Kontrolleri
    param_targets: list[tuple[str, str]] = []
    for link in discovered_urls:
        q = parse_qsl(urlsplit(link).query, keep_blank_values=True)
        for k, _ in q:
            param_targets.append((link, k))

    for form in parser.forms:
        action_url = urljoin(canonical_target + "/", str(form.get("action") or ""))
        if urlsplit(action_url).hostname != base_host:
            continue
        raw_form_inputs = form.get("inputs")
        form_inputs = raw_form_inputs if isinstance(raw_form_inputs, list) else []
        if form.get("method") == "get":
            for inp in form_inputs:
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
                    title=f"Yansıtılmış XSS / HTML Injection Sinyali ('{param_name}' parametresi)",
                    severity="high",
                    description=f"'{param_name}' parametresine gönderilen zararsız HTML/XSS belirteci encode edilmeden yanıt gövdesine yansıdı.",
                    url=injected_url,
                    confidence="High",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )
        elif "text/html" in ctype and canary in resp_body and re.search(rf'["\']{canary}', resp_body):
            findings.append(
                EngineFinding(
                    finding_id=f"active-html-attr-{param_name}",
                    title=f"HTML Öznitelik Kaçış Eksikliği ('{param_name}' parametresi)",
                    severity="medium",
                    description=f"'{param_name}' parametresinde tırnak işareti kaçırılmadan HTML özniteliği içine yansıdı.",
                    url=injected_url,
                    confidence="Medium",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )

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
                    description=f"'{param_name}' parametresine gönderilen zararsız tek tırnak yoklaması veritabanı hata mesajı ('{matched_sig}') tetikledi.",
                    url=sqli_url,
                    confidence="High",
                    evidence={"parameter": param_name, "db_signature": matched_sig},
                )
            )
    stage_logs.append("XSS, HTML Injection ve SQLi zararsız canary testleri tamamlandı.")

    # 5. Dosya Yükleme Kontrolü
    for idx, form in enumerate(parser.forms):
        raw_inputs = form.get("inputs")
        inputs_list = raw_inputs if isinstance(raw_inputs, list) else []
        file_inputs = [
            inp for inp in inputs_list if isinstance(inp, dict) and inp.get("type") == "file"
        ]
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
                    description="Dosya yükleme uç noktası zararsız .html uzantılı test dosyasını kabul etti; uzantı/MIME beyaz listesi uygulanmalıdır.",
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
            "message": "Aktif Web kontrolleri (sürüm/CVE, CORS, dosya keşfi, XSS, HTML, SQLi, upload) tamamlandı.",
            "stages": stage_logs,
            "detected_versions": detected_versions,
            "discovered_links_count": len(discovered_urls),
            "tested_parameters_count": len(param_targets),
        },
        severity_hints={"xss": "high", "sqli": "critical", "upload": "high"},
    )