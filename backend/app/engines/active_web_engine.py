import hashlib
import re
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

_BRUTE_FORCE_DEFENSE_SIGNALS = (
    "captcha",
    "recaptcha",
    "hcaptcha",
    "turnstile",
    "too many",
    "rate limit",
    "ratelimit",
    "temporarily locked",
    "account locked",
    "try again later",
    "çok fazla",
    "cok fazla",
    "kilitlendi",
    "yavaş",
    "blocked",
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

BRUTE_FORCE_PROBE_COUNT = 6


def _deterministic_tag(seed: str, length: int = 8) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return digest[:length]


def _extract_set_cookies(headers_obj: object) -> list[str]:
    get_all = getattr(headers_obj, "get_all", None)
    if not callable(get_all):
        return []
    raw = get_all("Set-Cookie")
    if isinstance(raw, list):
        return [str(item) for item in raw if item is not None]
    return []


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
        self.scripts: list[dict[str, str]] = []
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and attr_map.get("href"):
            self.links.add(attr_map["href"])
        elif (
            tag == "meta"
            and attr_map.get("name", "").lower() == "generator"
            and attr_map.get("content")
        ):
            self.generators.append(attr_map["content"])
        elif tag == "script" and attr_map.get("src"):
            self.scripts.append(
                {
                    "src": attr_map["src"],
                    "integrity": attr_map.get("integrity", ""),
                }
            )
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
                        "value": attr_map.get("value", ""),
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
) -> tuple[int, dict[str, str], list[str], str]:
    req_headers = {"User-Agent": "BersezSecurityAudit/1.4", **(headers or {})}
    req = Request(url, data=data, headers=req_headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            set_cookies = _extract_set_cookies(resp.headers)
            body = resp.read(250_000).decode("utf-8", errors="ignore")
            return status, resp_headers, set_cookies, body
    except Exception as exc:
        code = getattr(exc, "code", 0)
        err_headers_raw = getattr(exc, "headers", None)
        err_headers: dict[str, str] = {}
        set_cookies: list[str] = []
        if err_headers_raw is not None:
            try:
                err_headers = {k.lower(): v for k, v in err_headers_raw.items()}
                set_cookies = _extract_set_cookies(err_headers_raw)
            except Exception:
                err_headers = {}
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
        return int(code or 0), err_headers, set_cookies, body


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

    script_srcs = sorted(item["src"] for item in parser.scripts if item.get("src"))
    generators_sorted = sorted(parser.generators)
    candidates = [server, powered, *generators_sorted, *script_srcs]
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


def _check_cookies(
    canonical_target: str,
    set_cookies: list[str],
    findings: list[EngineFinding],
) -> None:
    is_https = canonical_target.lower().startswith("https://")
    seen_names: set[str] = set()
    for raw_cookie in sorted(set_cookies):
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        if not cookie_name or cookie_name in seen_names:
            continue
        seen_names.add(cookie_name)

        flags_lower = {p.lower().split("=", 1)[0].strip() for p in parts[1:]}
        missing: list[str] = []
        if "httponly" not in flags_lower:
            missing.append("HttpOnly")
        if is_https and "secure" not in flags_lower:
            missing.append("Secure")
        if "samesite" not in flags_lower:
            missing.append("SameSite")

        if missing:
            findings.append(
                EngineFinding(
                    finding_id=f"active-cookie-{cookie_name.lower()[:40]}",
                    title=f"Güvensiz Çerez (Cookie) Bayrakları: {cookie_name}",
                    severity="low" if "HttpOnly" not in missing else "medium",
                    description=(
                        f"'{cookie_name}' çerezinde eksik güvenlik bayrakları tespit edildi: "
                        f"{', '.join(missing)}. Bu durum oturum ele geçirme veya CSRF riskini artırabilir."
                    ),
                    url=canonical_target,
                    confidence="High",
                    evidence={
                        "header": "Set-Cookie",
                        "component": cookie_name,
                        "category": "A07:Identification and Authentication Failures",
                    },
                )
            )


def _check_external_scripts_sri(
    canonical_target: str,
    base_host: str,
    parser: _PageSurfaceParser,
    findings: list[EngineFinding],
) -> None:
    missing_sri_urls: list[str] = []
    for script in parser.scripts:
        src = script.get("src", "").strip()
        integrity = script.get("integrity", "").strip()
        if not src or integrity:
            continue
        full_src = urljoin(canonical_target + "/", src)
        parsed = urlsplit(full_src)
        if (
            parsed.scheme in {"http", "https"}
            and parsed.hostname
            and parsed.hostname != base_host
        ):
            missing_sri_urls.append(full_src)

    missing_sri_urls = sorted(set(missing_sri_urls))
    if missing_sri_urls:
        sample = ", ".join(missing_sri_urls[:3])
        findings.append(
            EngineFinding(
                finding_id="active-missing-sri",
                title="Harici Betiklerde Alt Kaynak Bütünlüğü (SRI) Eksik",
                severity="low",
                description=(
                    f"{len(missing_sri_urls)} adet harici JavaScript kaynağı 'integrity' (SRI) özniteliği "
                    f"olmadan yükleniyor (ör. {sample}). Üçüncü taraf CDN ele geçirilirse kötü amaçlı kod yürütülebilir."
                ),
                url=canonical_target,
                confidence="High",
                evidence={
                    "component": missing_sri_urls[0][:250],
                    "category": "A08:Software and Data Integrity Failures",
                },
            )
        )


def _form_has_password_input(form: dict[str, object]) -> bool:
    raw_inputs = form.get("inputs")
    if not isinstance(raw_inputs, list):
        return False
    return any(
        isinstance(inp, dict) and inp.get("type") == "password"
        for inp in raw_inputs
    )


def _check_brute_force_resilience(
    canonical_target: str,
    base_host: str,
    forms: list[dict[str, object]],
    findings: list[EngineFinding],
) -> str:
    login_form: dict[str, object] | None = None
    for form in forms:
        if _form_has_password_input(form):
            login_form = form
            break

    if login_form is None:
        return "Giriş formu bulunamadı; brute-force hız sınırı testi atlandı."

    action_url = urljoin(canonical_target + "/", str(login_form.get("action") or ""))
    if urlsplit(action_url).hostname != base_host:
        return "Giriş formu hedef alan adı dışında; brute-force testi atlandı."

    method = str(login_form.get("method") or "post").lower()
    raw_inputs = login_form.get("inputs")
    inputs_list: list[object] = list(raw_inputs) if isinstance(raw_inputs, list) else []

    tag = _deterministic_tag(f"bf:{canonical_target}:{action_url}")
    dummy_user = f"bersez_rl_{tag}@invalid.local"
    dummy_pass = f"BersezTest#{tag}"

    payload_fields: dict[str, str] = {}
    for inp in inputs_list:
        if not isinstance(inp, dict):
            continue
        name = str(inp.get("name") or "").strip()
        itype = str(inp.get("type") or "text").lower()
        val = str(inp.get("value") or "")
        if not name or itype in {"submit", "button", "reset", "file"}:
            continue
        if itype == "password":
            payload_fields[name] = dummy_pass
        elif itype == "hidden":
            payload_fields[name] = val
        elif itype == "email" or any(
            k in name.lower() for k in ("user", "mail", "login", "account", "id")
        ):
            payload_fields[name] = dummy_user
        else:
            payload_fields[name] = val or "bersez_audit"

    if not payload_fields:
        return "Giriş formunda gönderilebilir alan bulunamadı; brute-force testi atlandı."

    defense_detected = False
    successful_probes = 0
    observed_statuses: list[int] = []

    for attempt in range(1, BRUTE_FORCE_PROBE_COUNT + 1):
        attempt_fields = dict(payload_fields)
        for k, v in attempt_fields.items():
            if v == dummy_pass:
                attempt_fields[k] = f"{dummy_pass}_{attempt}"

        if method == "post":
            encoded = urlencode(attempt_fields).encode("utf-8")
            p_status, p_headers, _, p_body = _http_fetch(
                action_url,
                method="POST",
                data=encoded,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=6.0,
            )
        else:
            query_url = f"{action_url.split('?', 1)[0]}?{urlencode(attempt_fields)}"
            p_status, p_headers, _, p_body = _http_fetch(query_url, method="GET", timeout=6.0)

        if p_status == 0:
            break

        successful_probes += 1
        observed_statuses.append(p_status)

        if p_status in {429, 423, 403, 503}:
            defense_detected = True
            break
        if any(
            h in p_headers
            for h in (
                "retry-after",
                "x-ratelimit-limit",
                "x-ratelimit-remaining",
                "ratelimit-remaining",
            )
        ):
            defense_detected = True
            break
        low_body = p_body.lower()
        if any(sig in low_body for sig in _BRUTE_FORCE_DEFENSE_SIGNALS):
            defense_detected = True
            break

    if successful_probes >= BRUTE_FORCE_PROBE_COUNT and not defense_detected:
        findings.append(
            EngineFinding(
                finding_id="active-bruteforce-no-ratelimit",
                title="Giriş Formunda Brute-Force / Hız Sınırı (Rate-Limit) Koruması Tespit Edilemedi",
                severity="medium",
                description=(
                    f"{action_url} giriş uç noktasına sabit geçersiz kimlik bilgileriyle ardışık "
                    f"{BRUTE_FORCE_PROBE_COUNT} deneme gönderildi (HTTP durumları: {observed_statuses}); "
                    "HTTP 429, Retry-After / Rate-Limit başlığı veya CAPTCHA/kilitleme mekanizması gözlenmedi."
                ),
                url=action_url,
                confidence="Medium",
                evidence={
                    "endpoint": action_url,
                    "method": method.upper(),
                    "category": "A07:Identification and Authentication Failures",
                },
            )
        )
        return f"Giriş formunda {BRUTE_FORCE_PROBE_COUNT} ardışık denemede hız sınırı/CAPTCHA gözlenmedi."

    return (
        f"Giriş formu brute-force dayanıklılık kontrolü tamamlandı "
        f"(koruma/sınır gözlemlendi, deneme: {successful_probes})."
    )


def run_active_web_engine(target_url: str) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    base_host = urlsplit(canonical_target).hostname or ""
    findings: list[EngineFinding] = []
    stage_logs: list[str] = []

    status, root_headers, root_cookies, root_html = _http_fetch(canonical_target)
    if status == 0:
        return EngineResult(
            tool_name="active_web",
            status="failed",
            findings=[],
            raw_summary={
                "message": "Hedef HTTP/HTTPS yanıt vermediği için aktif web kontrolleri çalıştırılamadı."
            },
        )

    parser = _PageSurfaceParser()
    parser.feed(root_html)

    # 1. Teknoloji / Sürüm & Bilinen CVE Kontrolü (A06)
    detected_versions = _check_versions_and_cves(canonical_target, root_headers, parser, findings)
    stage_logs.append(f"Teknoloji/sürüm tespiti tamamlandı ({len(detected_versions)} bileşen).")

    # 2. Çerez Güvenliği (A07) & Harici Script SRI Bütünlüğü (A08)
    _check_cookies(canonical_target, root_cookies, findings)
    _check_external_scripts_sri(canonical_target, base_host, parser, findings)
    stage_logs.append("Set-Cookie bayrakları ve harici betik SRI kontrolleri tamamlandı.")

    # 3. Güvenli CORS Yansıma Kontrolü (A01/A05)
    evil_origin = "https://bersez-audit-origin.invalid"
    _, cors_headers, _, _ = _http_fetch(canonical_target, headers={"Origin": evil_origin})
    acao = cors_headers.get("access-control-allow-origin", "")
    acac = cors_headers.get("access-control-allow-credentials", "").lower()
    if acao == evil_origin and acac == "true":
        findings.append(
            EngineFinding(
                finding_id="active-cors-reflect",
                title="Aşırı İzinli CORS Yapılandırması (Origin Yansıması)",
                severity="high",
                description=(
                    "Sunucu güvenilmeyen Origin başlığını Access-Control-Allow-Origin olarak "
                    "yansıtıyor ve credentials izni veriyor."
                ),
                url=canonical_target,
                confidence="High",
                evidence={"header": "Access-Control-Allow-Origin", "category": "CORS"},
            )
        )
    stage_logs.append("CORS origin kontrolü tamamlandı.")

    # 4. Link ve Hassas Dosya Keşfi (SPA soft-404 yanlış pozitif korumalı)
    discovered_urls: set[str] = {canonical_target}
    for href in sorted(parser.links)[:60]:
        full = urljoin(canonical_target + "/", href)
        parsed = urlsplit(full)
        if parsed.hostname == base_host and parsed.scheme in {"http", "https"}:
            discovered_urls.add(full)
    sorted_urls = sorted(discovered_urls)

    for path, sev, title in SENSITIVE_PATHS:
        probe_url = urljoin(canonical_target, path)
        p_status, p_headers, _, p_body = _http_fetch(probe_url)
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
                description=(
                    f"Hassas veya yapılandırma dosyası ({probe_url}) HTTP 200 yanıtı ile "
                    "erişilebilir durumda."
                ),
                url=probe_url,
                confidence="High",
                evidence={"path": path, "http_status": p_status},
            )
        )
    stage_logs.append("Hassas dosya ve gizli dizin kontrolleri tamamlandı.")

    # 5. Deterministik Canary ile XSS, HTML Injection ve SQLi Kontrolleri (A03)
    param_targets_set: set[tuple[str, str]] = set()
    for link in sorted_urls:
        q = parse_qsl(urlsplit(link).query, keep_blank_values=True)
        for k, _ in q:
            param_targets_set.add((link, k))

    for form in parser.forms:
        action_url = urljoin(canonical_target + "/", str(form.get("action") or ""))
        if urlsplit(action_url).hostname != base_host:
            continue
        raw_form_inputs = form.get("inputs")
        form_inputs: list[object] = (
            list(raw_form_inputs) if isinstance(raw_form_inputs, list) else []
        )
        if form.get("method") == "get":
            for inp in form_inputs:
                if isinstance(inp, dict) and inp.get("name") and inp.get("type") != "file":
                    param_targets_set.add((action_url, str(inp["name"])))

    param_targets = sorted(param_targets_set)[:15]
    base_canary = _deterministic_tag(f"canary:{canonical_target}", 8)

    for test_url, param_name in param_targets:
        canary = _deterministic_tag(f"{base_canary}:{test_url}:{param_name}", 8)
        xss_probe = f'"{canary}><b id={canary}>'
        injected_url = _inject_query_param(test_url, param_name, xss_probe)
        _, resp_headers, _, resp_body = _http_fetch(injected_url)
        ctype = resp_headers.get("content-type", "")
        if "text/html" in ctype and f"<b id={canary}>" in resp_body:
            findings.append(
                EngineFinding(
                    finding_id=f"active-xss-{param_name}",
                    title=f"Yansıtılmış XSS / HTML Injection Sinyali ('{param_name}' parametresi)",
                    severity="high",
                    description=(
                        f"'{param_name}' parametresine gönderilen deterministik HTML/XSS belirteci "
                        "encode edilmeden yanıt gövdesine yansıdı."
                    ),
                    url=injected_url,
                    confidence="High",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )
        elif (
            "text/html" in ctype
            and canary in resp_body
            and re.search(rf'["\']{canary}', resp_body)
        ):
            findings.append(
                EngineFinding(
                    finding_id=f"active-html-attr-{param_name}",
                    title=f"HTML Öznitelik Kaçış Eksikliği ('{param_name}' parametresi)",
                    severity="medium",
                    description=(
                        f"'{param_name}' parametresinde tırnak işareti kaçırılmadan HTML "
                        "özniteliği içine yansıdı."
                    ),
                    url=injected_url,
                    confidence="Medium",
                    evidence={"parameter": param_name, "canary": canary},
                )
            )

        sqli_url = _inject_query_param(test_url, param_name, f"{canary}'")
        _, _, _, sqli_body = _http_fetch(sqli_url)
        lower_sqli = sqli_body.lower()
        matched_sig = next((sig for sig in SQL_ERROR_SIGNATURES if sig in lower_sqli), None)
        if matched_sig:
            findings.append(
                EngineFinding(
                    finding_id=f"active-sqli-{param_name}",
                    title=f"Veritabanı Hata İmzası / Olası SQL Injection ('{param_name}')",
                    severity="critical",
                    description=(
                        f"'{param_name}' parametresine gönderilen tek tırnak yoklaması veritabanı "
                        f"hata mesajı ('{matched_sig}') tetikledi."
                    ),
                    url=sqli_url,
                    confidence="High",
                    evidence={"parameter": param_name, "db_signature": matched_sig},
                )
            )
    stage_logs.append("XSS, HTML Injection ve SQLi deterministik testleri tamamlandı.")

    # 6. Etik Brute-Force / Hız Sınırı (Rate-Limit) Dayanıklılık Kontrolü (A07)
    all_forms: list[dict[str, object]] = list(parser.forms)
    if not any(_form_has_password_input(f) for f in all_forms):
        for candidate_link in sorted_urls[:12]:
            low_link = candidate_link.lower()
            if any(k in low_link for k in ("login", "signin", "auth", "giris")):
                l_status, _, _, l_html = _http_fetch(candidate_link, timeout=5.0)
                if l_status == 200 and l_html:
                    sub_parser = _PageSurfaceParser()
                    sub_parser.feed(l_html)
                    for sub_form in sub_parser.forms:
                        sub_form["action"] = urljoin(
                            candidate_link, str(sub_form.get("action") or "")
                        )
                        all_forms.append(sub_form)
                    break

    bf_log = _check_brute_force_resilience(canonical_target, base_host, all_forms, findings)
    stage_logs.append(bf_log)

    # 7. Dosya Yükleme Kontrolü
    for idx, form in enumerate(parser.forms):
        raw_inputs = form.get("inputs")
        inputs_list: list[object] = list(raw_inputs) if isinstance(raw_inputs, list) else []
        file_inputs = [
            inp for inp in inputs_list if isinstance(inp, dict) and inp.get("type") == "file"
        ]
        if not file_inputs:
            continue
        upload_url = urljoin(canonical_target + "/", str(form.get("action") or ""))
        field_name = str(file_inputs[0].get("name") or "file")
        upload_tag = _deterministic_tag(f"upload:{canonical_target}:{upload_url}:{idx}", 8)
        boundary = f"----BersezAudit{upload_tag}"
        benign_html = f"<!-- bersez benign upload audit {upload_tag} -->".encode("utf-8")
        body_bytes = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="audit_{upload_tag}.html"\r\n'
            f"Content-Type: text/html\r\n\r\n"
        ).encode("utf-8") + benign_html + f"\r\n--{boundary}--\r\n".encode("utf-8")

        up_status, _, _, up_body = _http_fetch(
            upload_url,
            method="POST",
            data=body_bytes,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        if up_status in {200, 201} and upload_tag in up_body:
            findings.append(
                EngineFinding(
                    finding_id=f"active-upload-{idx}",
                    title="Kısıtlanmamış HTML Dosya Yükleme Davranışı",
                    severity="high",
                    description=(
                        "Dosya yükleme uç noktası zararsız .html uzantılı test dosyasını kabul etti; "
                        "uzantı/MIME beyaz listesi uygulanmalıdır."
                    ),
                    url=upload_url,
                    confidence="Medium",
                    evidence={
                        "upload_url": upload_url,
                        "field": field_name,
                        "http_status": up_status,
                    },
                )
            )
    stage_logs.append("Dosya yükleme uç noktası kontrolleri tamamlandı.")

    findings.sort(key=lambda f: (f.finding_id, f.url or "", f.title))

    return EngineResult(
        tool_name="active_web",
        status="completed",
        findings=findings,
        raw_summary={
            "message": (
                "Aktif Web kontrolleri (sürüm/CVE, çerez, SRI, CORS, dosya keşfi, "
                "XSS/HTML, SQLi, brute-force hız sınırı, upload) tamamlandı."
            ),
            "stages": stage_logs,
            "detected_versions": dict(sorted(detected_versions.items())),
            "discovered_links_count": len(sorted_urls),
            "tested_parameters_count": len(param_targets),
        },
        severity_hints={"xss": "high", "sqli": "critical", "upload": "high", "bruteforce": "medium"},
    )