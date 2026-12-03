import http.client
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from app.config import settings
from app.target_policy import LAB_TARGET_URL, is_lab_target_url

SECURITY_HEADERS = (
    (
        "Strict-Transport-Security",
        "Tarayıcılara bu siteye HTTPS üzerinden bağlanmalarını söyler.",
    ),
    (
        "Content-Security-Policy",
        "Sayfanın yükleyebileceği içerik kaynaklarını sınırlar.",
    ),
    (
        "X-Content-Type-Options",
        "Tarayıcının içerik türünü tahmin etmesini engellemeye yardımcı olur.",
    ),
    (
        "X-Frame-Options",
        "Sayfanın başka sitelerde çerçeve içinde açılmasını sınırlar.",
    ),
    (
        "Referrer-Policy",
        "Başka sayfalara giderken paylaşılan adres bilgisini sınırlar.",
    ),
    (
        "Permissions-Policy",
        "Kamera ve konum gibi tarayıcı özelliklerinin kullanımını sınırlar.",
    ),
)


def _header_results(response: http.client.HTTPResponse) -> list[dict]:
    response_headers: dict[str, str] = {}
    for name, value in response.getheaders():
        normalized_name = name.lower()
        if normalized_name in response_headers:
            response_headers[normalized_name] += f", {value}"
        else:
            response_headers[normalized_name] = value

    return [
        {
            "name": name,
            "description": description,
            "present": name.lower() in response_headers,
            "value": response_headers.get(name.lower(), "")[:500] or None,
        }
        for name, description in SECURITY_HEADERS
    ]


def _format_x509_name(entries: object) -> str | None:
    if not isinstance(entries, tuple):
        return None
    parts: list[str] = []
    for rdn in entries:
        if not isinstance(rdn, tuple):
            continue
        for item in rdn:
            if isinstance(item, tuple) and len(item) == 2:
                parts.append(f"{item[0]}={item[1]}")
    return ", ".join(parts)[:300] or None


def _inspect_tls(hostname: str, port: int, timeout: float) -> dict:
    tls_info = {
        "valid": False,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "error": None,
    }
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
        if not cert:
            tls_info["error"] = "Sunucu TLS sertifikası sunmadı."
            return tls_info

        tls_info["valid"] = True
        tls_info["subject"] = _format_x509_name(cert.get("subject"))
        tls_info["issuer"] = _format_x509_name(cert.get("issuer"))

        not_before_raw = cert.get("notBefore")
        not_after_raw = cert.get("notAfter")
        if isinstance(not_before_raw, str):
            nb_dt = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(not_before_raw), tz=timezone.utc
            )
            tls_info["not_before"] = nb_dt.isoformat()
        if isinstance(not_after_raw, str):
            na_dt = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(not_after_raw), tz=timezone.utc
            )
            tls_info["not_after"] = na_dt.isoformat()
            tls_info["days_remaining"] = int(
                (na_dt - datetime.now(timezone.utc)).total_seconds() // 86400
            )
    except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
        tls_info["error"] = f"TLS doğrulaması başarısız: {str(exc)[:300]}"

    return tls_info


def check_lab_http_and_headers(target_url: str = LAB_TARGET_URL) -> dict:
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    timeout = settings.passive_check_timeout_seconds

    checked_ip: str | None = None
    try:
        checked_ip = socket.gethostbyname(hostname)
    except OSError:
        checked_ip = None

    report = {
        "scan_mode": "lab" if is_lab_target_url(target_url) else "external",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "checked_ip": checked_ip,
        "http_status": None,
        "http_error": None,
        "tls": {
            "valid": False,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "error": None,
        },
        "security_headers": [
            {
                "name": name,
                "description": description,
                "present": False,
                "value": None,
            }
            for name, description in SECURITY_HEADERS
        ],
    }

    if scheme == "https":
        report["tls"] = _inspect_tls(hostname, port, timeout)

    host_header = (
        hostname
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        else f"{hostname}:{port}"
    )

    if scheme == "https":
        if report["tls"]["valid"]:
            ssl_context = ssl.create_default_context()
        else:
            ssl_context = ssl._create_unverified_context()
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            hostname, port, timeout=timeout, context=ssl_context
        )
    else:
        connection = http.client.HTTPConnection(hostname, port, timeout=timeout)

    try:
        connection.request(
            "GET",
            "/",
            headers={
                "Host": host_header,
                "User-Agent": "ScannerV3 Security Audit/1.0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        try:
            report["http_status"] = response.status
            report["security_headers"] = _header_results(response)
        finally:
            response.close()
    except (http.client.HTTPException, OSError, TimeoutError, ssl.SSLError) as exc:
        report["http_error"] = f"Hedef HTTP yanıtı okunamadı: {exc}"
    finally:
        connection.close()

    return report