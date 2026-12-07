import json
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.config import settings
from app.engines.base import (
    EngineFinding,
    EngineResult,
    EngineStatus,
    Severity,
    bounded_text,
    is_in_scope_url,
)
from app.target_policy import (
    LAB_TARGET_URL,
    validate_allowed_target_url,
)

ZAP_MAX_CHILDREN = 0
ZAP_MAX_ALERTS = 500
ZAP_MAX_RESPONSE_BYTES = 10_000_000
ZAP_REQUEST_TIMEOUT_SECONDS = 15
ZAP_TEXT_LIMIT = 2_000

_RISK_SEVERITIES: dict[str, Severity] = {
    "informational": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def _failed(
    message: str,
    status: EngineStatus = "failed",
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="zap",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={
            "missing_security_header": "low",
            "cookie_configuration": "low",
            "web_vulnerability": "medium",
        },
    )


def _parse_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _zap_api_request(
    endpoint: str,
    parameters: dict[str, str] | None = None,
) -> dict[str, object]:
    api_url = settings.lab_zap_api_url.strip().rstrip("/")
    query = {"apikey": settings.lab_zap_api_key}
    if parameters:
        query.update(parameters)
    request = Request(
        f"{api_url}/JSON/{endpoint}/?{urlencode(query)}",
        headers={"Accept": "application/json"},
    )
    with urlopen(request, timeout=ZAP_REQUEST_TIMEOUT_SECONDS) as response:
        body = response.read(ZAP_MAX_RESPONSE_BYTES + 1)
    if len(body) > ZAP_MAX_RESPONSE_BYTES:
        raise RuntimeError("ZAP API yanıtı boyut sınırını aştı.")
    result = json.loads(body)
    if not isinstance(result, dict):
        raise RuntimeError("ZAP API beklenmeyen bir yanıt döndürdü.")
    return result


def _is_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    return isinstance(exc, URLError) and isinstance(
        exc.reason, (TimeoutError, socket.timeout)
    )


def run_zap_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    deadline = time.monotonic() + settings.lab_zap_timeout_seconds
    try:
        _zap_api_request(
            "core/action/newSession",
            {"name": "scannerv3-session", "overwrite": "true"},
        )
        scan_response = _zap_api_request(
            "spider/action/scan",
            {
                "url": canonical_target,
                "maxChildren": str(ZAP_MAX_CHILDREN),
                "recurse": "true",
                "subtreeOnly": "false",
            },
        )
        scan_id = scan_response.get("scan")
        if not isinstance(scan_id, str) or not scan_id.isdigit():
            return _failed("ZAP Spider geçerli bir tarama kimliği döndürmedi.")

        spider_status = 0
        while time.monotonic() < deadline:
            status_response = _zap_api_request(
                "spider/view/status",
                {"scanId": scan_id},
            )
            parsed_status = _parse_int(status_response.get("status"))
            if parsed_status is None:
                return _failed("ZAP Spider durumu okunamadı.")
            spider_status = parsed_status
            if spider_status >= 100:
                break
            time.sleep(1)
        else:
            return _failed(
                "ZAP Spider süre sınırına ulaştı.",
                "timed_out",
                timeout_seconds=settings.lab_zap_timeout_seconds,
            )

        records_remaining = 0
        while time.monotonic() < deadline:
            records_response = _zap_api_request("pscan/view/recordsToScan")
            parsed_records = _parse_int(records_response.get("recordsToScan"))
            if parsed_records is None:
                return _failed("ZAP pasif tarama kuyruğu okunamadı.")
            records_remaining = parsed_records
            if records_remaining <= 0:
                break
            time.sleep(1)
        else:
            return _failed(
                "ZAP pasif tarama kuyruğu süre sınırına ulaştı.",
                "timed_out",
                timeout_seconds=settings.lab_zap_timeout_seconds,
                records_remaining=records_remaining,
            )

        alerts_response = _zap_api_request(
            "core/view/alerts",
            {
                "baseurl": canonical_target,
                "start": "0",
                "count": str(ZAP_MAX_ALERTS),
            },
        )
        raw_alerts = alerts_response.get("alerts")
        if not isinstance(raw_alerts, list):
            return _failed("ZAP uyarı listesi okunamadı.")

        # Hedefe erişilemediğinde veya hiç sayfa/uyarı alınamadığında bunu açıkça bildir
        if len(raw_alerts) == 0:
            try:
                urlopen(
                    Request(canonical_target, method="HEAD", headers={"User-Agent": "BERSEZ/1.0"}),
                    timeout=10,
                )
            except Exception as reach_exc:
                return _failed(
                    f"Hedef siteye ulaşılamadı veya yanıt vermedi ({type(reach_exc).__name__}).",
                    target=canonical_target,
                    reachable=False,
                )

        findings: list[EngineFinding] = []
        for index, alert in enumerate(raw_alerts[:ZAP_MAX_ALERTS]):
            if not isinstance(alert, dict):
                continue
            name = bounded_text(alert.get("name"), 300)
            alert_url = bounded_text(alert.get("url"), 1_000)
            if (
                name is None
                or alert_url is None
                or not is_in_scope_url(alert_url, canonical_target)
            ):
                continue

            raw_risk = bounded_text(alert.get("risk"), 40) or "unknown"
            severity = _RISK_SEVERITIES.get(raw_risk.casefold(), "unknown")
            confidence = bounded_text(alert.get("confidence"), 40)
            plugin_id = bounded_text(alert.get("pluginId"), 40)
            description = bounded_text(alert.get("description"), ZAP_TEXT_LIMIT) or (
                "ZAP hedef üzerinde bir güvenlik bulgusu tespit etti."
            )
            solution = bounded_text(alert.get("solution"), ZAP_TEXT_LIMIT)
            evidence: dict[str, str | int | float | bool | None] = {
                "risk": raw_risk,
                "plugin_id": plugin_id,
                "solution": solution,
            }
            findings.append(
                EngineFinding(
                    finding_id=f"zap-{plugin_id or 'alert'}-{index}",
                    title=name,
                    severity=severity,
                    description=description,
                    url=alert_url,
                    confidence=confidence,
                    evidence=evidence,
                )
            )

        return EngineResult(
            tool_name="zap",
            status="completed",
            findings=findings,
            raw_summary={
                "message": (
                    f"ZAP taraması tamamlandı; {len(findings)} bulgu kaydedildi."
                ),
                "target": canonical_target,
                "alerts_received": min(len(raw_alerts), ZAP_MAX_ALERTS),
            },
            severity_hints={
                "missing_security_header": "low",
                "cookie_configuration": "low",
                "web_vulnerability": "medium",
            },
        )
    except (
        HTTPError,
        URLError,
        TimeoutError,
        socket.timeout,
        OSError,
        RuntimeError,
        ValueError,
    ) as exc:
        if _is_timeout_error(exc):
            return _failed(
                "ZAP API isteği zaman aşımına uğradı.",
                "timed_out",
                timeout_seconds=settings.lab_zap_timeout_seconds,
            )
        return _failed(f"ZAP motoru başarısız oldu: {str(exc)[:500]}")