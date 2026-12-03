import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from app.engines.base import (
    EngineFinding,
    EngineResult,
    EngineStatus,
    bounded_text,
    is_in_scope_url,
)
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NIKTO_PROCESS_TIMEOUT_SECONDS = 210
NIKTO_HOST_TIMEOUT = "180s"
NIKTO_REQUEST_TIMEOUT_SECONDS = "10"
NIKTO_MAX_OUTPUT_BYTES = 10_000_000
NIKTO_MAX_FINDINGS = 500


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="nikto",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"risky_path": "unknown", "server_header": "info"},
    )


def run_nikto_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    try:
        with tempfile.TemporaryDirectory(prefix="scannerv3-nikto-") as temp_dir:
            output_path = Path(temp_dir) / "nikto.json"
            command = [
                "nikto",
                "-host",
                canonical_target,
                "-nointeractive",
                "-nocheck",
                "-maxtime",
                NIKTO_HOST_TIMEOUT,
                "-timeout",
                NIKTO_REQUEST_TIMEOUT_SECONDS,
                "-output",
                str(output_path),
                "-Format",
                "json",
            ]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=NIKTO_PROCESS_TIMEOUT_SECONDS,
                check=False,
            )
            if result.returncode != 0:
                return _failure(
                    "failed",
                    "Nikto hata kodu ile sonlandı.",
                    exit_code=result.returncode,
                    error=(result.stderr or result.stdout or "").strip()[:500],
                )
            tool_output = f"{result.stdout or ''}\n{result.stderr or ''}".casefold()
            time_limit_reached = "maximum execution time" in tool_output
            try:
                with output_path.open("rb") as output_file:
                    output = output_file.read(NIKTO_MAX_OUTPUT_BYTES + 1)
            except OSError as exc:
                return _failure(
                    "failed",
                    f"Nikto JSON raporu okunamadı: {str(exc)[:300]}",
                )
            if len(output) > NIKTO_MAX_OUTPUT_BYTES:
                return _failure(
                    "failed",
                    "Nikto JSON raporu boyut sınırını aştı.",
                    output_bytes=len(output),
                )
    except subprocess.TimeoutExpired:
        return _failure(
            "timed_out",
            f"Nikto {NIKTO_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=NIKTO_PROCESS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"Nikto çalıştırılamadı: {str(exc)[:300]}")

    try:
        raw_hosts = json.loads(output)
    except json.JSONDecodeError:
        return _failure("failed", "Nikto geçersiz JSON döndürdü.")
    if not isinstance(raw_hosts, list):
        return _failure("failed", "Nikto raporu beklenmeyen bir biçimde.")

    findings: list[EngineFinding] = []
    observed_count = 0
    for host_index, host_result in enumerate(raw_hosts):
        if not isinstance(host_result, dict):
            continue
        server_banner = bounded_text(host_result.get("server_banner"), 500)
        if server_banner:
            observed_count += 1
            if len(findings) < NIKTO_MAX_FINDINGS:
                findings.append(
                    EngineFinding(
                        finding_id=f"nikto-server-banner-{host_index}",
                        title="Sunucu bilgisi (Server banner) açıkta",
                        severity="info",
                        description="Nikto HTTP yanıtında sunucu yazılım bilgisini tespit etti.",
                        url=canonical_target,
                        evidence={
                            "category": "server_header",
                            "server_banner": server_banner,
                        },
                    )
                )

        vulnerabilities = host_result.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            continue
        for item_index, item in enumerate(vulnerabilities):
            if not isinstance(item, dict):
                continue
            message = bounded_text(item.get("msg"), 2_000)
            raw_url = bounded_text(item.get("url"), 1_000) or "/"
            if message is None:
                continue
            item_url = urljoin(f"{canonical_target}/", raw_url)
            if not is_in_scope_url(item_url, canonical_target):
                continue

            category = (
                "server_header"
                if "header" in message.casefold()
                else "risky_path"
                if urlsplit(item_url).path not in {"", "/"}
                else "web_finding"
            )

            observed_count += 1
            if len(findings) >= NIKTO_MAX_FINDINGS:
                continue
            nikto_id = bounded_text(item.get("id"), 100) or "unknown"
            method = bounded_text(item.get("method"), 20)
            findings.append(
                EngineFinding(
                    finding_id=f"nikto-{host_index}-{item_index}-{nikto_id}",
                    title=(
                        "HTTP başlık bulgusu"
                        if category == "server_header"
                        else "Riskli yol veya dosya bulgusu"
                        if category == "risky_path"
                        else "Nikto sunucu bulgusu"
                    ),
                    severity="unknown",
                    description=message,
                    url=item_url,
                    evidence={
                        "category": category,
                        "nikto_id": nikto_id,
                        "method": method,
                    },
                )
            )

    truncated = observed_count > NIKTO_MAX_FINDINGS
    return EngineResult(
        tool_name="nikto",
        status="partial" if truncated or time_limit_reached else "completed",
        findings=findings,
        raw_summary={
            "message": f"Nikto taramayı tamamladı ve {len(findings)} bulgu kaydetti.",
            "target": canonical_target,
            "findings_found": observed_count,
            "truncated": truncated,
            "time_limit_reached": time_limit_reached,
        },
        severity_hints={"risky_path": "unknown", "server_header": "info"},
    )