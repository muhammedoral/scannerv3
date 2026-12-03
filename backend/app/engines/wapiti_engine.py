import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urljoin

from app.engines.base import (
    EngineFinding,
    EngineResult,
    EngineStatus,
    Severity,
    bounded_text,
    is_in_scope_url,
)
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

WAPITI_PROCESS_TIMEOUT_SECONDS = 240
WAPITI_MAX_OUTPUT_BYTES = 10_000_000
WAPITI_MAX_FINDINGS = 500
WAPITI_MODULES = "xss,sql,crlf,redirect,cookieflags,csp,csrf,exec,file,ssrf,xxe"

_SEVERITY_MAP: dict[int, Severity] = {
    0: "info",
    1: "low",
    2: "medium",
    3: "high",
    4: "critical",
}


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="wapiti",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={
            "0": "info",
            "1": "low",
            "2": "medium",
            "3": "high",
            "4": "critical",
        },
    )


def run_wapiti_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    try:
        with tempfile.TemporaryDirectory(prefix="scannerv3-wapiti-") as temp_dir:
            temp_path = Path(temp_dir)
            output_path = temp_path / "report.json"
            command = [
                "wapiti",
                "-u",
                canonical_target,
                "--scope",
                "domain",
                "-m",
                WAPITI_MODULES,
                "-d",
                "3",
                "--max-scan-time",
                "180",
                "--max-attack-time",
                "30",
                "--max-links-per-page",
                "50",
                "--max-files-per-dir",
                "50",
                "--max-parameters",
                "50",
                "--tasks",
                "8",
                "-t",
                "10",
                "--no-bugreport",
                "--store-session",
                str(temp_path / "session"),
                "--store-config",
                str(temp_path / "config"),
                "-f",
                "json",
                "-o",
                str(output_path),
                "-v",
                "0",
            ]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=WAPITI_PROCESS_TIMEOUT_SECONDS,
                check=False,
            )
            if result.returncode != 0:
                return _failure(
                    "failed",
                    "Wapiti hata kodu ile sonlandı.",
                    exit_code=result.returncode,
                    error=(result.stderr or result.stdout or "").strip()[:500],
                )
            try:
                with output_path.open("rb") as output_file:
                    output = output_file.read(WAPITI_MAX_OUTPUT_BYTES + 1)
            except OSError as exc:
                return _failure(
                    "failed",
                    f"Wapiti JSON raporu okunamadı: {str(exc)[:300]}",
                )
            if len(output) > WAPITI_MAX_OUTPUT_BYTES:
                return _failure(
                    "failed",
                    "Wapiti JSON raporu boyut sınırını aştı.",
                    output_bytes=len(output),
                )
    except subprocess.TimeoutExpired as exc:
        detail = exc.stderr or ""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        return _failure(
            "timed_out",
            f"Wapiti {WAPITI_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=WAPITI_PROCESS_TIMEOUT_SECONDS,
            error=detail.strip()[-500:] or None,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"Wapiti çalıştırılamadı: {str(exc)[:300]}")

    try:
        report = json.loads(output)
    except json.JSONDecodeError:
        return _failure("failed", "Wapiti geçersiz JSON döndürdü.")
    if not isinstance(report, dict):
        return _failure("failed", "Wapiti raporu beklenmeyen bir biçimde.")

    vulnerabilities = report.get("vulnerabilities", {})
    if not isinstance(vulnerabilities, dict):
        return _failure("failed", "Wapiti zafiyet listesi beklenmeyen bir biçimde.")

    findings: list[EngineFinding] = []
    out_of_scope_findings = 0
    observed_count = 0
    for category, entries in vulnerabilities.items():
        if not isinstance(category, str) or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_path = bounded_text(entry.get("path"), 1_000) or bounded_text(
                entry.get("url"),
                1_000,
            )
            finding_url = (
                urljoin(f"{canonical_target}/", raw_path)
                if raw_path is not None
                else canonical_target
            )
            if not is_in_scope_url(finding_url, canonical_target):
                out_of_scope_findings += 1
                continue

            observed_count += 1
            level = entry.get("level")
            severity = (
                _SEVERITY_MAP.get(level, "unknown")
                if isinstance(level, int) and not isinstance(level, bool)
                else "unknown"
            )
            description = (
                bounded_text(entry.get("info"), 2_000)
                or f"Wapiti {category[:200]} zafiyeti bildirdi."
            )
            method = bounded_text(entry.get("method"), 20)
            parameter = bounded_text(entry.get("parameter"), 200)
            if len(findings) < WAPITI_MAX_FINDINGS:
                findings.append(
                    EngineFinding(
                        finding_id=f"wapiti-{observed_count}",
                        title=category[:300],
                        severity=severity,
                        description=description,
                        url=finding_url[:1_000],
                        evidence={
                            "category": category[:200],
                            "method": method,
                            "parameter": parameter,
                            "level": (
                                level
                                if isinstance(level, int) and not isinstance(level, bool)
                                else None
                            ),
                        },
                    )
                )

    truncated = observed_count > WAPITI_MAX_FINDINGS
    return EngineResult(
        tool_name="wapiti",
        status="partial" if truncated else "completed",
        findings=findings,
        raw_summary={
            "message": f"Wapiti taramayı tamamladı ve {len(findings)} bulgu kaydetti.",
            "target": canonical_target,
            "findings_found": observed_count,
            "out_of_scope_findings": out_of_scope_findings,
            "truncated": truncated,
        },
        severity_hints={
            "0": "info",
            "1": "low",
            "2": "medium",
            "3": "high",
            "4": "critical",
        },
    )