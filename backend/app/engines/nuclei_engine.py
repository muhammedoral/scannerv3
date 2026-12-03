import json
import subprocess
from pathlib import Path

from app.engines.base import EngineFinding, EngineResult, EngineStatus, Severity, is_in_scope_url
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NUCLEI_PROCESS_TIMEOUT_SECONDS = 240
NUCLEI_MAX_OUTPUT_BYTES = 10_000_000
NUCLEI_MAX_FINDINGS = 500
NUCLEI_TEMPLATES_DIR = "/opt/nuclei-templates"

_SEVERITY_MAP: dict[str, Severity] = {
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="nuclei",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={
            "template_match": "unknown",
            "info": "info",
            "low": "low",
            "medium": "medium",
            "high": "high",
            "critical": "critical",
        },
    )


def run_nuclei_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    http_templates_dir = Path(NUCLEI_TEMPLATES_DIR) / "http"
    template_arg = (
        str(http_templates_dir)
        if http_templates_dir.exists()
        else NUCLEI_TEMPLATES_DIR
    )

    command = [
        "nuclei",
        "-u",
        canonical_target,
        "-t",
        template_arg,
        "-severity",
        "info,low,medium,high,critical",
        "-pt",
        "http",
        "-etags",
        "dos",
        "-rl",
        "50",
        "-c",
        "10",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-no-interactsh",
        "-duc",
        "-jsonl",
        "-silent",
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=NUCLEI_PROCESS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        detail = exc.stderr or ""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        return _failure(
            "timed_out",
            f"Nuclei {NUCLEI_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=NUCLEI_PROCESS_TIMEOUT_SECONDS,
            error=detail.strip()[-500:] or None,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"Nuclei çalıştırılamadı: {str(exc)[:300]}")

    output = result.stdout or ""
    output_bytes = len(output.encode("utf-8"))
    if result.returncode != 0:
        return _failure(
            "failed",
            "Nuclei hata kodu ile sonlandı.",
            exit_code=result.returncode,
            error=(result.stderr or "").strip()[:500],
        )
    if output_bytes > NUCLEI_MAX_OUTPUT_BYTES:
        return _failure(
            "failed",
            "Nuclei JSONL çıktısı boyut sınırını aştı.",
            output_bytes=output_bytes,
        )

    findings: list[EngineFinding] = []
    matches_found = 0
    out_of_scope_matches = 0
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return _failure(
                "failed",
                "Nuclei geçersiz JSONL döndürdü.",
                line_number=line_number,
            )
        if not isinstance(record, dict):
            continue

        info = record.get("info")
        if not isinstance(info, dict):
            continue
        severity_text = info.get("severity")
        severity = (
            _SEVERITY_MAP.get(severity_text.casefold(), "unknown")
            if isinstance(severity_text, str)
            else "unknown"
        )
        title_value = info.get("name")
        template_id_value = record.get("template-id")
        title = title_value[:300] if isinstance(title_value, str) else "Nuclei şablon eşleşmesi"
        template_id = (
            template_id_value[:200]
            if isinstance(template_id_value, str)
            else "unknown"
        )
        matched_at = record.get("matched-at")
        host = record.get("host")
        candidate_url = matched_at if isinstance(matched_at, str) else host
        finding_url = (
            candidate_url
            if isinstance(candidate_url, str)
            and candidate_url.startswith(("http://", "https://"))
            else canonical_target
        )
        if not is_in_scope_url(finding_url, canonical_target):
            out_of_scope_matches += 1
            continue

        matches_found += 1
        description_value = info.get("description")
        description = (
            description_value[:2_000]
            if isinstance(description_value, str) and description_value
            else "Nuclei hedef üzerinde bir güvenlik şablonu eşleşmesi tespit etti."
        )
        matcher_name = record.get("matcher-name")
        if len(findings) < NUCLEI_MAX_FINDINGS:
            findings.append(
                EngineFinding(
                    finding_id=f"nuclei-{template_id}-{matches_found}",
                    title=title,
                    severity=severity,
                    description=description,
                    url=finding_url[:1_000],
                    evidence={
                        "template_id": template_id,
                        "matcher_name": (
                            matcher_name[:200]
                            if isinstance(matcher_name, str)
                            else None
                        ),
                        "matched_at": finding_url[:1_000],
                    },
                )
            )

    truncated = matches_found > NUCLEI_MAX_FINDINGS
    return EngineResult(
        tool_name="nuclei",
        status="partial" if truncated else "completed",
        findings=findings,
        raw_summary={
            "message": f"Nuclei taramayı tamamladı ve {matches_found} eşleşme buldu.",
            "target": canonical_target,
            "output_bytes": output_bytes,
            "matches_found": matches_found,
            "out_of_scope_matches": out_of_scope_matches,
            "truncated": truncated,
        },
        severity_hints={
            "template_match": "unknown",
            "info": "info",
            "low": "low",
            "medium": "medium",
            "high": "high",
            "critical": "critical",
        },
    )