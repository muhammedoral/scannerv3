import json
import subprocess
import threading
from pathlib import Path

from app.engines.base import EngineFinding, EngineResult, EngineStatus, Severity, is_in_scope_url
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NUCLEI_PROCESS_TIMEOUT_SECONDS = 100
NUCLEI_MAX_OUTPUT_BYTES = 10_000_000
NUCLEI_MAX_FINDINGS = 500

_TEMPLATE_ROOT_CANDIDATES = (
    Path("/home/app/nuclei-templates"),
    Path("/opt/nuclei-templates"),
    Path.home() / "nuclei-templates",
)

_FAST_TEMPLATE_SUBDIRS = (
    "http/technologies",
    "http/exposures/configs",
    "http/exposures/files",
    "http/misconfiguration",
    "http/cves/2025",
    "http/cves/2024",
    "http/cves/2023",
    "ssl",
)

_EXCLUDED_TAGS = (
    "dos,fuzz,intrusive,brute,aem,sap,citrix,vmware,fortinet,cisco,"
    "paloalto,weblogic,exchange,sharepoint,jira,confluence,jenkins,"
    "gitlab,kibana,elasticsearch"
)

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


def _nuclei_sort_key(finding: EngineFinding) -> tuple[str, str]:
    return (str(finding.evidence.get("template_id") or ""), finding.url or "")


def _find_templates_root() -> Path | None:
    for candidate in _TEMPLATE_ROOT_CANDIDATES:
        if (candidate / "http").is_dir():
            return candidate
    for candidate in _TEMPLATE_ROOT_CANDIDATES:
        if candidate.is_dir():
            return candidate
    return None


def _build_template_args(templates_root: Path | None) -> list[str]:
    if templates_root is None:
        return ["-tags", "tech,misconfig,exposure,cve,ssl,headers"]

    args: list[str] = []
    for rel in _FAST_TEMPLATE_SUBDIRS:
        subdir = templates_root / rel
        if subdir.exists():
            args.extend(["-t", str(subdir)])

    if args:
        return args

    http_dir = templates_root / "http"
    return ["-t", str(http_dir if http_dir.is_dir() else templates_root)]


def run_nuclei_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    templates_root = _find_templates_root()

    command = [
        "nuclei",
        "-u",
        canonical_target,
        *_build_template_args(templates_root),
        "-severity",
        "info,low,medium,high,critical",
        "-etags",
        _EXCLUDED_TAGS,
        "-rl",
        "150",
        "-c",
        "35",
        "-bs",
        "25",
        "-timeout",
        "5",
        "-retries",
        "0",
        "-mhe",
        "15",
        "-no-interactsh",
        "-duc",
        "-jsonl",
        "-silent",
    ]

    try:
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"Nuclei çalıştırılamadı: {str(exc)[:300]}")

    stdout_lines: list[str] = []
    stderr_chunks: list[str] = []
    output_bytes = 0

    def _read_stdout() -> None:
        nonlocal output_bytes
        if proc.stdout is None:
            return
        for line in proc.stdout:
            line_bytes = len(line.encode("utf-8", errors="ignore"))
            if output_bytes + line_bytes <= NUCLEI_MAX_OUTPUT_BYTES:
                stdout_lines.append(line)
                output_bytes += line_bytes

    def _read_stderr() -> None:
        if proc.stderr is None:
            return
        stderr_chunks.append(proc.stderr.read(8_192))

    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_read_stderr, daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=NUCLEI_PROCESS_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    t_out.join(timeout=3)
    t_err.join(timeout=2)
    stderr_text = "".join(stderr_chunks).strip()

    findings: list[EngineFinding] = []
    matches_found = 0
    out_of_scope_matches = 0

    for line in stdout_lines:
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            continue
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

    if timed_out and matches_found == 0:
        return _failure(
            "timed_out",
            f"Nuclei {NUCLEI_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=NUCLEI_PROCESS_TIMEOUT_SECONDS,
            error=stderr_text[-500:] or None,
        )

    if not timed_out and proc.returncode != 0 and matches_found == 0:
        return _failure(
            "failed",
            "Nuclei hata kodu ile sonlandı.",
            exit_code=proc.returncode,
            error=stderr_text[:500] or None,
        )

    findings.sort(key=_nuclei_sort_key)
    truncated = timed_out or matches_found > NUCLEI_MAX_FINDINGS
    status: EngineStatus = "partial" if truncated else "completed"
    msg = (
        f"Nuclei {NUCLEI_PROCESS_TIMEOUT_SECONDS} sn sınırına kadar {matches_found} eşleşme topladı (kısmi)."
        if timed_out
        else f"Nuclei (teknoloji, yapılandırma ve güncel CVE şablonları) {matches_found} eşleşme buldu."
    )
    return EngineResult(
        tool_name="nuclei",
        status=status,
        findings=findings,
        raw_summary={
            "message": msg,
            "target": canonical_target,
            "templates_root": str(templates_root) if templates_root else "default",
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