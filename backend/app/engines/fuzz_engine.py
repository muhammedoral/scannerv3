import base64
import binascii
import json
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urljoin

from app.engines.base import EngineFinding, EngineResult, EngineStatus, is_in_scope_url
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

FFUF_PROCESS_TIMEOUT_SECONDS = 120
FFUF_MAX_OUTPUT_BYTES = 10_000_000
FFUF_MAX_FINDINGS = 500
FFUF_RATE_LIMIT = "50"
FFUF_MAX_RUNTIME_SECONDS = "90"
FFUF_WORDLIST = (
    "admin",
    "administrator",
    "api",
    "api/v1",
    "api/v2",
    "assets",
    "auth",
    "backup",
    "backup.sql",
    "backup.zip",
    "backups",
    "config",
    "config.json",
    "config.php",
    "console",
    "dashboard",
    "db",
    "debug",
    "docs",
    ".env",
    ".git/HEAD",
    ".git/config",
    ".htaccess",
    "ftp",
    "graphql",
    "health",
    "info.php",
    "login",
    "logs",
    "metrics",
    "openapi.json",
    "panel",
    "phpinfo.php",
    "phpmyadmin",
    "private",
    "register",
    "robots.txt",
    "server-status",
    "sitemap.xml",
    "static",
    "status",
    "swagger",
    "swagger-ui",
    "test",
    "uploads",
    "vendor",
    "wp-admin",
    "wp-config.php",
    "wp-login.php",
    "xmlrpc.php",
)
_FFUF_WORDLIST_SET = frozenset(FFUF_WORDLIST)


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="fuzz",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"hidden_path": "info"},
    )


def _integer(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _status_sort_key(finding: EngineFinding) -> tuple[int, str]:
    status_val = finding.evidence.get("status")
    status_num = status_val if isinstance(status_val, int) and not isinstance(status_val, bool) else 0
    return (status_num, finding.url or "")


def _decode_ffuf_word(raw_word: object) -> str | None:
    if not isinstance(raw_word, str) or not raw_word:
        return None
    if raw_word in _FFUF_WORDLIST_SET:
        return raw_word
    try:
        padded = raw_word + "=" * (-len(raw_word) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        if decoded and decoded.isprintable():
            return decoded
    except (binascii.Error, UnicodeDecodeError, ValueError):
        pass
    return raw_word


def run_fuzz_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    try:
        with tempfile.TemporaryDirectory(prefix="scannerv3-ffuf-") as temp_dir:
            wordlist_path = Path(temp_dir) / "wordlist.txt"
            wordlist_path.write_text(
                "\n".join(FFUF_WORDLIST) + "\n",
                encoding="utf-8",
            )
            command = [
                "ffuf",
                "-u",
                f"{canonical_target}/FUZZ",
                "-w",
                str(wordlist_path),
                "-rate",
                FFUF_RATE_LIMIT,
                "-t",
                "10",
                "-timeout",
                "10",
                "-maxtime",
                FFUF_MAX_RUNTIME_SECONDS,
                "-mc",
                "200,204,301,302,307,401,403,405,500",
                "-ac",
                "-noninteractive",
                "-s",
                "-json",
            ]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=FFUF_PROCESS_TIMEOUT_SECONDS,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        detail = exc.stderr or ""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        return _failure(
            "timed_out",
            f"ffuf {FFUF_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=FFUF_PROCESS_TIMEOUT_SECONDS,
            error=detail.strip()[-500:] or None,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"ffuf çalıştırılamadı: {str(exc)[:300]}")

    output = result.stdout or ""
    output_bytes = len(output.encode("utf-8"))
    if result.returncode != 0:
        return _failure(
            "failed",
            "ffuf hata kodu ile sonlandı.",
            exit_code=result.returncode,
            error=(result.stderr or output).strip()[:500],
        )
    if output_bytes > FFUF_MAX_OUTPUT_BYTES:
        return _failure(
            "failed",
            "ffuf JSONL çıktısı boyut sınırını aştı.",
            output_bytes=output_bytes,
        )

    findings: list[EngineFinding] = []
    observed_count = 0
    out_of_scope_matches = 0
    for line_number, line in enumerate(output.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return _failure(
                "failed",
                "ffuf geçersiz JSONL döndürdü.",
                line_number=line_number,
            )
        if not isinstance(record, dict):
            continue

        inputs = record.get("input")
        word = _decode_ffuf_word(inputs.get("FUZZ")) if isinstance(inputs, dict) else None
        clean_word = word.lstrip("/") if word is not None else None
        raw_url = record.get("url")
        finding_url = (
            raw_url
            if isinstance(raw_url, str)
            else urljoin(f"{canonical_target}/", clean_word)
            if clean_word is not None
            else None
        )
        if finding_url is None:
            continue
        if not is_in_scope_url(finding_url, canonical_target):
            out_of_scope_matches += 1
            continue

        status_code = _integer(record.get("status"))
        if status_code is None:
            continue
        observed_count += 1
        if len(findings) < FFUF_MAX_FINDINGS:
            findings.append(
                EngineFinding(
                    finding_id=f"ffuf-{observed_count}",
                    title=(
                        f"Gizli dizin veya dosya: /{clean_word}"
                        if clean_word
                        else "Gizli dizin veya dosya"
                    ),
                    severity="info",
                    description=(
                        f"ffuf '/{clean_word}' yolu için HTTP {status_code} yanıtı tespit etti."
                        if clean_word
                        else f"ffuf gizli bir yol için HTTP {status_code} yanıtı tespit etti."
                    ),
                    url=finding_url[:1_000],
                    evidence={
                        "word": clean_word[:200] if clean_word else None,
                        "status": status_code,
                        "length": _integer(record.get("length")),
                        "words": _integer(record.get("words")),
                        "lines": _integer(record.get("lines")),
                    },
                )
            )

    findings.sort(key=_status_sort_key)
    truncated = observed_count > FFUF_MAX_FINDINGS
    return EngineResult(
        tool_name="fuzz",
        status="partial" if truncated else "completed",
        findings=findings,
        raw_summary={
            "message": (
                f"ffuf {len(FFUF_WORDLIST)} girdilik wordlist ile taramayı tamamladı ve "
                f"{len(findings)} eşleşme buldu."
            ),
            "target": canonical_target,
            "wordlist_entries": len(FFUF_WORDLIST),
            "matches_found": observed_count,
            "out_of_scope_matches": out_of_scope_matches,
            "output_bytes": output_bytes,
            "truncated": truncated,
        },
        severity_hints={"hidden_path": "info"},
    )