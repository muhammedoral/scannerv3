import json
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from app.engines.base import (
    EngineFinding,
    EngineResult,
    EngineStatus,
    bounded_text,
    is_in_scope_url,
)
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

CMSEEK_ROOT = Path("/opt/cmseek")
CMSEEK_PROCESS_TIMEOUT_SECONDS = 120
CMSEEK_MAX_OUTPUT_BYTES = 5_000_000


def _failure(
    status: EngineStatus,
    message: str,
    **summary: object,
) -> EngineResult:
    return EngineResult(
        tool_name="cmseek",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"cms_detected": "info"},
    )


def _launcher() -> str:
    return "\n".join(
        (
            "import os, runpy, sys",
            "result_root, target = sys.argv[1:3]",
            f"sys.path.insert(0, {str(CMSEEK_ROOT)!r})",
            "import cmseekdb.basic as cmseek",
            "cmseek.access_directory = result_root",
            "os.makedirs(os.path.join(result_root, 'Result'), exist_ok=True)",
            "sys.argv = ['cmseek.py', '--url', target, '--batch', '--follow-redirect']",
            f"runpy.run_path({str(CMSEEK_ROOT / 'cmseek.py')!r}, run_name='__main__')",
        )
    )


def run_cmseek_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)

    try:
        with tempfile.TemporaryDirectory(prefix="scannerv3-cmseek-") as temp_dir:
            command = [
                sys.executable,
                "-c",
                _launcher(),
                temp_dir,
                canonical_target,
            ]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=CMSEEK_PROCESS_TIMEOUT_SECONDS,
                check=False,
            )
            output_bytes = len((result.stdout or "").encode("utf-8"))
            if result.returncode != 0:
                return _failure(
                    "failed",
                    "CMSeeK hata kodu ile sonlandı.",
                    exit_code=result.returncode,
                    error=(result.stderr or result.stdout or "").strip()[:500],
                )
            if output_bytes > CMSEEK_MAX_OUTPUT_BYTES:
                return _failure(
                    "failed",
                    "CMSeeK çıktısı boyut sınırını aştı.",
                    output_bytes=output_bytes,
                )

            target_name = urlsplit(canonical_target).netloc.replace(":", "_")
            report_path = Path(temp_dir) / "Result" / target_name / "cms.json"
            try:
                with report_path.open("rb") as report_file:
                    report_data = report_file.read(CMSEEK_MAX_OUTPUT_BYTES + 1)
            except OSError as exc:
                return _failure(
                    "failed",
                    f"CMSeeK JSON raporu okunamadı: {str(exc)[:300]}",
                )
            if len(report_data) > CMSEEK_MAX_OUTPUT_BYTES:
                return _failure(
                    "failed",
                    "CMSeeK JSON raporu boyut sınırını aştı.",
                    report_bytes=len(report_data),
                )
    except subprocess.TimeoutExpired as exc:
        detail = exc.stderr or ""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        return _failure(
            "timed_out",
            f"CMSeeK {CMSEEK_PROCESS_TIMEOUT_SECONDS} saniyelik süre sınırına ulaştı.",
            timeout_seconds=CMSEEK_PROCESS_TIMEOUT_SECONDS,
            error=detail.strip()[-500:] or None,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"CMSeeK çalıştırılamadı: {str(exc)[:300]}")

    try:
        report = json.loads(report_data)
    except json.JSONDecodeError:
        return _failure("failed", "CMSeeK geçersiz JSON döndürdü.")
    if not isinstance(report, dict):
        return _failure("failed", "CMSeeK raporu beklenmeyen bir biçimde.")

    reported_target = bounded_text(report.get("target_url"), 1_000) or bounded_text(
        report.get("url"),
        1_000,
    )
    if reported_target and reported_target.startswith(("http://", "https://")):
        if not is_in_scope_url(reported_target, canonical_target):
            return _failure(
                "failed",
                "CMSeeK raporu kapsam dışı bir hedef adresi içeriyor.",
            )

    cms_id = bounded_text(report.get("cms_id"), 100)
    cms_name = bounded_text(report.get("cms_name"), 200)
    cms_version = bounded_text(report.get("cms_version"), 100)
    if cms_version == "0":
        cms_version = None

    findings: list[EngineFinding] = []
    if cms_id and cms_name:
        version_label = f" {cms_version}" if cms_version else ""
        findings.append(
            EngineFinding(
                finding_id=f"cmseek-{cms_id[:80]}",
                title=f"{cms_name}{version_label} tespit edildi",
                severity="info",
                description="CMSeeK hedef web uygulamasında CMS ve sürüm tespiti gerçekleştirdi.",
                url=canonical_target,
                evidence={
                    "cms_id": cms_id,
                    "cms_name": cms_name,
                    "cms_version": cms_version,
                    "cms_url": bounded_text(report.get("cms_url"), 500),
                },
            )
        )

    return EngineResult(
        tool_name="cmseek",
        status="completed",
        findings=findings,
        raw_summary={
            "message": (
                f"CMSeeK hedef üzerinde {cms_name} tespit etti."
                if cms_name
                else "CMSeeK taramayı tamamladı; bilinen bir CMS tespit edilmedi."
            ),
            "target": canonical_target,
            "cms_detected": bool(cms_id and cms_name),
            "cms_id": cms_id,
            "cms_name": cms_name,
            "cms_version": cms_version,
        },
        severity_hints={"cms_detected": "info"},
    )