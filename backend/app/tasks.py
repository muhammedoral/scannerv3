from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
import logging
import subprocess
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.engines.active_web_engine import run_active_web_engine
from app.engines.base import EngineResult
from app.engines.cmseek_engine import run_cmseek_engine
from app.engines.fuzz_engine import run_fuzz_engine
from app.engines.nikto_engine import run_nikto_engine
from app.engines.nmap_engine import run_nmap_engine
from app.engines.nuclei_engine import run_nuclei_engine
from app.engines.observatory_engine import run_observatory_engine
from app.engines.shodan_engine import run_shodan_engine
from app.engines.ssl_engine import run_ssl_engine
from app.engines.wapiti_engine import run_wapiti_engine
from app.engines.zap_engine import run_zap_engine
from app.gemini_analysis import (
    GeminiAnalysisError,
    analyze_engine_results,
    canonical_finding_key,
    collect_detected_stack,
    compute_iso27005_score,
)
from app.models import Scan, ScanReport, utc_now
from app.notifier import send_scan_notification
from app.passive_checks import check_lab_http_and_headers
from app.target_policy import (
    TargetPolicyError,
    is_lab_target_url,
    validate_allowed_target_url,
)
from app.worker import celery_app

logger = logging.getLogger(__name__)

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "unknown": 1,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_ENGINE_STAGES: tuple[tuple[str, str, int, str, Callable[[str], EngineResult]], ...] = (
    ("zap", "OWASP ZAP", 120, "Hedef web uygulamasında sayfa keşfi ve pasif/aktif güvenlik analizi yapılıyor.", run_zap_engine),
    ("wapiti", "Wapiti", 120, "Form, girdi ve parametrelerde güvenlik zafiyetleri kontrol ediliyor.", run_wapiti_engine),
    ("nuclei", "Nuclei", 120, "Teknoloji, yapılandırma ve güncel web CVE şablonlarıyla tarama yapılıyor.", run_nuclei_engine),
    ("nikto", "Nikto", 120, "Sunucu başlıkları, dizinler ve eski bileşen kontrolleri yürütülüyor.", run_nikto_engine),
    ("fuzz", "ffuf", 75, "Bağlantılar dışında gizli dizin ve dosya yolları keşfediliyor.", run_fuzz_engine),
    ("active_web", "Aktif Web", 90, "Hassas dosya, sürüm/CVE, çerez, SRI, CORS, XSS/HTML, SQLi, brute-force hız sınırı ve upload kontrolleri yapılıyor.", run_active_web_engine),
    ("cmseek", "CMSeeK", 60, "İçerik yönetim sistemi ve sürüm bilgisi tespit ediliyor.", run_cmseek_engine),
    ("shodan", "Shodan", 45, "Hedef IP için açık servis ve CVE kayıtları kontrol ediliyor.", run_shodan_engine),
    ("observatory", "Observatory", 45, "HTTP güvenlik başlıkları ve sıkılaştırma puanı değerlendiriliyor.", run_observatory_engine),
    ("sslyze", "SSLyze", 60, "TLS/SSL sertifikası ve şifreleme protokolleri analiz ediliyor.", run_ssl_engine),
    ("nmap", "Nmap", 55, "Açık portlar, servis sürümleri ve eski protokoller (-T4) taranıyor.", run_nmap_engine),
)


def _is_scan_cancelled(session: Session, scan: Scan) -> bool:
    session.refresh(scan)
    return scan.status != "running"


def _execute_stage_safely(
    engine_key: str,
    label: str,
    timeout_seconds: int,
    run_engine: Callable[[str], EngineResult],
    target_url: str,
) -> EngineResult:
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(run_engine, target_url)
    try:
        res = future.result(timeout=timeout_seconds)
        if isinstance(res, EngineResult):
            return res
        return EngineResult(
            tool_name=engine_key,
            status="failed",
            findings=[],
            raw_summary={"message": f"{label} geçersiz çıktı döndürdü; diğer motora geçildi."},
            severity_hints={},
        )
    except (FutureTimeoutError, subprocess.TimeoutExpired):
        logger.warning("Engine %s timed out after %ss for %s", engine_key, timeout_seconds, target_url)
        return EngineResult(
            tool_name=engine_key,
            status="timed_out",
            findings=[],
            raw_summary={
                "message": f"{label} {timeout_seconds} saniye içinde yanıt vermedi; iptal edilip sıradaki motora geçildi."
            },
            severity_hints={},
        )
    except Exception as exc:
        logger.warning("Engine %s failed for %s: %s", engine_key, target_url, exc)
        return EngineResult(
            tool_name=engine_key,
            status="failed",
            findings=[],
            raw_summary={
                "message": f"{label} başarısız oldu ({type(exc).__name__}); sıradaki motora geçildi."
            },
            severity_hints={},
        )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _build_deduped_fallback(
    engine_results: list[EngineResult],
    target_url: str,
    reason: str,
) -> dict[str, object]:
    seen: dict[str, dict[str, object]] = {}
    for eng in sorted(engine_results, key=lambda e: e.tool_name):
        sorted_findings = sorted(
            eng.findings,
            key=lambda f: (-_SEVERITY_RANK.get(f.severity, 1), f.finding_id, f.title),
        )
        for f in sorted_findings:
            key, tr_title = canonical_finding_key(
                f.title,
                f.description,
                f.evidence,
            )
            eff_sev = f.severity
            if key in seen:
                desc = str(seen[key]["description"])
                if eng.tool_name not in desc:
                    seen[key]["description"] = f"{desc} (Ayrıca {eng.tool_name} motoru da tespit etti.)"
                prev_sev = str(seen[key]["severity"])
                if _SEVERITY_RANK.get(eff_sev, 1) > _SEVERITY_RANK.get(prev_sev, 1):
                    seen[key]["severity"] = eff_sev
                continue

            seen[key] = {
                "title": tr_title or f.title,
                "severity": eff_sev,
                "owasp_category": "N/A (Bilgilendirme)" if eff_sev == "info" else "Motor Bulgusu",
                "source_tool": eng.tool_name,
                "location": f.url or target_url,
                "threat_scenario": f.description,
                "impact": f.description,
                "risk_likelihood": "Düşük" if eff_sev in {"info", "low"} else "Orta",
                "confidentiality_impact": "Düşük" if eff_sev in {"low", "info"} else "Orta",
                "integrity_impact": "Düşük" if eff_sev in {"low", "info"} else "Orta",
                "availability_impact": "Yok",
                "business_continuity_impact": "İnceleme gerektirir.",
                "risk_rationale": f.description,
                "risk_treatment": "Kabul" if eff_sev == "info" else "Azaltma",
                "description": f"{f.description} (Tespit eden: {eng.tool_name})",
                "short_term_actions": ["İlgili bulguyu doğrulayıp yapılandırmayı gözden geçirin."],
                "long_term_actions": ["Düzenli güvenlik taraması ve yama yönetimi uygulayın."],
                "remediation_code": "// İlgili servis veya uygulama yapılandırmasını güncelleyin.",
            }

    items = sorted(
        seen.values(),
        key=lambda item: (
            -_SEVERITY_RANK.get(str(item["severity"]), 1),
            str(item["title"]).lower(),
        ),
    )[:40]
    score, risk_level = compute_iso27005_score(items)
    return {
        "security_score": score,
        "iso_27005_risk_level": risk_level,
        "detected_stack": collect_detected_stack(engine_results),
        "executive_summary": (
            f"Yapay zekâ analiz aşaması tamamlanamadı ({reason}); "
            "çalışan motorların tekilleştirilmiş bulguları ve ISO/IEC 27005 risk skoru aşağıda listelendi."
        ),
        "finding_locations_summary": None,
        "findings": items,
    }


@celery_app.task(name="app.tasks.prepare_scan")
def prepare_scan(
    scan_id: str,
    _selected_engines: list[str] | None = None,
) -> None:
    engine_results: list[EngineResult] = []
    with SessionLocal() as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise RuntimeError(f"Scan job {scan_id} was not found.")
        if scan.status != "queued":
            return

        recipient = scan.notify_email
        scan.status = "running"
        scan.progress = 5
        scan.message = "Tarama işi arka plan worker'ı tarafından alındı; 11 motorlu tam denetim başlatılıyor."
        scan.updated_at = utc_now()
        session.commit()

        try:
            allowed_target = validate_allowed_target_url(scan.target_url)
            target_hostname = urlsplit(allowed_target).hostname
            is_lab_target = is_lab_target_url(allowed_target)

            if is_lab_target and not settings.lab_mode_enabled:
                raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
            if scan.domain.hostname != target_hostname:
                raise TargetPolicyError("Tarama hedefi doğrulanmış alan adı ile eşleşmiyor.")
            if settings.domain_verification_required and not is_lab_target and scan.domain.verified_at is None:
                raise TargetPolicyError("Alan adı sahipliği doğrulanmamış.")

            if _is_scan_cancelled(session, scan):
                return

            scan.progress = 15
            scan.message = "Ön Kontrol — Hedef HTTP erişimi, TLS sertifikası ve güvenlik başlıkları inceleniyor."
            scan.updated_at = utc_now()
            session.commit()

            report = check_lab_http_and_headers(allowed_target)
            active_stages = list(_ENGINE_STAGES)
            total_stages = len(active_stages)

            for idx, (engine_key, label, timeout_sec, desc, run_engine) in enumerate(active_stages):
                if _is_scan_cancelled(session, scan):
                    logger.info("Scan %s cancelled before stage %s; stopping.", scan_id, engine_key)
                    return

                stage_progress = 20 + int((idx / total_stages) * 72)
                scan.progress = stage_progress
                scan.message = f"Aşama {idx + 1}/{total_stages} — {label}: {desc}"
                scan.updated_at = utc_now()
                session.commit()

                engine_result = _execute_stage_safely(
                    engine_key,
                    label,
                    timeout_sec,
                    run_engine,
                    allowed_target,
                )
                engine_results.append(engine_result)

                if _is_scan_cancelled(session, scan):
                    logger.info("Scan %s cancelled during stage %s; stopping.", scan_id, engine_key)
                    return

                next_progress = 20 + int(((idx + 1) / total_stages) * 72)
                if engine_result.status in {"failed", "timed_out"}:
                    scan.progress = next_progress
                    scan.message = (
                        f"[FAIL:{engine_key}] {label} başarısız oldu/zaman aşımına uğradı; "
                        "sıradaki motora geçiliyor."
                    )
                    scan.updated_at = utc_now()
                    session.commit()

            if _is_scan_cancelled(session, scan):
                return

            scan.progress = 96
            scan.message = (
                f"Son Aşama — {settings.llm_provider.title()}, bulguları yanlış alarmlardan arındırıp kod çözümlü Türkçe rapor hazırlıyor."
            )
            scan.updated_at = utc_now()
            session.commit()

            try:
                analysis_result = analyze_engine_results(
                    engine_results,
                    target_url=allowed_target,
                )
                score, risk_level = compute_iso27005_score(analysis_result.findings)
                analysis_payload = analysis_result.model_dump(mode="json")
                analysis_payload["security_score"] = score
                analysis_payload["iso_27005_risk_level"] = risk_level
            except GeminiAnalysisError as exc:
                logger.warning(
                    "%s analysis failed for scan %s: %s — deduped fallback generated.",
                    settings.llm_provider,
                    scan_id,
                    exc,
                )
                analysis_payload = _build_deduped_fallback(engine_results, allowed_target, str(exc))

            if _is_scan_cancelled(session, scan):
                return

            serialized_engines = [
                engine_result.model_dump(mode="json")
                for engine_result in engine_results
            ]

            report.update(analysis_payload)
            report["engines"] = serialized_engines
            report["raw_artifacts"] = {
                eng["tool_name"]: eng
                for eng in serialized_engines
                if isinstance(eng, dict) and eng.get("tool_name")
            }
            report["selected_engines"] = [s[0] for s in active_stages]
            report["scan_id"] = scan.id
            report["target_url"] = allowed_target
            report["scan_mode"] = "lab" if is_lab_target else "public"
            session.add(ScanReport(scan_id=scan.id, results=report))
            scan.status = "completed"
            scan.progress = 100
            scan.message = "Denetim tamamlandı: Kod çözümlü Türkçe PDF rapor ve ham motor çıktıları hazır."
            scan.updated_at = utc_now()
            session.commit()

            raw_score = report.get("security_score")
            score_val = raw_score if isinstance(raw_score, int) and not isinstance(raw_score, bool) else None
            raw_risk = report.get("iso_27005_risk_level")
            risk_val = raw_risk if isinstance(raw_risk, str) else None
            raw_summary = report.get("executive_summary")
            summary_val = raw_summary if isinstance(raw_summary, str) else None
            raw_findings = report.get("findings")
            findings_list = (
                [item for item in raw_findings if isinstance(item, dict)]
                if isinstance(raw_findings, list)
                else []
            )
            send_scan_notification(
                scan_id=scan.id,
                target_url=allowed_target,
                status="completed",
                progress=100,
                message=scan.message,
                recipient=recipient,
                security_score=score_val,
                risk_level=risk_val,
                findings_count=len(findings_list),
                executive_summary=summary_val,
                top_findings=findings_list,
                report_data=report,
                async_send=False,
            )
        except TargetPolicyError as exc:
            session.rollback()
            scan = session.get(Scan, scan_id)
            if scan is None:
                raise
            scan.status = "blocked"
            scan.progress = 0
            scan.message = f"Hedef politikası nedeniyle iş durduruldu: {exc}"
            scan.updated_at = utc_now()
            session.commit()
            send_scan_notification(
                scan_id=scan.id,
                target_url=scan.target_url,
                status="blocked",
                progress=0,
                message=scan.message,
                recipient=scan.notify_email,
                async_send=False,
            )
        except Exception:
            session.rollback()
            logger.exception("Scan task failed for scan %s", scan_id)
            scan = session.get(Scan, scan_id)
            if scan is None:
                raise
            if scan.status == "running":
                last_progress = scan.progress
                scan.status = "failed"
                scan.progress = 0
                scan.message = "Tarama beklenmeyen bir hata nedeniyle tamamlanamadı. Ayrıntılar sunucu günlüklerine yazıldı."
                scan.updated_at = utc_now()
                session.commit()
                partial_serialized = [
                    eng.model_dump(mode="json") for eng in engine_results
                ]
                send_scan_notification(
                    scan_id=scan.id,
                    target_url=scan.target_url,
                    status="failed",
                    progress=last_progress,
                    message=scan.message,
                    recipient=scan.notify_email,
                    partial_engines=partial_serialized,
                    async_send=False,
                )