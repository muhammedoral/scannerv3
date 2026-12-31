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
from app.engines.fuzz_engine import run_fuzz_engine
from app.engines.nikto_engine import run_nikto_engine
from app.engines.nmap_engine import run_nmap_engine
from app.engines.nuclei_engine import run_nuclei_engine
from app.engines.ssl_engine import run_ssl_engine
from app.engines.wapiti_engine import run_wapiti_engine
from app.engines.zap_engine import run_zap_engine
from app.gemini_analysis import (
    GeminiAnalysisError,
    analyze_engine_results,
    canonical_finding_key,
    collect_detected_stack,
    is_known_false_positive,
    mask_tool_names,
)
from app.iso_scoring import (
    enrich_and_score_findings,
    normalize_asset_criticality,
    normalize_pii_role,
    normalize_risk_owner,
    normalize_sector_profile,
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

_ENGINE_STAGES: tuple[tuple[str, int, str, Callable[[str], EngineResult]], ...] = (
    ("zap", 120, "Hedef web uygulamasında sayfa keşfi ve güvenlik analizi yapılıyor.", run_zap_engine),
    ("wapiti", 120, "Form, girdi ve parametrelerde güvenlik zafiyetleri kontrol ediliyor.", run_wapiti_engine),
    ("nuclei", 120, "Teknoloji, yapılandırma ve güncel güvenlik şablonlarıyla tarama yapılıyor.", run_nuclei_engine),
    ("nikto", 120, "Sunucu başlıkları, dizinler ve bileşen yapılandırmaları denetleniyor.", run_nikto_engine),
    ("fuzz", 75, "Gizli dizin ve dosya yolları kontrol ediliyor.", run_fuzz_engine),
    ("active_web", 90, "Uygulama katmanı güvenlik kontrolleri (çerez, başlık, erişim ve girdi) yürütülüyor.", run_active_web_engine),
    ("sslyze", 60, "TLS/SSL sertifikası ve şifreleme protokolleri analiz ediliyor.", run_ssl_engine),
    ("nmap", 55, "Açık ağ portları ve servis yapılandırmaları taranıyor.", run_nmap_engine),
)


def _is_scan_cancelled(session: Session, scan: Scan) -> bool:
    session.refresh(scan)
    return scan.status != "running"


def _execute_stage_safely(
    engine_key: str,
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
            raw_summary={"message": "Aşama geçersiz çıktı döndürdü; sonraki adıma geçildi."},
            severity_hints={},
        )
    except (FutureTimeoutError, subprocess.TimeoutExpired):
        logger.warning("Engine %s timed out after %ss for %s", engine_key, timeout_seconds, target_url)
        return EngineResult(
            tool_name=engine_key,
            status="timed_out",
            findings=[],
            raw_summary={
                "message": f"Aşama {timeout_seconds} saniye içinde yanıt vermedi; sonraki adıma geçildi."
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
                "message": f"Aşama tamamlanamadı ({type(exc).__name__}); sonraki adıma geçildi."
            },
            severity_hints={},
        )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _build_deduped_fallback(
    engine_results: list[EngineResult],
    target_url: str,
    reason: str,
    *,
    sector_profile: str = "general",
    risk_owner: str = "Sistem Yöneticisi",
    asset_criticality: str = "standard",
    pii_role: str = "none",
    security_headers: list[dict[str, object]] | None = None,
    tls_valid: bool | None = None,
) -> dict[str, object]:
    seen: dict[str, dict[str, object]] = {}
    for eng in sorted(engine_results, key=lambda e: e.tool_name):
        sorted_findings = sorted(
            eng.findings,
            key=lambda f: (-_SEVERITY_RANK.get(f.severity, 1), f.finding_id, f.title),
        )
        for f in sorted_findings:
            if is_known_false_positive(f):
                continue
            key, tr_title = canonical_finding_key(
                f.title,
                f.description,
                f.evidence,
            )
            eff_sev = f.severity
            safe_desc = mask_tool_names(f.description)
            if key in seen:
                desc = str(seen[key]["description"])
                note = "Birden fazla analiz aşaması tarafından doğrulandı."
                if note not in desc:
                    seen[key]["description"] = f"{desc} ({note})"
                prev_sev = str(seen[key]["severity"])
                if _SEVERITY_RANK.get(eff_sev, 1) > _SEVERITY_RANK.get(prev_sev, 1):
                    seen[key]["severity"] = eff_sev
                continue

            seen[key] = {
                "title": tr_title or mask_tool_names(f.title),
                "severity": eff_sev,
                "owasp_category": "N/A" if eff_sev == "info" else "A05:2021 - Security Misconfiguration",
                "source_tool": eng.tool_name,
                "location": f.url or target_url,
                "threat_scenario": safe_desc,
                "impact": safe_desc,
                "risk_likelihood": "Düşük" if eff_sev in {"info", "low", "unknown"} else "Orta",
                "confidentiality_impact": "Yok" if eff_sev == "info" else ("Düşük" if eff_sev == "low" else "Orta"),
                "integrity_impact": "Yok" if eff_sev == "info" else ("Düşük" if eff_sev == "low" else "Orta"),
                "availability_impact": "Yok",
                "business_continuity_impact": "İnceleme gerektirir.",
                "risk_rationale": safe_desc,
                "risk_treatment": "Kabul" if eff_sev == "info" else "Azaltma",
                "description": safe_desc,
                "short_term_actions": ["İlgili bulguyu doğrulayıp yapılandırmayı gözden geçirin."],
                "long_term_actions": ["Düzenli güvenlik taraması ve yama yönetimi uygulayın."],
                "remediation_code": "# İlgili servis veya uygulama yapılandırmasını güncelleyin.",
            }

    items = sorted(
        seen.values(),
        key=lambda item: (
            -_SEVERITY_RANK.get(str(item["severity"]), 1),
            str(item["title"]).lower(),
        ),
    )[:40]
    enriched_items, iso_summary = enrich_and_score_findings(
        items,
        sector_profile=sector_profile,
        risk_owner=risk_owner,
        asset_criticality=asset_criticality,
        pii_role=pii_role,
        security_headers=security_headers,
        tls_valid=tls_valid,
    )
    return {
        **iso_summary,
        "detected_stack": collect_detected_stack(engine_results),
        "executive_summary": (
            f"Yapay zekâ analiz aşaması tamamlanamadı ({reason}); "
            "tekilleştirilmiş bulgular, ISO/IEC 27005:2022 5×5 risk matrisi, Artık Risk "
            "ve Ek A Uygulanabilirlik Bildirgesi (SoA) aşağıda listelendi."
        ),
        "finding_locations_summary": None,
        "findings": enriched_items,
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
        sector_profile = normalize_sector_profile(getattr(scan, "sector_profile", "general"))
        risk_owner = normalize_risk_owner(getattr(scan, "risk_owner", None))
        asset_criticality = normalize_asset_criticality(getattr(scan, "asset_criticality", "standard"))
        pii_role = normalize_pii_role(getattr(scan, "pii_role", "none"), sector_profile)

        scan.status = "running"
        scan.progress = 5
        scan.message = "Tarama işi arka plan worker'ı tarafından alındı; güvenlik denetimi başlatılıyor."
        scan.updated_at = utc_now()
        session.commit()

        try:
            allowed_target = validate_allowed_target_url(scan.target_url)
            target_hostname = urlsplit(allowed_target).hostname
            is_lab_target = is_lab_target_url(allowed_target)

            if is_lab_target and not settings.lab_mode_enabled:
                raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
            if scan.domain.hostname != target_hostname:
                raise TargetPolicyError("Tarama hedefi kayıtlı hedef adresiyle eşleşmiyor.")

            if _is_scan_cancelled(session, scan):
                return

            scan.progress = 15
            scan.message = "Ön Kontrol — Hedef HTTP erişimi, TLS sertifikası ve güvenlik başlıkları inceleniyor."
            scan.updated_at = utc_now()
            session.commit()

            report = check_lab_http_and_headers(allowed_target)
            raw_headers = report.get("security_headers")
            headers_for_iso = (
                [h for h in raw_headers if isinstance(h, dict)]
                if isinstance(raw_headers, list)
                else None
            )
            raw_tls = report.get("tls")
            tls_valid_val = (
                bool(raw_tls.get("valid"))
                if isinstance(raw_tls, dict) and "valid" in raw_tls
                else None
            )

            active_stages = list(_ENGINE_STAGES)
            total_stages = len(active_stages)

            for idx, (engine_key, timeout_sec, desc, run_engine) in enumerate(active_stages):
                if _is_scan_cancelled(session, scan):
                    logger.info("Scan %s cancelled before stage %s; stopping.", scan_id, engine_key)
                    return

                stage_progress = 20 + int((idx / total_stages) * 72)
                scan.progress = stage_progress
                scan.message = f"Aşama {idx + 1}/{total_stages} — {desc}"
                scan.updated_at = utc_now()
                session.commit()

                engine_result = _execute_stage_safely(
                    engine_key,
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
                    scan.message = f"Aşama {idx + 1}/{total_stages} zaman aşımına uğradı veya tamamlanamadı; sonraki aşamaya geçiliyor."
                    scan.updated_at = utc_now()
                    session.commit()

            if _is_scan_cancelled(session, scan):
                return

            scan.progress = 96
            scan.message = "Son Aşama — ISO/IEC 27005:2022 5×5 matris, Artık Risk ve Ek A SoA raporu hazırlanıyor."
            scan.updated_at = utc_now()
            session.commit()

            try:
                analysis_result = analyze_engine_results(
                    engine_results,
                    target_url=allowed_target,
                    sector_profile=sector_profile,
                )
                analysis_payload = analysis_result.model_dump(mode="json")
                enriched_findings, iso_summary = enrich_and_score_findings(
                    analysis_payload.get("findings", []),
                    sector_profile=sector_profile,
                    risk_owner=risk_owner,
                    asset_criticality=asset_criticality,
                    pii_role=pii_role,
                    security_headers=headers_for_iso,
                    tls_valid=tls_valid_val,
                )
                analysis_payload["findings"] = enriched_findings
                analysis_payload.update(iso_summary)
            except GeminiAnalysisError as exc:
                logger.warning(
                    "%s analysis failed for scan %s: %s — deduped fallback generated.",
                    settings.llm_provider,
                    scan_id,
                    exc,
                )
                analysis_payload = _build_deduped_fallback(
                    engine_results,
                    allowed_target,
                    str(exc),
                    sector_profile=sector_profile,
                    risk_owner=risk_owner,
                    asset_criticality=asset_criticality,
                    pii_role=pii_role,
                    security_headers=headers_for_iso,
                    tls_valid=tls_valid_val,
                )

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
            report["sector_profile"] = sector_profile
            report["risk_owner"] = risk_owner
            report["asset_criticality"] = asset_criticality
            report["pii_role"] = pii_role
            session.add(ScanReport(scan_id=scan.id, results=report))
            scan.status = "completed"
            scan.progress = 100
            scan.message = "Denetim tamamlandı: ISO/IEC 27005 5×5 matris, Artık Risk, SoA ve basit yama paneli hazır."
            scan.updated_at = utc_now()
            session.commit()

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
                security_score=None,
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