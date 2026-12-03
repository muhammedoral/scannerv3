import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from app.config import settings
from app.database import SessionLocal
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
from app.gemini_analysis import GeminiAnalysisError, analyze_engine_results
from app.models import Scan, ScanReport, utc_now
from app.passive_checks import check_lab_http_and_headers
from app.target_policy import (
    TargetPolicyError,
    is_lab_target_url,
    validate_allowed_target_url,
)
from app.worker import celery_app

logger = logging.getLogger(__name__)

_ENGINE_STAGES: tuple[tuple[int, str, Callable[[str], EngineResult]], ...] = (
    (
        45,
        "Nmap (-A -T2), hedef sunucuda port, servis, işletim sistemi ve güvenlik script taraması yapıyor.",
        run_nmap_engine,
    ),
    (
        55,
        "OWASP ZAP, hedef web uygulamasında Spider ve güvenlik analizi çalıştırıyor.",
        run_zap_engine,
    ),
    (
        65,
        "Wapiti, hedef sayfalardaki form, girdi ve parametrelerde web zafiyetlerini kontrol ediyor.",
        run_wapiti_engine,
    ),
    (
        75,
        "Nuclei, güvenlik şablonlarıyla hedef uygulamayı tarıyor.",
        run_nuclei_engine,
    ),
    (
        82,
        "Nikto, sunucu yapılandırması, dizinler ve HTTP başlıklarını inceliyor.",
        run_nikto_engine,
    ),
    (
        88,
        "ffuf, hedef üzerinde gizli dizin ve uç nokta keşfi yapıyor.",
        run_fuzz_engine,
    ),
    (
        94,
        "CMSeeK, CMS, framework ve bileşen sürüm tespiti yapıyor.",
        run_cmseek_engine,
    ),
    (
        95,
        "Shodan InternetDB, hedefin genel IP adresine ait açık servis ve CVE kayıtlarını sorguluyor.",
        run_shodan_engine,
    ),
    (
        96,
        "Mozilla Observatory, güvenlik başlıkları ve HTTP sıkılaştırma puanını kontrol ediyor.",
        run_observatory_engine,
    ),
    (
        97,
        "SSLyze, TLS/SSL sertifika ve şifreleme protokollerini analiz ediyor.",
        run_ssl_engine,
    ),
)


@celery_app.task(name="app.tasks.prepare_scan")
def prepare_scan(scan_id: str) -> None:
    with SessionLocal() as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise RuntimeError(f"Scan job {scan_id} was not found.")
        if scan.status != "queued":
            return

        scan.status = "running"
        scan.progress = 5
        scan.message = "Tarama işi arka plan worker'ı tarafından alındı."
        scan.updated_at = utc_now()
        session.commit()

        try:
            allowed_target = validate_allowed_target_url(scan.target_url)
            target_hostname = urlsplit(allowed_target).hostname
            is_lab_target = is_lab_target_url(allowed_target)

            if is_lab_target and not settings.lab_mode_enabled:
                raise TargetPolicyError("Yerel laboratuvar modu etkin değil.")
            if scan.domain.hostname != target_hostname:
                raise TargetPolicyError(
                    "Tarama hedefi doğrulanmış alan adı ile eşleşmiyor."
                )

            scan.progress = 35
            scan.message = "Hedef HTTP, TLS ve güvenlik başlığı kontrolleri çalışıyor."
            scan.updated_at = utc_now()
            session.commit()

            report = check_lab_http_and_headers(allowed_target)

            engine_results: list[EngineResult] = []
            for progress, message, run_engine in _ENGINE_STAGES:
                scan.progress = progress
                scan.message = message
                scan.updated_at = utc_now()
                session.commit()
                engine_results.append(run_engine(allowed_target))

            for engine_result in engine_results:
                if engine_result.status in {"failed", "timed_out"}:
                    logger.warning(
                        "%s engine %s for scan %s: %s",
                        engine_result.tool_name,
                        engine_result.status,
                        scan_id,
                        engine_result.raw_summary.get("message"),
                    )

            scan.progress = 98
            scan.message = (
                f"{settings.llm_provider.title()}, motor bulgularını akıllı güvenlik raporuna dönüştürüyor."
            )
            scan.updated_at = utc_now()
            session.commit()
            analysis_result = analyze_engine_results(
                engine_results,
                target_url=allowed_target,
            )

            report.update(analysis_result.model_dump(mode="json"))
            report["engines"] = [
                engine_result.model_dump(mode="json")
                for engine_result in engine_results
            ]
            report["scan_id"] = scan.id
            report["target_url"] = allowed_target
            report["scan_mode"] = "lab" if is_lab_target else "external"
            session.add(ScanReport(scan_id=scan.id, results=report))
            scan.status = "completed"
            scan.progress = 100
            scan.message = (
                "HTTP/TLS, Nmap, ZAP, Wapiti, Nuclei, Nikto, ffuf, CMSeeK, "
                "Shodan, Mozilla Observatory ve SSLyze taramaları ile yapay zekâ raporu tamamlandı."
            )
            scan.updated_at = utc_now()
            session.commit()
        except GeminiAnalysisError as exc:
            session.rollback()
            scan = session.get(Scan, scan_id)
            if scan is None:
                raise
            scan.status = "failed"
            scan.progress = 98
            scan.message = f"{settings.llm_provider.title()} analizi tamamlanamadı: {exc}"
            scan.updated_at = utc_now()
            session.commit()
            logger.warning(
                "%s analysis failed for scan %s: %s",
                settings.llm_provider,
                scan_id,
                exc,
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
        except Exception:
            session.rollback()
            logger.exception("Scan task failed for scan %s", scan_id)
            scan = session.get(Scan, scan_id)
            if scan is None:
                raise
            scan.status = "failed"
            scan.progress = 0
            scan.message = (
                "Tarama beklenmeyen bir hata nedeniyle tamamlanamadı. "
                "Ayrıntılar sunucu günlüklerine yazıldı."
            )
            scan.updated_at = utc_now()
            session.commit()