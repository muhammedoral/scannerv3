import logging
from collections.abc import Callable
from urllib.parse import urlsplit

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
        "Aşama 1/11 — Nmap: Açık portlar, servis sürümleri ve eski protokoller (TLS/FTP/Telnet/SMB) taranıyor.",
        run_nmap_engine,
    ),
    (
        55,
        "Aşama 2/11 — OWASP ZAP: Hedef web uygulamasında sayfa keşfi ve pasif/aktif güvenlik analizi yapılıyor.",
        run_zap_engine,
    ),
    (
        65,
        "Aşama 3/11 — Wapiti: Form, girdi ve parametrelerde güvenlik zafiyetleri kontrol ediliyor.",
        run_wapiti_engine,
    ),
    (
        75,
        "Aşama 4/11 — Nuclei: Bilinen zafiyet ve yapılandırma şablonlarıyla tarama yapılıyor.",
        run_nuclei_engine,
    ),
    (
        82,
        "Aşama 5/11 — Nikto: Sunucu başlıkları, dizinler ve eski bileşen kontrolleri yürütülüyor.",
        run_nikto_engine,
    ),
    (
        88,
        "Aşama 6/11 — ffuf: Bağlantılar dışında gizli dizin ve dosya yolları keşfediliyor.",
        run_fuzz_engine,
    ),
    (
        92,
        "Aşama 7/11 — Aktif Web Denetimi: Hassas dosya arama, zararsız XSS/HTML, SQLi sinyali ve dosya yükleme testleri yapılıyor.",
        run_active_web_engine,
    ),
    (
        94,
        "Aşama 8/11 — CMSeeK: İçerik yönetim sistemi ve sürüm bilgisi tespit ediliyor.",
        run_cmseek_engine,
    ),
    (
        95,
        "Aşama 9/11 — Shodan InternetDB: Hedef IP için açık servis ve CVE kayıtları kontrol ediliyor.",
        run_shodan_engine,
    ),
    (
        96,
        "Aşama 10/11 — Mozilla Observatory: HTTP güvenlik başlıkları ve sıkılaştırma puanı değerlendiriliyor.",
        run_observatory_engine,
    ),
    (
        97,
        "Aşama 11/11 — SSLyze: TLS/SSL sertifikası ve şifreleme protokolleri analiz ediliyor.",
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
        scan.message = "Tarama işi arka plan worker'ı tarafından alındı; sahiplik ve denetim kaydı aktif."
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
            scan.message = "Ön Kontrol — Hedef HTTP erişimi, TLS sertifikası ve güvenlik başlıkları inceleniyor."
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
                f"Son Aşama — {settings.llm_provider.title()}, motor bulgularını ve ham çıktıları analiz edip rapor hazırlıyor."
            )
            scan.updated_at = utc_now()
            session.commit()
            analysis_result = analyze_engine_results(
                engine_results,
                target_url=allowed_target,
            )

            serialized_engines = [
                engine_result.model_dump(mode="json")
                for engine_result in engine_results
            ]

            report.update(analysis_result.model_dump(mode="json"))
            report["engines"] = serialized_engines
            report["raw_artifacts"] = {
                eng["tool_name"]: eng
                for eng in serialized_engines
                if isinstance(eng, dict) and eng.get("tool_name")
            }
            report["scan_id"] = scan.id
            report["target_url"] = allowed_target
            report["scan_mode"] = "lab" if is_lab_target else "external"
            session.add(ScanReport(scan_id=scan.id, results=report))
            scan.status = "completed"
            scan.progress = 100
            scan.message = (
                "Denetim tamamlandı: Tüm motorlar, aktif OWASP/eski protokol kontrolleri, "
                "ham çıktı dosyaları ve yapay zekâ raporu hazır."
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