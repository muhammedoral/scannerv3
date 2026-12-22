import json
import re
import time
from collections.abc import Sequence
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.engines.base import EngineFinding, EngineResult, Severity

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT_SECONDS = 12.0
MAX_PRODUCTS_TO_QUERY = 6
MAX_CVES_PER_PRODUCT = 5

# Ürün adı -> CPE 2.3 (vendor, product) eşlemesi
_CPE_MAP: dict[str, tuple[str, str]] = {
    "nginx": ("f5", "nginx"),
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "openssh": ("openbsd", "openssh"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "jquery": ("jquery", "jquery"),
    "caddy": ("caddyserver", "caddy"),
    "openssl": ("openssl", "openssl"),
    "express": ("expressjs", "express"),
    "iis": ("microsoft", "internet_information_services"),
    "tomcat": ("apache", "tomcat"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla\\!"),
    "bootstrap": ("getbootstrap", "bootstrap"),
}

_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:p\d+)?)")


def _extract_product_versions(engine_results: Sequence[EngineResult]) -> list[tuple[str, str]]:
    """Çalışan motorların çıktılarından (ürün, sürüm) çiftlerini deterministik sırada toplar."""
    found: dict[tuple[str, str], None] = {}

    def _register(raw_product: str, raw_version: str) -> None:
        prod_low = raw_product.strip().lower()
        ver_match = _VERSION_RE.search(raw_version.strip())
        if not ver_match:
            return
        ver = ver_match.group(1)
        for key in _CPE_MAP:
            if key in prod_low:
                found[(key, ver)] = None
                return

    for eng in sorted(engine_results, key=lambda e: e.tool_name):
        summary = eng.raw_summary if isinstance(eng.raw_summary, dict) else {}

        # active_web detected_versions
        det = summary.get("detected_versions")
        if isinstance(det, dict):
            for k, v in det.items():
                if isinstance(v, str):
                    _register(f"{k} {v}", v)

        # nmap ports
        ports = summary.get("ports")
        if isinstance(ports, list):
            for item in ports:
                if isinstance(item, dict):
                    prod = str(item.get("product") or "")
                    ver = str(item.get("version") or "")
                    if prod and ver:
                        _register(prod, ver)

        # bulgu kanıtları (cmseek, active_web, nikto)
        for f in eng.findings:
            ev = f.evidence
            if isinstance(ev.get("product"), str) and isinstance(ev.get("version"), str):
                _register(str(ev["product"]), str(ev["version"]))
            if isinstance(ev.get("cms_name"), str) and isinstance(ev.get("cms_version"), str):
                _register(str(ev["cms_name"]), str(ev["cms_version"]))
            if isinstance(ev.get("server_banner"), str):
                _register(str(ev["server_banner"]), str(ev["server_banner"]))

    return sorted(found.keys())[:MAX_PRODUCTS_TO_QUERY]


def _cvss_to_severity(score: float | None) -> Severity:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _extract_cvss_score(cve_obj: dict[str, object]) -> float | None:
    metrics = cve_obj.get("metrics")
    if not isinstance(metrics, dict):
        return None
    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_key)
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            cvss_data = entries[0].get("cvssData")
            if isinstance(cvss_data, dict):
                base = cvss_data.get("baseScore")
                if isinstance(base, (int, float)):
                    return float(base)
    return None


def _extract_description(cve_obj: dict[str, object]) -> str:
    descriptions = cve_obj.get("descriptions")
    if isinstance(descriptions, list):
        for item in descriptions:
            if isinstance(item, dict) and item.get("lang") == "en" and isinstance(item.get("value"), str):
                return str(item["value"])[:700]
    return "NIST NVD veritabanında bu sürüm için kayıtlı güvenlik açığı bulundu."


def _query_nvd_for_cpe(vendor: str, product: str, version: str) -> list[dict[str, object]]:
    cpe_name = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    params = urlencode({"cpeName": cpe_name, "resultsPerPage": MAX_CVES_PER_PRODUCT})
    req = Request(
        f"{NVD_API_URL}?{params}",
        headers={"User-Agent": "BersezCVEIntelligence/1.4", "Accept": "application/json"},
        method="GET",
    )
    with urlopen(req, timeout=NVD_TIMEOUT_SECONDS) as resp:
        raw = json.loads(resp.read(1_500_000).decode("utf-8", errors="ignore"))
    vulns = raw.get("vulnerabilities") if isinstance(raw, dict) else None
    return vulns if isinstance(vulns, list) else []


def run_live_cve_engine(
    target_url: str,
    prior_results: Sequence[EngineResult],
) -> EngineResult:
    product_versions = _extract_product_versions(prior_results)
    if not product_versions:
        return EngineResult(
            tool_name="nvd_cve",
            status="completed",
            findings=[],
            raw_summary={
                "message": "Sürüm numarası içeren bileşen tespit edilmedi; canlı NVD CVE sorgusu gerekmedi.",
                "checked_components": [],
            },
        )

    findings: list[EngineFinding] = []
    checked_labels: list[str] = []
    errors: list[str] = []

    for idx, (prod_key, version) in enumerate(product_versions):
        vendor, cpe_product = _CPE_MAP[prod_key]
        label = f"{prod_key} {version}"
        checked_labels.append(label)

        if idx > 0:
            time.sleep(0.7)  # NVD ücretsiz API hız sınırına uyum

        try:
            vulns = _query_nvd_for_cpe(vendor, cpe_product, version)
        except Exception as exc:
            errors.append(f"{label}: {type(exc).__name__}")
            continue

        for entry in vulns:
            cve_obj = entry.get("cve") if isinstance(entry, dict) else None
            if not isinstance(cve_obj, dict):
                continue
            cve_id = str(cve_obj.get("id") or "").strip()
            if not cve_id:
                continue
            cvss = _extract_cvss_score(cve_obj)
            sev = _cvss_to_severity(cvss)
            desc = _extract_description(cve_obj)
            cvss_text = f" (CVSS: {cvss:.1f})" if cvss is not None else ""

            findings.append(
                EngineFinding(
                    finding_id=f"nvd-{cve_id.lower()}",
                    title=f"{cve_id} — {prod_key.title()} {version} Bilinen Zafiyet{cvss_text}",
                    severity=sev,
                    description=desc,
                    url=target_url,
                    confidence="High",
                    evidence={
                        "product": prod_key,
                        "version": version,
                        "cve": cve_id,
                        "score": cvss,
                        "category": "A06:Vulnerable and Outdated Components",
                    },
                )
            )

    findings.sort(key=lambda f: f.finding_id)
    status = "partial" if errors and len(errors) < len(product_versions) else "failed" if errors and not findings else "completed"

    return EngineResult(
        tool_name="nvd_cve",
        status=status,
        findings=findings,
        raw_summary={
            "message": (
                f"NIST NVD API v2.0 üzerinden {len(checked_labels)} bileşen sorgulandı, "
                f"{len(findings)} güncel CVE eşleşti."
            ),
            "checked_components": checked_labels,
            "errors": errors,
        },
        severity_hints={"cve": "high"},
    )