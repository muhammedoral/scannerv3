from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal

SectorProfile = Literal["general", "finance", "privacy", "cloud"]

ISO_27005_2022_METHODOLOGY = (
    "ISO/IEC 27005:2022 (Ek A Tablo A.1, A.2, A.3 ve A.6) ve ISO/IEC 27001:2022 "
    "(Madde 6.1.2–6.1.3) uyarınca her doğrulanmış zafiyet için 1–5 Etki (Consequence) "
    "ve 1–5 Olasılık (Likelihood) değerleri belirlenir; asimetrik 5×5 risk matrisinden "
    "risk düzeyi ile 3 renkli kabul kararı (Yeşil/Sarı/Kırmızı) üretilir. Seçilen sektör "
    "profili (Genel, Finans/PCI-DSS, KVKK/ISO 27701:2025, Bulut/ISO 27017) risk iştahını "
    "ve etki ağırlığını kalibre eder. Bilgilendirme (info) kayıtları ana zafiyet skorunu "
    "bozmadan ayrı bir 'Bilgi & Saldırı Yüzeyi Maruziyeti (0–100)' boyutunda puanlanır."
)

SECTOR_PROFILES: dict[SectorProfile, dict[str, Any]] = {
    "general": {
        "id": "general",
        "name": "Genel Web Uygulaması",
        "short_label": "Genel (ISO 27001/27002/27005)",
        "standards": [
            "ISO/IEC 27001:2022",
            "ISO/IEC 27002:2022",
            "ISO/IEC 27005:2022",
            "OWASP Top 10:2021",
        ],
        "risk_appetite": "Dengeli",
        "weight_multiplier": 1.0,
        "info_multiplier": 1.0,
        "boost_categories": (),
        "description": (
            "Kurumsal web siteleri ve genel uygulamalar için standart ISO/IEC 27005:2022 "
            "5×5 risk matrisi ve temel kabul eşikleri uygulanır."
        ),
    },
    "finance": {
        "id": "finance",
        "name": "Finans / Ödeme Sistemi",
        "short_label": "Finans (PCI-DSS v4.0 + BDDK)",
        "standards": [
            "ISO/IEC 27001:2022",
            "ISO/IEC 27002:2022",
            "ISO/IEC 27005:2022",
            "PCI-DSS v4.0",
            "BDDK Bilgi Sistemleri Yönetmeliği",
        ],
        "risk_appetite": "Çok Düşük (Sıkı Eşik)",
        "weight_multiplier": 1.35,
        "info_multiplier": 1.25,
        "boost_categories": ("crypto", "header", "auth", "vuln", "network", "server_leak"),
        "description": (
            "Finansal işlem ve ödeme verisi işleyen sistemlerde düşük risk iştahı (ISO 27005 "
            "Madde 6.1–6.2) uygulanır; TLS, HSTS, CSP, kimlik doğrulama ve sürüm ifşası "
            "bulgularında etki seviyesi ve kabul eşiği sıkılaştırılır."
        ),
    },
    "privacy": {
        "id": "privacy",
        "name": "Kişisel Veri / Sağlık (Gizlilik)",
        "short_label": "Gizlilik (ISO 27701:2025 + KVKK)",
        "standards": [
            "ISO/IEC 27001:2022",
            "ISO/IEC 27002:2022",
            "ISO/IEC 27005:2022",
            "ISO/IEC 27701:2025",
            "6698 Sayılı KVKK",
        ],
        "risk_appetite": "Düşük (Gizlilik Odaklı)",
        "weight_multiplier": 1.25,
        "info_multiplier": 1.15,
        "boost_categories": ("crypto", "header", "auth", "cache", "server_leak", "vuln"),
        "description": (
            "Kişisel veri (PII) ve sağlık verisi işleyen uygulamalar için ISO/IEC 27701:2025 "
            "(A.3.7, A.3.16, A.3.26, A.3.28, A.3.29) ve KVKK uyumlu gizlilik ağırlığı uygulanır."
        ),
    },
    "cloud": {
        "id": "cloud",
        "name": "Bulut / SaaS Altyapısı",
        "short_label": "Bulut / SaaS (ISO 27017)",
        "standards": [
            "ISO/IEC 27001:2022",
            "ISO/IEC 27002:2022",
            "ISO/IEC 27005:2022",
            "ISO/IEC 27017",
        ],
        "risk_appetite": "Düşük–Orta (Altyapı Odaklı)",
        "weight_multiplier": 1.20,
        "info_multiplier": 1.10,
        "boost_categories": ("network", "header", "server_leak", "crypto", "vuln"),
        "description": (
            "Çok kiracılı SaaS ve bulut ortamları için ISO/IEC 27017 ve ISO/IEC 27002 "
            "Madde 5.23, 8.9, 8.20–8.22 yapılandırma ve ağ izolasyonu kontrolleri önceliklendirilir."
        ),
    },
}

CONSEQUENCE_LABELS: dict[int, str] = {
    1: "1 - Önemsiz (Minor)",
    2: "2 - Belirgin (Significant)",
    3: "3 - Ciddi (Serious)",
    4: "4 - Kritik (Critical)",
    5: "5 - Yıkıcı (Catastrophic)",
}

LIKELIHOOD_LABELS: dict[int, str] = {
    1: "1 - Çok Düşük (Unlikely)",
    2: "2 - Düşük (Rather Unlikely)",
    3: "3 - Olası (Likely)",
    4: "4 - Yüksek (Very Likely)",
    5: "5 - Neredeyse Kesin (Almost Certain)",
}

# ISO/IEC 27005:2022 Ek A Tablo A.3 — Asimetrik 5×5 Risk Matrisi
# Satır: Olasılık (1..5), Sütun: Etki (1..5)
_ISO_27005_TABLE_A3: dict[int, dict[int, str]] = {
    1: {1: "Çok Düşük", 2: "Çok Düşük", 3: "Düşük", 4: "Düşük", 5: "Düşük"},
    2: {1: "Çok Düşük", 2: "Düşük", 3: "Düşük", 4: "Orta", 5: "Orta"},
    3: {1: "Düşük", 2: "Düşük", 3: "Orta", 4: "Yüksek", 5: "Yüksek"},
    4: {1: "Düşük", 2: "Orta", 3: "Yüksek", 4: "Yüksek", 5: "Çok Yüksek"},
    5: {1: "Orta", 2: "Yüksek", 3: "Yüksek", 4: "Çok Yüksek", 5: "Çok Yüksek"},
}

_MATRIX_LEVEL_RANK: dict[str, int] = {
    "Çok Düşük": 1,
    "Düşük": 2,
    "Orta": 3,
    "Yüksek": 4,
    "Çok Yüksek": 5,
}

_MATRIX_LEVEL_WEIGHT: dict[str, float] = {
    "Çok Düşük": 1.2,
    "Düşük": 2.8,
    "Orta": 6.5,
    "Yüksek": 13.0,
    "Çok Yüksek": 22.0,
}

_SEVERITY_DEFAULT_5X5: dict[str, tuple[int, int]] = {
    # severity -> (default_likelihood_5, default_consequence_5)
    "critical": (4, 5),
    "high": (4, 4),
    "medium": (3, 3),
    "low": (2, 2),
    "unknown": (2, 2),
    "info": (1, 1),
}

# Bulgu eşleştirme kuralları: (anahtar_kelime, kategori, iso_27002_kontrolleri, patch_rule_id)
_FINDING_CLASSIFICATION_RULES: tuple[tuple[str, str, tuple[str, ...], str | None], ...] = (
    ("unsafe-inline", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "csp-hardening"),
    ("content-security-policy", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "csp-hardening"),
    ("strict-transport-security", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.9"), "hsts-header"),
    ("hsts", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.9"), "hsts-header"),
    ("x-content-type-options", "header", ("ISO 27002 A.8.9",), "xcto-header"),
    ("x-frame-options", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "xfo-header"),
    ("anti-clickjacking", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "xfo-header"),
    ("referrer-policy", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "referrer-policy"),
    ("permissions-policy", "header", ("ISO 27002 A.8.9",), "permissions-policy"),
    ("cross-origin-embedder-policy", "header", ("ISO 27002 A.8.9",), "coep-header"),
    ("coep", "header", ("ISO 27002 A.8.9",), "coep-header"),
    ("cross-origin-opener-policy", "header", ("ISO 27002 A.8.9",), "coop-header"),
    ("coop", "header", ("ISO 27002 A.8.9",), "coop-header"),
    ("cross-origin-resource-policy", "header", ("ISO 27002 A.8.9",), "corp-header"),
    ("corp", "header", ("ISO 27002 A.8.9",), "corp-header"),
    ("x-permitted-cross-domain", "header", ("ISO 27002 A.8.9",), "x-permitted-cdp"),
    ("eksik http güvenlik başlıkları", "header", ("ISO 27002 A.8.9",), "x-permitted-cdp"),
    ("cache-control", "cache", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "cache-control-hardening"),
    ("server leaks version", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner"),
    ("sunucu sürüm bilgisi", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner"),
    ("http başlık bulgusu", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner"),
    ("x-powered-by", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner"),
    ("via header", "server_leak", ("ISO 27002 A.8.9",), "hide-server-banner"),
    ("tls", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.20"), None),
    ("ssl", "crypto", ("ISO 27002 A.8.24",), None),
    ("cipher", "crypto", ("ISO 27002 A.8.24",), None),
    ("cookie", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.26"), None),
    ("jwt", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.24"), None),
    ("auth", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.5"), None),
    ("sql", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None),
    ("xss", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None),
    ("cve-", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None),
    ("port: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None),
    ("portu: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None),
    ("portu: 80", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None),
    ("portu: 443", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None),
    ("açık tcp portu", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.21"), None),
    ("gizli dizin", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.9"), None),
    ("/api", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.26"), None),
)

_SECTOR_CONTROL_MAP: dict[SectorProfile, dict[str, tuple[str, ...]]] = {
    "general": {},
    "finance": {
        "crypto": ("PCI-DSS v4.0 Req 4.2.1", "BDDK Md. 26 (Şifreleme)"),
        "header": ("PCI-DSS v4.0 Req 6.4.3", "PCI-DSS v4.0 Req 6.2.4"),
        "server_leak": ("PCI-DSS v4.0 Req 2.2.4", "BDDK Sistem Sıkılaştırma"),
        "auth": ("PCI-DSS v4.0 Req 8.2 / 8.3", "BDDK Kimlik Doğrulama"),
        "network": ("PCI-DSS v4.0 Req 1.2.1", "PCI-DSS v4.0 Req 2.2.5"),
        "vuln": ("PCI-DSS v4.0 Req 6.3 / 11.3", "BDDK Zafiyet Yönetimi"),
        "cache": ("PCI-DSS v4.0 Req 3.3", "Hassas Veri Önbellek Koruması"),
    },
    "privacy": {
        "crypto": ("ISO 27701:2025 A.3.26", "ISO 27701:2025 A.3.28 (B.3.28)"),
        "header": ("ISO 27701:2025 A.3.28", "ISO 27701:2025 A.3.29"),
        "server_leak": ("ISO 27701:2025 A.3.16", "KVKK Madde 12 (Teknik Tedbir)"),
        "auth": ("ISO 27701:2025 A.3.8", "ISO 27701:2025 A.3.23"),
        "network": ("ISO 27701:2025 A.3.7", "KVKK Veri Güvenliği Rehberi"),
        "vuln": ("ISO 27701:2025 A.3.16 (B.3.16)", "ISO 27701:2025 A.3.27"),
        "cache": ("ISO 27701:2025 A.1.4.7", "ISO 27701:2025 A.3.14"),
    },
    "cloud": {
        "crypto": ("ISO 27017 CLD.8.24", "ISO 27002 A.5.23"),
        "header": ("ISO 27017 CLD.8.9", "ISO 27002 A.5.23"),
        "server_leak": ("ISO 27017 CLD.8.9", "Bulut Yapılandırma Sıkılaştırma"),
        "auth": ("ISO 27017 CLD.8.5", "ISO 27002 A.5.15"),
        "network": ("ISO 27017 CLD.8.22", "ISO 27002 A.8.22 (Ağ İzolasyonu)"),
        "vuln": ("ISO 27017 CLD.8.8", "ISO 27002 A.8.8"),
        "cache": ("ISO 27017 CLD.8.12", "ISO 27002 A.8.12"),
    },
}

# Bilgi (info) bulguları için ayrı tehlike/maruziyet sınıflandırması
_INFO_HIGH_EXPOSURE_NEEDLES: tuple[str, ...] = (
    "portu: 22",
    "port: 22",
    "openssh",
    "gizli dizin",
    "/api",
    "admin",
    "server leaks",
    "x-powered-by",
    "sürüm bilgisi",
)
_INFO_MEDIUM_EXPOSURE_NEEDLES: tuple[str, ...] = (
    "portu: 80",
    "port: 80",
    "coep",
    "coop",
    "corp",
    "cache-control",
    "eksik http güvenlik başlıkları",
    "web teknolojisi",
    "wappalyzer",
    "alternatif alan adları",
    "san",
)


def normalize_sector_profile(raw: str | None) -> SectorProfile:
    key = (raw or "general").strip().lower()
    if key in SECTOR_PROFILES:
        return key  # type: ignore[return-value]
    return "general"


def list_sector_profiles() -> list[dict[str, Any]]:
    return [dict(v) for v in SECTOR_PROFILES.values()]


def _fold(text: str) -> str:
    return text.replace("İ", "i").replace("I", "ı").lower().replace("\u0307", "")


def classify_finding_context(
    title: str,
    description: str = "",
    location: str = "",
    owasp_category: str = "",
) -> tuple[str, list[str], str | None]:
    blob = _fold(f"{title} {description} {location} {owasp_category}")
    for needle, category, controls, rule_id in _FINDING_CLASSIFICATION_RULES:
        if _fold(needle) in blob:
            return category, list(controls), rule_id
    return "vuln", ["ISO 27002 A.8.8", "ISO 27002 A.8.9"], None


def classify_info_exposure(
    title: str,
    description: str = "",
    location: str = "",
) -> tuple[Literal["Düşük Maruziyet", "Orta Maruziyet", "Yüksek Maruziyet"], int]:
    blob = _fold(f"{title} {description} {location}")
    if any(_fold(n) in blob for n in _INFO_HIGH_EXPOSURE_NEEDLES):
        return "Yüksek Maruziyet", 8
    if any(_fold(n) in blob for n in _INFO_MEDIUM_EXPOSURE_NEEDLES):
        return "Orta Maruziyet", 4
    return "Düşük Maruziyet", 1


def _acceptance_decision(
    matrix_level: str,
    profile: SectorProfile,
    category: str,
) -> tuple[str, Literal["green", "amber", "red"]]:
    """ISO/IEC 27005:2022 Ek A Tablo A.6 — 3 renkli risk kabul değerlendirmesi."""
    if profile == "finance":
        if matrix_level in {"Orta", "Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (Acil Azaltma — Finans Eşiği)", "red"
        if matrix_level == "Düşük":
            return "Kontrol Altında Tolere Edilebilir", "amber"
        return "Kabul Edilebilir", "green"

    if profile == "privacy" and category in {"crypto", "auth", "cache", "server_leak", "vuln"}:
        if matrix_level in {"Orta", "Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (PII / KVKK Koruması Gerekli)", "red"
        if matrix_level == "Düşük":
            return "Kontrol Altında Tolere Edilebilir", "amber"
        return "Kabul Edilebilir", "green"

    if profile == "cloud" and category in {"network", "header", "server_leak"}:
        if matrix_level in {"Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (Bulut İzolasyonu Gerekli)", "red"
        if matrix_level == "Orta":
            return "Kontrol Altında Tolere Edilebilir", "amber"

    if matrix_level in {"Yüksek", "Çok Yüksek"}:
        return "Kabul Edilemez (Kısa Vadede Azaltma Gerekli)", "red"
    if matrix_level == "Orta":
        return "Kontrol Altında Tolere Edilebilir", "amber"
    return "Kabul Edilebilir", "green"


def _map_matrix_to_overall_level(
    max_matrix_rank: int,
    security_score: int,
    profile: SectorProfile,
) -> Literal["Düşük", "Orta", "Yüksek", "Kritik"]:
    if max_matrix_rank >= 5 or security_score < 35:
        return "Kritik"
    if max_matrix_rank >= 4 or security_score < (65 if profile == "finance" else 55):
        return "Yüksek"
    if max_matrix_rank >= 3 or security_score < (85 if profile == "finance" else 78):
        return "Orta"
    return "Düşük"


def enrich_and_score_findings(
    findings: Sequence[Mapping[str, Any]],
    sector_profile: str | None = "general",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Her bulguyu ISO/IEC 27001/27002/27005:2022 + seçili sektör profiliyle zenginleştirir.
    - Ana zafiyet skoru (0–100): Yalnızca eylem gerektiren (info dışı) bulguların 5×5 matrisi.
    - Bilgi & Maruziyet skoru (0–100): Yalnızca 'info' kayıtlarının kendi maruziyet puanı.
    """
    profile: SectorProfile = normalize_sector_profile(sector_profile)
    meta = SECTOR_PROFILES[profile]
    boost_cats = set(meta["boost_categories"])
    weight_mult = float(meta["weight_multiplier"])
    info_mult = float(meta["info_multiplier"])

    enriched: list[dict[str, Any]] = []
    seen_actionable: dict[str, tuple[str, int]] = {}
    matrix_counts: dict[str, int] = {
        "Çok Yüksek": 0,
        "Yüksek": 0,
        "Orta": 0,
        "Düşük": 0,
        "Çok Düşük": 0,
    }
    acceptance_counts: dict[str, int] = {"red": 0, "amber": 0, "green": 0}

    info_penalty_total = 0.0
    info_tier_counts: dict[str, int] = {
        "Yüksek Maruziyet": 0,
        "Orta Maruziyet": 0,
        "Düşük Maruziyet": 0,
    }
    actionable_count = 0
    info_count = 0
    auto_patchable_count = 0

    for raw in findings:
        item = dict(raw)
        title = str(item.get("title", ""))
        desc = str(item.get("description", ""))
        loc = str(item.get("location", ""))
        owasp = str(item.get("owasp_category", ""))
        sev = str(item.get("severity", "unknown")).strip().lower()

        category, iso_controls, patch_rule_id = classify_finding_context(
            title, desc, loc, owasp
        )
        sector_controls = list(_SECTOR_CONTROL_MAP.get(profile, {}).get(category, ()))

        auto_patchable = patch_rule_id is not None
        if auto_patchable:
            auto_patchable_count += 1
            patch_scope_note = (
                "Otomatik güvenli yama kapsamında (ISO 27002 A.8.8/A.8.9): "
                "Yapılandırma dosyası yüklenerek tek tıkla düzeltilebilir ve eski sürüme dönülebilir."
            )
        else:
            patch_scope_note = (
                "Otomatik yama sınırı dışı (ISO 27002 A.8.32): Uygulama mantığı, "
                "servis/işletim sistemi veya kriptografi ayarı olduğundan manuel inceleme gerektirir."
            )

        item["iso_controls"] = iso_controls
        item["sector_controls"] = sector_controls
        item["auto_patchable"] = auto_patchable
        item["patch_rule_id"] = patch_rule_id
        item["patch_scope_note"] = patch_scope_note

        if sev in {"info", "bilgi"}:
            info_count += 1
            tier, base_pen = classify_info_exposure(title, desc, loc)
            scaled_pen = max(1, round(base_pen * info_mult))
            info_penalty_total += scaled_pen
            info_tier_counts[tier] += 1

            item["is_informational"] = True
            item["info_exposure_tier"] = tier
            item["info_penalty"] = scaled_pen
            item["iso_likelihood_5"] = 1 if tier == "Düşük Maruziyet" else 2
            item["iso_consequence_5"] = 1 if tier == "Düşük Maruziyet" else (2 if tier == "Orta Maruziyet" else 3)
            item["iso_matrix_level"] = "Çok Düşük" if tier == "Düşük Maruziyet" else "Düşük"
            item["iso_acceptance_decision"] = "Bilgilendirme / Sıkılaştırma İzlemesi"
            item["iso_acceptance_color"] = "green" if tier == "Düşük Maruziyet" else "amber"
            enriched.append(item)
            continue

        actionable_count += 1
        base_like, base_cons = _SEVERITY_DEFAULT_5X5.get(sev, (2, 2))
        eff_cons = min(5, base_cons + (1 if category in boost_cats else 0))
        eff_like = base_like
        if profile == "finance" and category in {"crypto", "auth", "vuln"}:
            eff_like = min(5, base_like + 1)

        matrix_level = _ISO_27005_TABLE_A3[eff_like][eff_cons]
        decision_label, decision_color = _acceptance_decision(matrix_level, profile, category)

        matrix_counts[matrix_level] += 1
        acceptance_counts[decision_color] += 1

        dedup_key = re.sub(r"\s+", " ", _fold(title)).strip()
        rank = _MATRIX_LEVEL_RANK[matrix_level]
        prev = seen_actionable.get(dedup_key)
        if prev is None or rank > prev[1]:
            seen_actionable[dedup_key] = (matrix_level, rank)

        item["is_informational"] = False
        item["info_exposure_tier"] = None
        item["info_penalty"] = 0
        item["iso_likelihood_5"] = eff_like
        item["iso_consequence_5"] = eff_cons
        item["iso_matrix_level"] = matrix_level
        item["iso_acceptance_decision"] = decision_label
        item["iso_acceptance_color"] = decision_color
        enriched.append(item)

    # 1. Ana Zafiyet Skoru (0–100) — ISO/IEC 27005:2022 5×5 matris ağırlıklarıyla deterministik
    if not seen_actionable:
        security_score = 100
        overall_risk: Literal["Düşük", "Orta", "Yüksek", "Kritik"] = "Düşük"
    else:
        total_weight = sum(
            _MATRIX_LEVEL_WEIGHT[lvl] * weight_mult
            for lvl, _ in seen_actionable.values()
        )
        max_rank = max(rank for _, rank in seen_actionable.values())
        security_score = max(5, min(99, round(100.0 * math.exp(-total_weight / 72.0))))
        overall_risk = _map_matrix_to_overall_level(max_rank, security_score, profile)

    # 2. Ayrı Bilgi & Maruziyet Skoru (0–100)
    if info_count == 0:
        info_exposure_score = 100
        info_exposure_level: Literal["Düşük", "Orta", "Yüksek"] = "Düşük"
    else:
        info_exposure_score = max(10, min(100, round(100.0 - info_penalty_total)))
        if info_exposure_score >= 80:
            info_exposure_level = "Düşük"
        elif info_exposure_score >= 60:
            info_exposure_level = "Orta"
        else:
            info_exposure_level = "Yüksek"

    summary = {
        "sector_profile": profile,
        "sector_profile_label": meta["short_label"],
        "applied_standards": list(meta["standards"]),
        "risk_appetite": meta["risk_appetite"],
        "security_score": security_score,
        "iso_27005_risk_level": overall_risk,
        "info_exposure_score": info_exposure_score,
        "info_exposure_level": info_exposure_level,
        "actionable_findings_count": actionable_count,
        "info_findings_count": info_count,
        "auto_patchable_count": auto_patchable_count,
        "risk_assessment_methodology": ISO_27005_2022_METHODOLOGY,
        "iso_matrix_summary": {
            "matrix_counts": matrix_counts,
            "acceptance_counts": acceptance_counts,
            "info_tier_counts": info_tier_counts,
        },
    }
    return enriched, summary