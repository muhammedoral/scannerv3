from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal

SectorProfile = Literal["general", "finance", "privacy", "cloud"]

ISO_27005_2022_METHODOLOGY = (
    "ISO/IEC 27005:2022 (Madde 6.1–6.4, 7.3 ve Ek A Tablo A.1, A.2, A.3, A.6) ile "
    "ISO/IEC 27001:2022 (Madde 6.1.2–6.1.3) uyarınca 0–100 keyfi puanlama yerine "
    "doğrudan 5×5 Risk Matrisi uygulanır. Her zafiyet için Olasılık (1–5) ve Etki (1–5) "
    "belirlenerek 1–25 risk değeri, asimetrik matris seviyesi (Çok Düşük–Çok Yüksek) ve "
    "3 renkli kabul kararı (Yeşil/Sarı/Kırmızı) üretilir. Sektör profili (Genel, Finans/PCI-DSS, "
    "Gizlilik/ISO 27701:2025, Bulut/ISO 27017) etki ve kabul eşiğini kalibre eder. "
    "Bilgilendirme (info) kayıtları ana matrise karıştırılmadan ayrı bir 1–5 Maruziyet "
    "ölçeğinde değerlendirilir."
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
        "consequence_boost_categories": (),
        "likelihood_boost_categories": (),
        "info_boost": 0,
        "description": (
            "Standart ISO/IEC 27005:2022 5×5 risk matrisi (Tablo A.3) ve dengeli kabul eşikleri (Tablo A.6)."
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
        "consequence_boost_categories": ("crypto", "header", "auth", "vuln", "network", "server_leak"),
        "likelihood_boost_categories": ("crypto", "auth", "vuln"),
        "info_boost": 1,
        "description": (
            "Düşük risk iştahı (ISO 27005 Madde 6.1–6.2): finansal veri ve ödeme akışlarında "
            "TLS, HSTS, CSP, kimlik doğrulama ve sürüm ifşasında etki seviyesi +1 artar, "
            "Orta ve üzeri riskler Kabul Edilemez (Kırmızı) sayılır."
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
        "consequence_boost_categories": ("crypto", "header", "auth", "cache", "server_leak", "vuln"),
        "likelihood_boost_categories": ("auth", "vuln"),
        "info_boost": 1,
        "description": (
            "ISO/IEC 27701:2025 (A.3.7, A.3.16, A.3.26, A.3.28, A.3.29) ve KVKK gereği "
            "kişisel veri gizliliğini etkileyen bulgularda etki seviyesi +1 yükseltilir."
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
        "consequence_boost_categories": ("network", "header", "server_leak", "crypto", "vuln"),
        "likelihood_boost_categories": ("network",),
        "info_boost": 0,
        "description": (
            "ISO/IEC 27017 ve ISO/IEC 27002 Madde 5.23, 8.9, 8.20–8.22 uyarınca "
            "bulut yapılandırma, ağ servisleri ve sürüm ifşası önceliklendirilir."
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
ISO_27005_TABLE_A3: dict[int, dict[int, str]] = {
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

_SEVERITY_DEFAULT_5X5: dict[str, tuple[int, int]] = {
    # severity -> (default_likelihood_5, default_consequence_5)
    "critical": (4, 5),
    "high": (4, 4),
    "medium": (3, 3),
    "low": (2, 2),
    "unknown": (2, 2),
    "info": (1, 1),
}

# (anahtar_kelime, kategori, iso_27002_kontrolleri, basit_1_satir_yama_kurali, kapsam_notu)
# DİKKAT: Yalnızca uygulamayı bozmayacak 7 adet tek-satır başlık ekleme/çıkarma kuralına
# patch_rule_id verilir. CSP, COEP/COOP/CORP, Cache-Control, TLS, SSH, uygulama kodu
# bilinçli olarak None (Kapsam Sınırı - Manuel) bırakılır.
_FINDING_CLASSIFICATION_RULES: tuple[
    tuple[str, str, tuple[str, ...], str | None, str | None], ...
] = (
    (
        "unsafe-inline",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        None,
        "Kapsam sınırı (Manuel): CSP içindeki unsafe-inline kaldırmak satır içi betik/stilleri bozabilir; geliştirici tarafından nonce/hash ile uygulanmalıdır.",
    ),
    (
        "content-security-policy",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        None,
        "Kapsam sınırı (Manuel): CSP politikası uygulamanın tüm dış kaynaklarına göre geliştirici tarafından test edilerek yazılmalıdır.",
    ),
    (
        "strict-transport-security",
        "crypto",
        ("ISO 27002 A.8.24", "ISO 27002 A.8.9"),
        "hsts-header",
        None,
    ),
    (
        "hsts",
        "crypto",
        ("ISO 27002 A.8.24", "ISO 27002 A.8.9"),
        "hsts-header",
        None,
    ),
    (
        "x-content-type-options",
        "header",
        ("ISO 27002 A.8.9",),
        "xcto-header",
        None,
    ),
    (
        "x-frame-options",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        "xfo-header",
        None,
    ),
    (
        "anti-clickjacking",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        "xfo-header",
        None,
    ),
    (
        "referrer-policy",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        "referrer-policy",
        None,
    ),
    (
        "permissions-policy",
        "header",
        ("ISO 27002 A.8.9",),
        "permissions-policy",
        None,
    ),
    (
        "cross-origin-embedder-policy",
        "header",
        ("ISO 27002 A.8.9",),
        None,
        "Kapsam sınırı (Manuel): COEP (require-corp) harici görsel/CDN kaynaklarını engelleyebileceğinden manuel test gerektirir.",
    ),
    (
        "coep",
        "header",
        ("ISO 27002 A.8.9",),
        None,
        "Kapsam sınırı (Manuel): COEP harici kaynak yüklemelerini etkileyebileceğinden manuel test gerektirir.",
    ),
    (
        "cross-origin-opener-policy",
        "header",
        ("ISO 27002 A.8.9",),
        None,
        "Kapsam sınırı (Manuel): COOP harici OAuth/popup akışlarını etkileyebileceğinden manuel test gerektirir.",
    ),
    (
        "cross-origin-resource-policy",
        "header",
        ("ISO 27002 A.8.9",),
        None,
        "Kapsam sınırı (Manuel): CORP çapraz kaynak paylaşımlarını etkileyebileceğinden manuel test gerektirir.",
    ),
    (
        "x-permitted-cross-domain",
        "header",
        ("ISO 27002 A.8.9",),
        "x-permitted-cdp",
        None,
    ),
    (
        "eksik http güvenlik başlıkları",
        "header",
        ("ISO 27002 A.8.9",),
        "x-permitted-cdp",
        None,
    ),
    (
        "cache-control",
        "cache",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        None,
        "Kapsam sınırı (Manuel): Cache-Control statik ve dinamik rotalara göre iş mantığı bazlı ayarlanmalıdır.",
    ),
    (
        "server leaks version",
        "server_leak",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        "hide-server-banner",
        None,
    ),
    (
        "sunucu sürüm bilgisi",
        "server_leak",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        "hide-server-banner",
        None,
    ),
    (
        "http başlık bulgusu",
        "server_leak",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        "hide-server-banner",
        None,
    ),
    (
        "x-powered-by",
        "server_leak",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        "hide-server-banner",
        None,
    ),
    (
        "via header",
        "server_leak",
        ("ISO 27002 A.8.9",),
        "hide-server-banner",
        None,
    ),
    ("tls", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.20"), None, None),
    ("ssl", "crypto", ("ISO 27002 A.8.24",), None, None),
    ("cipher", "crypto", ("ISO 27002 A.8.24",), None, None),
    ("cookie", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.26"), None, None),
    ("jwt", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.24"), None, None),
    ("auth", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.5"), None, None),
    ("sql", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("xss", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("cve-", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None, None),
    ("port: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None, None),
    ("portu: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None, None),
    ("portu: 80", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None, None),
    ("portu: 443", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None, None),
    ("açık tcp portu", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.21"), None, None),
    ("gizli dizin", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.9"), None, None),
    ("/api", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.26"), None, None),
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
        "crypto": ("ISO 27701:2025 A.3.26", "ISO 27701:2025 A.3.28"),
        "header": ("ISO 27701:2025 A.3.28", "ISO 27701:2025 A.3.29"),
        "server_leak": ("ISO 27701:2025 A.3.16", "KVKK Md. 12 (Teknik Tedbir)"),
        "auth": ("ISO 27701:2025 A.3.8", "ISO 27701:2025 A.3.23"),
        "network": ("ISO 27701:2025 A.3.7", "KVKK Veri Güvenliği Rehberi"),
        "vuln": ("ISO 27701:2025 A.3.16", "ISO 27701:2025 A.3.27"),
        "cache": ("ISO 27701:2025 A.1.4.7", "ISO 27701:2025 A.3.14"),
    },
    "cloud": {
        "crypto": ("ISO 27017 CLD.8.24", "ISO 27002 A.5.23"),
        "header": ("ISO 27017 CLD.8.9", "ISO 27002 A.5.23"),
        "server_leak": ("ISO 27017 CLD.8.9", "Bulut Yapılandırma Sıkılaştırma"),
        "auth": ("ISO 27017 CLD.8.5", "ISO 27002 A.5.15"),
        "network": ("ISO 27017 CLD.8.22", "ISO 27002 A.8.22"),
        "vuln": ("ISO 27017 CLD.8.8", "ISO 27002 A.8.8"),
        "cache": ("ISO 27017 CLD.8.12", "ISO 27002 A.8.12"),
    },
}

# Bilgi (info) bulguları için ayrı 1–5 Maruziyet Ölçeği (0–100 değil)
_INFO_LEVEL_4_NEEDLES: tuple[str, ...] = (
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
_INFO_LEVEL_3_NEEDLES: tuple[str, ...] = (
    "portu: 80",
    "port: 80",
    "cache-control",
    "coep",
    "coop",
    "corp",
    "eksik http güvenlik başlıkları",
)
_INFO_LEVEL_2_NEEDLES: tuple[str, ...] = (
    "web teknolojisi",
    "wappalyzer",
    "alternatif alan adları",
    "san",
    "portu: 443",
    "port: 443",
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
) -> tuple[str, list[str], str | None, str | None]:
    blob = _fold(f"{title} {description} {location} {owasp_category}")
    for needle, category, controls, rule_id, custom_note in _FINDING_CLASSIFICATION_RULES:
        if _fold(needle) in blob:
            return category, list(controls), rule_id, custom_note
    return "vuln", ["ISO 27002 A.8.8", "ISO 27002 A.8.9"], None, None


def classify_info_exposure(
    title: str,
    description: str = "",
    location: str = "",
    info_boost: int = 0,
) -> tuple[Literal["Düşük Maruziyet", "Orta Maruziyet", "Yüksek Maruziyet"], int]:
    """Bilgi kayıtları için 1–5 ölçekli Maruziyet Seviyesi döndürür."""
    blob = _fold(f"{title} {description} {location}")
    if any(_fold(n) in blob for n in _INFO_LEVEL_4_NEEDLES):
        scale = min(5, 4 + info_boost)
    elif any(_fold(n) in blob for n in _INFO_LEVEL_3_NEEDLES):
        scale = min(5, 3 + info_boost)
    elif any(_fold(n) in blob for n in _INFO_LEVEL_2_NEEDLES):
        scale = 2
    else:
        scale = 1

    if scale >= 4:
        return "Yüksek Maruziyet", scale
    if scale == 3:
        return "Orta Maruziyet", scale
    return "Düşük Maruziyet", scale


def _acceptance_decision(
    matrix_level: str,
    profile: SectorProfile,
    category: str,
) -> tuple[str, Literal["green", "amber", "red"]]:
    """ISO/IEC 27005:2022 Ek A Tablo A.6 — 3 renkli risk kabul değerlendirmesi."""
    if profile == "finance":
        if matrix_level in {"Orta", "Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (Finans / PCI-DSS Eşiği)", "red"
        if matrix_level == "Düşük":
            return "Kontrol Altında Tolere Edilebilir", "amber"
        return "Kabul Edilebilir", "green"

    if profile == "privacy" and category in {"crypto", "auth", "cache", "server_leak", "vuln"}:
        if matrix_level in {"Orta", "Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (ISO 27701 / KVKK Eşiği)", "red"
        if matrix_level == "Düşük":
            return "Kontrol Altında Tolere Edilebilir", "amber"
        return "Kabul Edilebilir", "green"

    if profile == "cloud" and category in {"network", "header", "server_leak"}:
        if matrix_level in {"Yüksek", "Çok Yüksek"}:
            return "Kabul Edilemez (ISO 27017 Bulut Eşiği)", "red"
        if matrix_level == "Orta":
            return "Kontrol Altında Tolere Edilebilir", "amber"

    if matrix_level in {"Yüksek", "Çok Yüksek"}:
        return "Kabul Edilemez (Kısa Vadede Azaltma Gerekli)", "red"
    if matrix_level == "Orta":
        return "Kontrol Altında Tolere Edilebilir", "amber"
    return "Kabul Edilebilir", "green"


def _matrix_level_to_overall_risk(
    matrix_level: str,
) -> Literal["Düşük", "Orta", "Yüksek", "Kritik"]:
    if matrix_level == "Çok Yüksek":
        return "Kritik"
    if matrix_level == "Yüksek":
        return "Yüksek"
    if matrix_level == "Orta":
        return "Orta"
    return "Düşük"


def enrich_and_score_findings(
    findings: Sequence[Mapping[str, Any]],
    sector_profile: str | None = "general",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Saf ISO/IEC 27005:2022 5×5 Matris Puanlama Motoru (0–100 skoru kullanmaz).
    - Eylem gerektiren bulgular: Olasılık (1–5) × Etki (1–5) = 1–25 + Tablo A.3 + Tablo A.6.
    - Bilgi (info) bulguları: Ayrı 1–5 Maruziyet ölçeği (Düşük / Orta / Yüksek Maruziyet).
    """
    profile: SectorProfile = normalize_sector_profile(sector_profile)
    meta = SECTOR_PROFILES[profile]
    cons_boost_cats = set(meta["consequence_boost_categories"])
    like_boost_cats = set(meta["likelihood_boost_categories"])
    info_boost = int(meta["info_boost"])

    enriched: list[dict[str, Any]] = []

    # 5×5 Matris Izgarası: grid[olasılık-1][etki-1] = o hücredeki zafiyet sayısı
    matrix_grid: list[list[int]] = [[0 for _ in range(5)] for _ in range(5)]
    matrix_counts: dict[str, int] = {
        "Çok Yüksek": 0,
        "Yüksek": 0,
        "Orta": 0,
        "Düşük": 0,
        "Çok Düşük": 0,
    }
    acceptance_counts: dict[str, int] = {"red": 0, "amber": 0, "green": 0}
    info_tier_counts: dict[str, int] = {
        "Yüksek Maruziyet": 0,
        "Orta Maruziyet": 0,
        "Düşük Maruziyet": 0,
    }

    actionable_count = 0
    info_count = 0
    auto_patchable_count = 0

    worst_rank = 0
    worst_score_25 = 0
    worst_likelihood = 0
    worst_consequence = 0
    worst_matrix_level = "Çok Düşük"
    worst_acceptance_color: Literal["green", "amber", "red"] = "green"
    worst_acceptance_decision = "Kabul Edilebilir (Aktif Zafiyet Yok)"

    max_info_scale_5 = 0
    color_priority = {"green": 1, "amber": 2, "red": 3}

    for raw in findings:
        item = dict(raw)
        title = str(item.get("title", ""))
        desc = str(item.get("description", ""))
        loc = str(item.get("location", ""))
        owasp = str(item.get("owasp_category", ""))
        sev = str(item.get("severity", "unknown")).strip().lower()

        category, iso_controls, patch_rule_id, custom_scope_note = classify_finding_context(
            title, desc, loc, owasp
        )
        sector_controls = list(_SECTOR_CONTROL_MAP.get(profile, {}).get(category, ()))

        auto_patchable = patch_rule_id is not None
        if auto_patchable:
            auto_patchable_count += 1
            patch_scope_note = (
                "Basit 1-satır güvenli yama kapsamında (ISO 27002 A.8.8 / A.8.9): "
                "Yapılandırma dosyası yüklenerek ekle/çıkar yöntemiyle güvenle uygulanabilir ve v1 yedeğine dönülebilir."
            )
        else:
            patch_scope_note = custom_scope_note or (
                "Kapsam sınırı (Manuel): Uygulama iş mantığı, kaynak kodu veya işletim sistemi ayarı "
                "gerektirdiğinden otomatik yama dışındadır (ISO 27002 A.8.32)."
            )

        item["iso_controls"] = iso_controls
        item["sector_controls"] = sector_controls
        item["auto_patchable"] = auto_patchable
        item["patch_rule_id"] = patch_rule_id
        item["patch_scope_note"] = patch_scope_note

        if sev in {"info", "bilgi"}:
            info_count += 1
            tier, scale_5 = classify_info_exposure(title, desc, loc, info_boost=info_boost)
            max_info_scale_5 = max(max_info_scale_5, scale_5)
            info_tier_counts[tier] += 1

            item["is_informational"] = True
            item["info_exposure_tier"] = tier
            item["info_exposure_scale_5"] = scale_5
            item["info_penalty"] = scale_5
            item["iso_likelihood_5"] = 1 if scale_5 <= 2 else 2
            item["iso_consequence_5"] = scale_5
            item["iso_risk_score_25"] = item["iso_likelihood_5"] * scale_5
            item["iso_matrix_level"] = "Çok Düşük" if scale_5 <= 2 else "Düşük"
            item["iso_acceptance_decision"] = f"Bilgilendirme — {tier} ({scale_5}/5)"
            item["iso_acceptance_color"] = (
                "red" if scale_5 >= 4 else ("amber" if scale_5 == 3 else "green")
            )
            enriched.append(item)
            continue

        actionable_count += 1
        base_like, base_cons = _SEVERITY_DEFAULT_5X5.get(sev, (2, 2))
        eff_cons = min(5, base_cons + (1 if category in cons_boost_cats else 0))
        eff_like = min(5, base_like + (1 if category in like_boost_cats else 0))
        risk_25 = eff_like * eff_cons

        matrix_level = ISO_27005_TABLE_A3[eff_like][eff_cons]
        decision_label, decision_color = _acceptance_decision(matrix_level, profile, category)

        matrix_grid[eff_like - 1][eff_cons - 1] += 1
        matrix_counts[matrix_level] += 1
        acceptance_counts[decision_color] += 1

        rank = _MATRIX_LEVEL_RANK[matrix_level]
        if (rank, risk_25, color_priority[decision_color]) > (
            worst_rank,
            worst_score_25,
            color_priority[worst_acceptance_color],
        ):
            worst_rank = rank
            worst_score_25 = risk_25
            worst_likelihood = eff_like
            worst_consequence = eff_cons
            worst_matrix_level = matrix_level
            worst_acceptance_color = decision_color
            worst_acceptance_decision = decision_label

        item["is_informational"] = False
        item["info_exposure_tier"] = None
        item["info_exposure_scale_5"] = 0
        item["info_penalty"] = 0
        item["iso_likelihood_5"] = eff_like
        item["iso_consequence_5"] = eff_cons
        item["iso_risk_score_25"] = risk_25
        item["iso_matrix_level"] = matrix_level
        item["iso_acceptance_decision"] = decision_label
        item["iso_acceptance_color"] = decision_color
        enriched.append(item)

    overall_risk: Literal["Düşük", "Orta", "Yüksek", "Kritik"] = (
        _matrix_level_to_overall_risk(worst_matrix_level) if actionable_count > 0 else "Düşük"
    )

    if max_info_scale_5 >= 4:
        info_exposure_level: Literal["Düşük", "Orta", "Yüksek"] = "Yüksek"
    elif max_info_scale_5 == 3:
        info_exposure_level = "Orta"
    else:
        info_exposure_level = "Düşük"

    summary = {
        "sector_profile": profile,
        "sector_profile_label": meta["short_label"],
        "applied_standards": list(meta["standards"]),
        "risk_appetite": meta["risk_appetite"],
        # Eski 0–100 skoru kaldırıldı; artık saf ISO 27005 5×5 (1–25) kullanılır
        "security_score": None,
        "iso_risk_score_25": worst_score_25,
        "iso_max_likelihood_5": worst_likelihood,
        "iso_max_consequence_5": worst_consequence,
        "iso_matrix_level": worst_matrix_level,
        "iso_acceptance_color": worst_acceptance_color,
        "iso_acceptance_decision": worst_acceptance_decision,
        "iso_27005_risk_level": overall_risk,
        # Ayrı Bilgi & Maruziyet ölçeği (1–5, 0–100 değil)
        "info_exposure_score": None,
        "info_exposure_scale_5": max_info_scale_5,
        "info_exposure_level": info_exposure_level,
        "actionable_findings_count": actionable_count,
        "info_findings_count": info_count,
        "auto_patchable_count": auto_patchable_count,
        "risk_assessment_methodology": ISO_27005_2022_METHODOLOGY,
        "iso_matrix_summary": {
            "matrix_grid": matrix_grid,
            "matrix_counts": matrix_counts,
            "acceptance_counts": acceptance_counts,
            "info_tier_counts": info_tier_counts,
        },
    }
    return enriched, summary