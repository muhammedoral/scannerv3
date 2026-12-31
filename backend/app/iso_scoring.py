from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

SectorProfile = Literal["general", "finance", "privacy", "cloud"]
AssetCriticality = Literal["standard", "high", "critical"]
PiiRole = Literal["none", "controller", "processor", "both"]
IsoRiskLevel = Literal["Çok Düşük", "Düşük", "Orta", "Yüksek", "Çok Yüksek"]

ISO_RISK_LEVELS: tuple[IsoRiskLevel, ...] = (
    "Çok Yüksek",
    "Yüksek",
    "Orta",
    "Düşük",
    "Çok Düşük",
)

ISO_27005_2022_METHODOLOGY = (
    "ISO/IEC 27005:2022 (Madde 6.1–6.5, 7.2–7.4, 8.2–8.6 ve Ek A Tablo A.1–A.3, A.6) ile "
    "ISO/IEC 27001:2022 (Madde 6.1.2–6.1.3) uyarınca sistemde tek değerlendirme düzlemi olarak "
    "5×5 ISO Risk Matrisi kullanılır. Her zafiyet için Olasılık (1–5, Tablo A.2) ve Sonuç / Etki "
    "(1–5, Tablo A.1) değerleri; sektör profili, varlık kritikliği ve mevcut koruyucu kontroller "
    "(TLS ve HTTP güvenlik başlıkları) dikkate alınarak belirlenir. Asimetrik Tablo A.3 matrisinden "
    "Risk Düzeyi (Çok Düşük, Düşük, Orta, Yüksek, Çok Yüksek), Tablo A.6 uyarınca 3 renkli Kabul "
    "Kararı (Yeşil/Sarı/Kırmızı), önerilen ISO/IEC 27002:2022 kontrolleri sonrası Artık Risk "
    "(Residual Risk) ve Ek A Uygulanabilirlik Bildirgesi (SoA) üretilir. Henüz doğrudan istismar "
    "edilmemiş ancak ileride tehdide dönüşebilecek bilgilendirme (info) kayıtları, ana zafiyet "
    "matrisine karıştırılmadan ayrı bir 2. ISO 5×5 (0–25, Olasılık × Sonuç/Etki) olası tehdit "
    "senaryosu hesaplamasıyla puanlanıp öncelik sırasına dizilir."
)

ASSET_CRITICALITY_META: dict[AssetCriticality, dict[str, Any]] = {
    "standard": {
        "id": "standard",
        "label": "Standart İş Varlığı",
        "consequence_boost": 0,
        "description": "Kurumsal tanıtım, bilgi portalı veya düşük hassasiyetli uygulama.",
    },
    "high": {
        "id": "high",
        "label": "Yüksek Kritik Varlık",
        "consequence_boost": 1,
        "boost_only_core": True,
        "description": "Kullanıcı oturumu, ticari veri veya kurumsal iş akışı barındıran uygulama.",
    },
    "critical": {
        "id": "critical",
        "label": "Kritik İş Varlığı (Kesintisiz)",
        "consequence_boost": 1,
        "boost_only_core": False,
        "description": "Ödeme, sağlık, kamu veya doğrudan gelir/itibar kaybına yol açan kritik sistem.",
    },
}

PII_ROLE_LABELS: dict[PiiRole, str] = {
    "none": "Kişisel Veri İşleme Kapsamı Belirtilmedi",
    "controller": "Veri Sorumlusu (PII Controller — ISO 27701 Ek A.1)",
    "processor": "Veri İşleyen (PII Processor — ISO 27701 Ek A.2)",
    "both": "Veri Sorumlusu & Veri İşleyen (ISO 27701 Ek A.1 + A.2)",
}

SECTOR_ISO_DEFAULTS: dict[SectorProfile, dict[str, str]] = {
    "general": {
        "risk_owner": "Sistem Yöneticisi",
        "asset_criticality": "standard",
        "pii_role": "none",
    },
    "finance": {
        "risk_owner": "Bilgi Güvenliği Yöneticisi",
        "asset_criticality": "critical",
        "pii_role": "none",
    },
    "privacy": {
        "risk_owner": "Veri Koruma Sorumlusu (KVKK)",
        "asset_criticality": "high",
        "pii_role": "controller",
    },
    "cloud": {
        "risk_owner": "Bulut Altyapı Sorumlusu",
        "asset_criticality": "high",
        "pii_role": "none",
    },
}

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
            "TLS, HSTS, CSP, kimlik doğrulama ve sürüm ifşasında Sonuç / Etki +1 artar, "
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
            "ISO/IEC 27701:2025 (Md. 4.1, 6.1.2, A.3.7, A.3.16, A.3.26, A.3.28) ve KVKK gereği "
            "kurumun yanı sıra İlgili Kişi (PII Principal) üzerindeki gizlilik etkisi değerlendirilir."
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

LIKELIHOOD_SHORT_LABELS: dict[int, str] = {
    1: "Çok Düşük",
    2: "Düşük",
    3: "Olası",
    4: "Yüksek",
    5: "Neredeyse Kesin",
}

ISO_27005_TABLE_A3: dict[int, dict[int, IsoRiskLevel]] = {
    1: {1: "Çok Düşük", 2: "Çok Düşük", 3: "Düşük", 4: "Düşük", 5: "Düşük"},
    2: {1: "Çok Düşük", 2: "Düşük", 3: "Düşük", 4: "Orta", 5: "Orta"},
    3: {1: "Düşük", 2: "Düşük", 3: "Orta", 4: "Yüksek", 5: "Yüksek"},
    4: {1: "Düşük", 2: "Orta", 3: "Yüksek", 4: "Yüksek", 5: "Çok Yüksek"},
    5: {1: "Orta", 2: "Yüksek", 3: "Yüksek", 4: "Çok Yüksek", 5: "Çok Yüksek"},
}

ISO_LEVEL_RANK: dict[IsoRiskLevel, int] = {
    "Çok Düşük": 1,
    "Düşük": 2,
    "Orta": 3,
    "Yüksek": 4,
    "Çok Yüksek": 5,
}

_ISO_LEVEL_TO_INTERNAL_SEVERITY: dict[IsoRiskLevel, str] = {
    "Çok Yüksek": "critical",
    "Yüksek": "high",
    "Orta": "medium",
    "Düşük": "low",
    "Çok Düşük": "low",
}

_CATEGORY_BASE_5X5: dict[str, tuple[int, int]] = {
    "vuln": (4, 4),
    "auth": (3, 4),
    "crypto": (3, 3),
    "header": (3, 3),
    "app_config": (2, 3),
    "network": (2, 3),
    "server_leak": (2, 2),
    "cache": (2, 2),
    "config": (2, 2),
}

_SIGNAL_OVERRIDE_5X5: dict[str, tuple[int, int]] = {
    "critical": (4, 5),
    "high": (4, 4),
    "medium": (3, 3),
    "low": (2, 2),
}

_HIGH_PRIORITY_VULN_NEEDLES: tuple[str, ...] = (
    "cross site scripting",
    "cross-site scripting",
    "xss",
    "sql injection",
    "sqli",
    "known vulnerabilities",
    "known vulnerability",
    "bilinen zafiyet",
    "cve-",
    "remote code execution",
    "command injection",
    "ssrf",
    "xxe",
    "path traversal",
    "directory traversal",
)

_HIGH_PRIORITY_AUTH_NEEDLES: tuple[str, ...] = (
    "cross site request forgery",
    "cross-site request forgery",
    "csrf",
    "broken access control",
    "authentication bypass",
)

SCOPE_BOUNDARIES: list[str] = [
    "Fiziksel, İnsan Kaynakları ve Örgütsel ISO/IEC 27001 Ek A kontrolleri (A.5, A.6, A.7) harici web/ağ denetimiyle teknik olarak ölçülemediğinden SoA kapsamında gerekçeli olarak dışarıda tutulur (ISO 27001 Md. 4.3).",
    "Otomatik yama modülü, canlı servisi tek tıkla bozma riskini önlemek amacıyla bilinçli olarak yalnızca 7 adet tek-satırlık güvenli HTTP başlığı ekleme/çıkarma kuralıyla sınırlıdır (ISO 27002 A.8.32).",
]

FUTURE_ROADMAP: list[str] = [
    "Mezuniyet Fazı — Kimlik doğrulamalı (Authenticated) oturum içi tarama ve rol tabanlı erişim (RBAC/IDOR) testleri.",
    "Mezuniyet Fazı — Gelişmiş CSP nonce/hash analizi ve GitHub/GitLab Pull Request tabanlı geliştirici onaylı otomatik düzeltme.",
    "Mezuniyet Fazı — Çok kullanıcılı Risk Sahibi dijital onay/imza akışı, periyodik zamanlanmış taramalar ve artık risk trend izleme.",
    "Mezuniyet Fazı — İsteğe bağlı sunucu içi ajan/SSH desteği ile loglama (A.8.15), işletim sistemi yamaları ve iç yapılandırma denetimi.",
]

_FINDING_CLASSIFICATION_RULES: tuple[
    tuple[str, str, tuple[str, ...], str | None, str | None], ...
] = (
    # 1. Aktif uygulama / CVE zafiyetleri (öncelikli)
    ("cross site scripting", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("cross-site scripting", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("xss", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("sql injection", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("sqli", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("known vulnerabilities", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None, None),
    ("known vulnerability", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None, None),
    ("bilinen zafiyet", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None, None),
    ("cve-", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.19"), None, None),
    ("remote code execution", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("command injection", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    ("ssrf", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.26"), None, None),
    ("path traversal", "vuln", ("ISO 27002 A.8.8", "ISO 27002 A.8.28"), None, None),
    # 2. Kimlik doğrulama, oturum ve erişim kontrolleri
    ("cross site request forgery", "auth", ("ISO 27002 A.8.26", "ISO 27002 A.8.28"), None, None),
    ("cross-site request forgery", "auth", ("ISO 27002 A.8.26", "ISO 27002 A.8.28"), None, None),
    ("csrf", "auth", ("ISO 27002 A.8.26", "ISO 27002 A.8.28"), None, None),
    ("open redirect", "auth", ("ISO 27002 A.8.26", "ISO 27002 A.8.28"), None, None),
    ("açık yönlendirme", "auth", ("ISO 27002 A.8.26", "ISO 27002 A.8.28"), None, None),
    ("cookie", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.26"), None, None),
    ("çerez", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.26"), None, None),
    ("jwt", "auth", ("ISO 27002 A.8.5", "ISO 27002 A.8.24"), None, None),
    ("auth", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.5"), None, None),
    ("gizli dizin", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.9"), None, None),
    ("/api", "auth", ("ISO 27002 A.8.3", "ISO 27002 A.8.26"), None, None),
    # 3. HTTP güvenlik başlıkları
    (
        "unsafe-inline",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        None,
        "Kapsam sınırı (Manuel — Faz 2'de nonce/hash otomasyonu): CSP içindeki unsafe-inline kaldırmak satır içi betikleri etkileyebileceğinden geliştirici testi gerektirir.",
    ),
    (
        "content-security-policy",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        None,
        "Kapsam sınırı (Manuel): CSP politikası uygulamanın tüm harici kaynaklarına göre geliştirici tarafından doğrulanmalıdır.",
    ),
    (
        "content security policy",
        "header",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.26"),
        None,
        "Kapsam sınırı (Manuel): CSP politikası uygulamanın tüm harici kaynaklarına göre geliştirici tarafından doğrulanmalıdır.",
    ),
    ("strict-transport-security", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.9"), "hsts-header", None),
    ("hsts", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.9"), "hsts-header", None),
    ("x-content-type-options", "header", ("ISO 27002 A.8.9",), "xcto-header", None),
    ("x-frame-options", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "xfo-header", None),
    ("anti-clickjacking", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), "xfo-header", None),
    ("referrer-policy", "header", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "referrer-policy", None),
    ("permissions-policy", "header", ("ISO 27002 A.8.9",), "permissions-policy", None),
    (
        "cross-origin-embedder-policy",
        "header",
        ("ISO 27002 A.8.9",),
        None,
        "Kapsam sınırı (Manuel): COEP harici CDN/görsel kaynaklarını etkileyebileceğinden manuel test gerektirir.",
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
    ("x-permitted-cross-domain", "header", ("ISO 27002 A.8.9",), "x-permitted-cdp", None),
    ("eksik http güvenlik başlıkları", "header", ("ISO 27002 A.8.9",), "x-permitted-cdp", None),
    # 4. İstemci bütünlüğü & harici kaynak yapılandırmaları
    ("sub resource integrity", "app_config", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), None, None),
    ("subresource integrity", "app_config", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), None, None),
    ("alt kaynak bütünlüğü", "app_config", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), None, None),
    ("cross-domain javascript", "app_config", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), None, None),
    ("üçüncü taraf alan adından javascript", "app_config", ("ISO 27002 A.8.9", "ISO 27002 A.8.26"), None, None),
    # 5. Önbellek, bilgi sızıntısı, kriptografi ve ağ
    (
        "cache-control",
        "cache",
        ("ISO 27002 A.8.9", "ISO 27002 A.8.12"),
        None,
        "Kapsam sınırı (Manuel): Cache-Control statik ve dinamik rotalara göre iş mantığı bazlı ayarlanmalıdır.",
    ),
    ("server leaks version", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner", None),
    ("sunucu sürüm bilgisi", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner", None),
    ("http başlık bulgusu", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner", None),
    ("x-powered-by", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), "hide-server-banner", None),
    ("via header", "server_leak", ("ISO 27002 A.8.9",), "hide-server-banner", None),
    ("banner information leak", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("sayfa içi sunucu sürüm", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("private ip disclosure", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("dahili ip adresi", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("timestamp disclosure", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("zaman damgası", "server_leak", ("ISO 27002 A.8.9", "ISO 27002 A.8.12"), None, None),
    ("tls", "crypto", ("ISO 27002 A.8.24", "ISO 27002 A.8.20"), None, None),
    ("ssl", "crypto", ("ISO 27002 A.8.24",), None, None),
    ("cipher", "crypto", ("ISO 27002 A.8.24",), None, None),
    ("port: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None, None),
    ("portu: 22", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.2"), None, None),
    ("portu: 80", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None, None),
    ("portu: 443", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.24"), None, None),
    ("açık tcp portu", "network", ("ISO 27002 A.8.20", "ISO 27002 A.8.21"), None, None),
)

_SECTOR_CONTROL_MAP: dict[SectorProfile, dict[str, tuple[str, ...]]] = {
    "general": {},
    "finance": {
        "crypto": ("PCI-DSS v4.0 Req 4.2.1", "BDDK Md. 26 (Şifreleme)"),
        "header": ("PCI-DSS v4.0 Req 6.4.3", "PCI-DSS v4.0 Req 6.2.4"),
        "app_config": ("PCI-DSS v4.0 Req 6.4.3", "PCI-DSS v4.0 Req 6.2.4"),
        "server_leak": ("PCI-DSS v4.0 Req 2.2.4", "BDDK Sistem Sıkılaştırma"),
        "auth": ("PCI-DSS v4.0 Req 8.2 / 8.3", "BDDK Kimlik Doğrulama"),
        "network": ("PCI-DSS v4.0 Req 1.2.1", "PCI-DSS v4.0 Req 2.2.5"),
        "vuln": ("PCI-DSS v4.0 Req 6.3 / 11.3", "BDDK Zafiyet Yönetimi"),
        "cache": ("PCI-DSS v4.0 Req 3.3", "Hassas Veri Önbellek Koruması"),
        "config": ("PCI-DSS v4.0 Req 2.2", "BDDK Yapılandırma Güvenliği"),
    },
    "privacy": {
        "crypto": ("ISO 27701:2025 A.3.26", "ISO 27701:2025 A.3.28"),
        "header": ("ISO 27701:2025 A.3.28", "ISO 27701:2025 A.3.29"),
        "app_config": ("ISO 27701:2025 A.3.28", "ISO 27701:2025 A.3.29"),
        "server_leak": ("ISO 27701:2025 A.3.16", "KVKK Md. 12 (Teknik Tedbir)"),
        "auth": ("ISO 27701:2025 A.3.8", "ISO 27701:2025 A.3.23"),
        "network": ("ISO 27701:2025 A.3.7", "KVKK Veri Güvenliği Rehberi"),
        "vuln": ("ISO 27701:2025 A.3.16", "ISO 27701:2025 A.3.27"),
        "cache": ("ISO 27701:2025 A.1.4.7", "ISO 27701:2025 A.3.14"),
        "config": ("ISO 27701:2025 A.3.16", "KVKK Md. 12 (Teknik Tedbir)"),
    },
    "cloud": {
        "crypto": ("ISO 27017 CLD.8.24", "ISO 27002 A.5.23"),
        "header": ("ISO 27017 CLD.8.9", "ISO 27002 A.5.23"),
        "app_config": ("ISO 27017 CLD.8.9", "ISO 27002 A.5.23"),
        "server_leak": ("ISO 27017 CLD.8.9", "Bulut Yapılandırma Sıkılaştırma"),
        "auth": ("ISO 27017 CLD.8.5", "ISO 27002 A.5.15"),
        "network": ("ISO 27017 CLD.8.22", "ISO 27002 A.8.22"),
        "vuln": ("ISO 27017 CLD.8.8", "ISO 27002 A.8.8"),
        "cache": ("ISO 27017 CLD.8.12", "ISO 27002 A.8.12"),
        "config": ("ISO 27017 CLD.8.9", "ISO 27002 A.8.9"),
    },
}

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
    "content-security-policy",
    "content security policy",
    "strict-transport-security",
    "hsts",
    "x-frame-options",
    "anti-clickjacking",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "coep",
    "coop",
    "corp",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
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


def normalize_asset_criticality(raw: str | None) -> AssetCriticality:
    key = (raw or "standard").strip().lower()
    if key in ASSET_CRITICALITY_META:
        return key  # type: ignore[return-value]
    return "standard"


def normalize_pii_role(raw: str | None, sector_profile: SectorProfile) -> PiiRole:
    key = (raw or "").strip().lower()
    if key in PII_ROLE_LABELS:
        return key  # type: ignore[return-value]
    return "controller" if sector_profile == "privacy" else "none"


def normalize_risk_owner(raw: str | None) -> str:
    cleaned = (raw or "").strip()
    return cleaned[:120] if cleaned else "Sistem Yöneticisi"


def resolve_sector_context(
    sector_profile: str | None,
    *,
    risk_owner: str | None = None,
    asset_criticality: str | None = None,
    pii_role: str | None = None,
) -> tuple[SectorProfile, str, AssetCriticality, PiiRole]:
    """Sektör profiline göre eksik ISO bağlam alanlarını backend'de otomatik doldurur."""
    profile = normalize_sector_profile(sector_profile)
    defaults = SECTOR_ISO_DEFAULTS[profile]

    eff_owner = normalize_risk_owner(risk_owner or defaults["risk_owner"])
    eff_crit = normalize_asset_criticality(asset_criticality or defaults["asset_criticality"])
    eff_pii = normalize_pii_role(pii_role or defaults["pii_role"], profile)
    return profile, eff_owner, eff_crit, eff_pii


def list_sector_profiles() -> list[dict[str, Any]]:
    return [dict(v) for v in SECTOR_PROFILES.values()]


def _fold(text: str) -> str:
    return (
        text.replace("İ", "i")
        .replace("I", "i")
        .replace("ı", "i")
        .lower()
        .replace("\u0307", "")
    )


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
    return "config", ["ISO 27002 A.8.8", "ISO 27002 A.8.9"], None, None


def score_info_iso_5x5(
    title: str,
    description: str = "",
    location: str = "",
    *,
    info_boost: int = 0,
    criticality: AssetCriticality = "standard",
) -> tuple[int, int, int, IsoRiskLevel]:
    """Bilgilendirme kayıtları için olası tehdit senaryosu (2. ISO 5×5 / 0–25) puanlaması."""
    blob = _fold(f"{title} {description} {location}")
    if any(_fold(n) in blob for n in _INFO_LEVEL_4_NEEDLES):
        like, cons = 3, min(5, 4 + info_boost)
    elif any(_fold(n) in blob for n in _INFO_LEVEL_3_NEEDLES):
        like, cons = 3, min(5, 3 + info_boost)
    elif any(_fold(n) in blob for n in _INFO_LEVEL_2_NEEDLES):
        like, cons = 2, min(5, 2 + info_boost)
    else:
        like, cons = 1, 1

    if criticality == "critical" and (like > 1 or cons > 1):
        cons = min(5, cons + 1)

    score_25 = like * cons
    level: IsoRiskLevel = ISO_27005_TABLE_A3[like][cons]
    return like, cons, score_25, level


def _base_iso_5x5_for_finding(
    category: str,
    raw_signal: str,
    title: str = "",
    description: str = "",
) -> tuple[int, int]:
    """ISO/IEC 27005 Ek A.2.5 senaryo kategorisi ve teknik sinyale göre temel (Olasılık, Sonuç/Etki) döndürür."""
    sig_like, sig_cons = _SIGNAL_OVERRIDE_5X5.get(
        raw_signal, _CATEGORY_BASE_5X5.get(category, (2, 2))
    )
    blob = _fold(f"{title} {description}")

    # Gerçek istismar zafiyetleri (XSS, SQLi, bilinen CVE, RCE) en az O4×E4 (16/25 Yüksek) tabanından başlar
    if category == "vuln" and any(_fold(n) in blob for n in _HIGH_PRIORITY_VULN_NEEDLES):
        return max(sig_like, 4), max(sig_cons, 4)

    # CSRF ve erişim kontrolü zafiyetleri en az O3×E4 (12/25 Yüksek) tabanından başlar
    if category == "auth" and any(_fold(n) in blob for n in _HIGH_PRIORITY_AUTH_NEEDLES):
        return max(sig_like, 3), max(sig_cons, 4)

    return sig_like, sig_cons


def _acceptance_decision(
    matrix_level: IsoRiskLevel,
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


def _pii_principal_impact_note(
    category: str,
    profile: SectorProfile,
    pii_role: PiiRole,
) -> str | None:
    if profile != "privacy" and pii_role == "none":
        return None
    role_prefix = (
        "Veri İşleyen yükümlülüğü (A.2)"
        if pii_role == "processor"
        else "Veri Sorumlusu yükümlülüğü (A.1)"
    )
    if category in {"crypto", "auth", "vuln"}:
        return f"Yüksek İlgili Kişi (PII Principal) Etkisi — Kişisel verilerin yetkisiz erişim/ifşa riski ({role_prefix}, ISO 27701 Md. 6.1.2)."
    if category in {"header", "cache", "app_config"}:
        return f"Orta İlgili Kişi (PII Principal) Etkisi — Oturum/önbellek üzerinden istemci tarafı PII maruziyeti ({role_prefix})."
    return f"Düşük İlgili Kişi (PII Principal) Etkisi — Dolaylı altyapı parmak izi riski ({role_prefix})."


def _build_soa_entries(
    *,
    actionable_categories: dict[str, int],
    security_headers: Sequence[Mapping[str, Any]] | None,
    tls_valid: bool | None,
    profile: SectorProfile,
    pii_role: PiiRole,
) -> list[dict[str, str]]:
    """ISO/IEC 27001:2022 Md. 6.1.3 d) & Ek A — Tarama kanıtlarından otomatik Uygulanabilirlik Bildirgesi (SoA)."""
    present_headers = 0
    total_headers = 0
    if security_headers:
        total_headers = len(security_headers)
        present_headers = sum(1 for h in security_headers if bool(h.get("present")))

    vuln_cnt = actionable_categories.get("vuln", 0)
    header_cnt = (
        actionable_categories.get("header", 0)
        + actionable_categories.get("app_config", 0)
        + actionable_categories.get("config", 0)
    )
    leak_cnt = actionable_categories.get("server_leak", 0) + actionable_categories.get("cache", 0)
    net_cnt = actionable_categories.get("network", 0)
    crypto_cnt = actionable_categories.get("crypto", 0)
    auth_cnt = actionable_categories.get("auth", 0)

    entries: list[dict[str, str]] = [
        {
            "control_id": "ISO 27001 A.8.8",
            "control_name": "Teknik Zafiyetlerin Yönetimi",
            "status": "Eksik" if vuln_cnt > 0 else "Uygun",
            "justification": (
                f"{vuln_cnt} aktif uygulama/CVE zafiyeti tespit edildi; öncelikli giderim gerekir."
                if vuln_cnt > 0
                else "8 aşamalı teknik taramada bilinen yüksek/kritik aktif zafiyet saptanmadı."
            ),
        },
        {
            "control_id": "ISO 27001 A.8.9",
            "control_name": "Yapılandırma Yönetimi (HTTP Başlıkları & Sunucu)",
            "status": (
                "Kısmi"
                if (header_cnt > 0 or leak_cnt > 0 or (total_headers > 0 and present_headers < total_headers))
                else "Uygun"
            ),
            "justification": (
                f"Ön kontrolde {present_headers}/{total_headers or 6} temel başlık aktif; "
                f"{header_cnt + leak_cnt} yapılandırma/başlık sıkılaştırma bulgusu mevcut."
            ),
        },
        {
            "control_id": "ISO 27001 A.8.12",
            "control_name": "Veri Sızıntısının Önlenmesi",
            "status": "Kısmi" if leak_cnt > 0 else "Uygun",
            "justification": (
                "Sunucu sürüm/banner veya önbellek başlığı üzerinden bilgi sızıntısı izi tespit edildi."
                if leak_cnt > 0
                else "HTTP başlıklarında belirgin sürüm veya hassas veri sızıntısı görülmedi."
            ),
        },
        {
            "control_id": "ISO 27001 A.8.13",
            "control_name": "Bilgi Yedekleme (Yapılandırma v1 Yedeği)",
            "status": "Uygun",
            "justification": "BERSEZ yama paneli her değişiklik öncesi orijinal yapılandırmayı SHA-256 ile v1 olarak arşivler.",
        },
        {
            "control_id": "ISO 27001 A.8.19",
            "control_name": "İşletim Sistemlerinde Değişiklik ve Geri Alma (Rollback)",
            "status": "Uygun",
            "justification": "Yamalı sürüm ayrı kopyada üretilir; tek tıkla önceki sürüme geri dönüş (Rollback) desteklenir.",
        },
        {
            "control_id": "ISO 27001 A.8.20",
            "control_name": "Ağ Güvenliği (Açık Port ve Servisler)",
            "status": "Kısmi" if net_cnt > 0 else "Uygun",
            "justification": (
                f"{net_cnt} açık port/ağ servisi bulgusu inceleme gerektirir."
                if net_cnt > 0
                else "Ağ ve port analizinde yüksek maruziyet saptanmadı."
            ),
        },
        {
            "control_id": "ISO 27001 A.8.24",
            "control_name": "Kriptografi Kullanımı (TLS/SSL & HSTS)",
            "status": (
                "Eksik"
                if tls_valid is False
                else ("Kısmi" if crypto_cnt > 0 else "Uygun")
            ),
            "justification": (
                "Geçerli TLS sertifikası doğrulanamadı; acil kriptografi düzeltmesi gerekir."
                if tls_valid is False
                else (
                    "TLS sertifikası geçerli ancak HSTS/şifreleme sıkılaştırma bulgusu var."
                    if crypto_cnt > 0
                    else "Geçerli TLS sertifikası ve HTTPS yapılandırması doğrulandı."
                )
            ),
        },
        {
            "control_id": "ISO 27001 A.8.26",
            "control_name": "Uygulama Güvenliği Gereksinimleri",
            "status": "Kısmi" if (header_cnt > 0 or auth_cnt > 0) else "Uygun",
            "justification": (
                "CSP/başlık veya erişim kontrolü gereksinimlerinde sıkılaştırma ihtiyacı tespit edildi."
                if (header_cnt > 0 or auth_cnt > 0)
                else "Dış yüzey uygulama güvenliği kontrollerinde önemli uyumsuzluk görülmedi."
            ),
        },
        {
            "control_id": "ISO 27001 A.8.29",
            "control_name": "Geliştirme ve Kabulde Güvenlik Testi",
            "status": "Uygun",
            "justification": "8 aşamalı otomatik zafiyet, başlık, TLS ve ağ güvenlik testi yürütülerek kayıt altına alındı.",
        },
        {
            "control_id": "ISO 27001 A.8.32",
            "control_name": "Değişiklik Yönetimi (Kontrollü Yama Sınırı)",
            "status": "Uygun",
            "justification": "Otomatik değişiklikler 7 zararsız tek-satır başlık kuralı ve önce/sonra fark (diff) önizlemesiyle sınırlandırılmıştır.",
        },
        {
            "control_id": "ISO 27001 A.8.34",
            "control_name": "Denetim Testi Sırasında Sistemlerin Korunması",
            "status": "Uygun",
            "justification": "Tarama öncesi açık yetki onayı, SSRF/iç ağ engeli ve denetim izi (Audit Log) zorunlu tutulmaktadır.",
        },
    ]

    if profile == "finance":
        entries.append(
            {
                "control_id": "PCI-DSS v4.0 Req 4 / 6 / 11",
                "control_name": "Finansal Aktarım Şifrelemesi, Web Başlıkları ve Zafiyet Taraması",
                "status": "Kısmi" if (crypto_cnt + header_cnt + vuln_cnt) > 0 else "Uygun",
                "justification": "Finans profili düşük risk iştahı (BDDK + PCI-DSS) ile değerlendirildi.",
            }
        )
    elif profile == "privacy" or pii_role != "none":
        entries.append(
            {
                "control_id": "ISO 27701:2025 A.3.16 / A.3.26 / A.3.28",
                "control_name": f"Kişisel Veri (PII) Teknik Güvenliği — {PII_ROLE_LABELS[pii_role]}",
                "status": "Kısmi" if (crypto_cnt + header_cnt + leak_cnt + auth_cnt) > 0 else "Uygun",
                "justification": "İlgili kişi (PII Principal) gizlilik etkisi ve KVKK Md. 12 teknik tedbirleri incelendi.",
            }
        )
    elif profile == "cloud":
        entries.append(
            {
                "control_id": "ISO 27017 CLD.8.9 / CLD.8.22",
                "control_name": "Bulut Yapılandırma Sıkılaştırma ve Ağ İzolasyonu",
                "status": "Kısmi" if (header_cnt + net_cnt + leak_cnt) > 0 else "Uygun",
                "justification": "Bulut / SaaS paylaşımlı sorumluluk modeli kapsamında dış yüzey denetlendi.",
            }
        )

    entries.append(
        {
            "control_id": "ISO 27001 A.5 / A.6 / A.7",
            "control_name": "Örgütsel, İnsan Kaynakları ve Fiziksel Kontroller",
            "status": "Kapsam Dışı",
            "justification": "Harici teknik web denetiminin doğal sınırıdır (ISO 27001 Md. 4.3); kurum içi BGYS denetimiyle değerlendirilir.",
        }
    )
    return entries


def enrich_and_score_findings(
    findings: Sequence[Mapping[str, Any]],
    sector_profile: str | None = "general",
    *,
    risk_owner: str | None = None,
    asset_criticality: str | None = None,
    pii_role: str | None = None,
    security_headers: Sequence[Mapping[str, Any]] | None = None,
    tls_valid: bool | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Tek Düzlem Saf ISO/IEC 27005:2022 Risk Motoru:
    - Aktif zafiyetler: Olasılık (1–5, Tablo A.2) × Sonuç / Etki (1–5, Tablo A.1) = 1–25 + Tablo A.3 Risk Düzeyi + Tablo A.6 Kabul Kararı + Artık Risk.
    - Bilgi (info) kayıtları: Ana matrise karıştırılmadan ayrı 2. ISO 5×5 (0–25) olası tehdit senaryosu puanlaması ve sıralaması.
    """
    profile, eff_risk_owner, criticality, eff_pii_role = resolve_sector_context(
        sector_profile,
        risk_owner=risk_owner,
        asset_criticality=asset_criticality,
        pii_role=pii_role,
    )

    meta = SECTOR_PROFILES[profile]
    crit_meta = ASSET_CRITICALITY_META[criticality]
    cons_boost_cats = set(meta["consequence_boost_categories"])
    like_boost_cats = set(meta["likelihood_boost_categories"])
    info_boost = int(meta["info_boost"])

    missing_headers_count = 0
    present_headers_count = 0
    if security_headers:
        for h in security_headers:
            if h.get("present") is True:
                present_headers_count += 1
            elif h.get("present") is False:
                missing_headers_count += 1

    existing_controls_notes: list[str] = []
    if tls_valid is True:
        existing_controls_notes.append("Geçerli TLS sertifikası aktif (aktarım gizliliği telafi kontrolü).")
    elif tls_valid is False:
        existing_controls_notes.append("Geçerli TLS sertifikası yok/hatalı (kriptografi olasılığı +1 artırıldı).")
    if security_headers:
        existing_controls_notes.append(
            f"HTTP güvenlik başlıkları: {present_headers_count}/{len(security_headers)} aktif."
        )
        if missing_headers_count >= 3:
            existing_controls_notes.append(
                "3 veya daha fazla temel başlık eksik olduğu için başlık istismar olasılığı +1 artırıldı."
            )

    enriched: list[dict[str, Any]] = []
    matrix_grid: list[list[int]] = [[0 for _ in range(5)] for _ in range(5)]
    residual_matrix_grid: list[list[int]] = [[0 for _ in range(5)] for _ in range(5)]
    info_matrix_grid: list[list[int]] = [[0 for _ in range(5)] for _ in range(5)]
    matrix_counts: dict[str, int] = {lvl: 0 for lvl in ISO_RISK_LEVELS}
    info_matrix_counts: dict[str, int] = {lvl: 0 for lvl in ISO_RISK_LEVELS}
    acceptance_counts: dict[str, int] = {"red": 0, "amber": 0, "green": 0}
    info_tier_counts: dict[str, int] = {
        "Yüksek Maruziyet": 0,
        "Orta Maruziyet": 0,
        "Düşük Maruziyet": 0,
    }
    actionable_categories: dict[str, int] = {}

    actionable_count = 0
    info_count = 0
    auto_patchable_count = 0

    worst_rank = 0
    worst_score_25 = 0
    worst_likelihood = 0
    worst_consequence = 0
    worst_matrix_level: IsoRiskLevel = "Çok Düşük"
    worst_acceptance_color: Literal["green", "amber", "red"] = "green"
    worst_acceptance_decision = "Kabul Edilebilir (Aktif Zafiyet Yok)"

    worst_res_rank = 0
    worst_res_score_25 = 0
    worst_res_matrix_level: IsoRiskLevel = "Çok Düşük"
    worst_res_acc_color: Literal["green", "amber", "red"] = "green"
    worst_res_acc_decision = "Kabul Edilebilir"

    max_info_scale_5 = 0
    worst_info_rank = 0
    worst_info_score_25 = 0
    worst_info_like = 0
    worst_info_cons = 0
    worst_info_level: IsoRiskLevel = "Çok Düşük"
    worst_info_acc_color: Literal["green", "amber", "red"] = "green"
    worst_info_acc_decision = "Kabul Edilebilir"

    color_priority = {"green": 1, "amber": 2, "red": 3}

    for raw in findings:
        item = dict(raw)
        title = str(item.get("title", ""))
        desc = str(item.get("description", ""))
        loc = str(item.get("location", ""))
        owasp = str(item.get("owasp_category", ""))
        raw_sev = str(item.get("severity", "")).strip().lower()
        is_info_flag = bool(item.get("is_informational")) or raw_sev in {"info", "bilgi"}

        category, iso_controls, patch_rule_id, custom_scope_note = classify_finding_context(
            title, desc, loc, owasp
        )
        sector_controls = list(_SECTOR_CONTROL_MAP.get(profile, {}).get(category, ()))
        pii_note = _pii_principal_impact_note(category, profile, eff_pii_role)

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
        item["pii_principal_impact"] = pii_note

        if is_info_flag:
            info_count += 1
            info_like, info_cons, info_score_25, info_level = score_info_iso_5x5(
                title,
                desc,
                loc,
                info_boost=info_boost,
                criticality=criticality,
            )
            info_decision, info_color = _acceptance_decision(info_level, profile, category)

            info_matrix_grid[info_like - 1][info_cons - 1] += 1
            info_matrix_counts[info_level] += 1
            max_info_scale_5 = max(max_info_scale_5, info_cons)

            if info_level in {"Yüksek", "Çok Yüksek"}:
                info_tier_counts["Yüksek Maruziyet"] += 1
            elif info_level == "Orta":
                info_tier_counts["Orta Maruziyet"] += 1
            else:
                info_tier_counts["Düşük Maruziyet"] += 1

            info_rank = ISO_LEVEL_RANK[info_level]
            if (info_rank, info_score_25, color_priority[info_color]) > (
                worst_info_rank,
                worst_info_score_25,
                color_priority[worst_info_acc_color],
            ):
                worst_info_rank = info_rank
                worst_info_score_25 = info_score_25
                worst_info_like = info_like
                worst_info_cons = info_cons
                worst_info_level = info_level
                worst_info_acc_color = info_color
                worst_info_acc_decision = info_decision

            res_like = 1
            res_cons = max(1, info_cons - (2 if auto_patchable else 1))
            res_25 = res_like * res_cons
            res_lvl: IsoRiskLevel = ISO_27005_TABLE_A3[res_like][res_cons]

            item["is_informational"] = True
            item["severity"] = "info"
            item["info_exposure_tier"] = info_level
            item["info_exposure_scale_5"] = info_cons
            item["info_penalty"] = info_score_25
            item["iso_likelihood_5"] = info_like
            item["iso_consequence_5"] = info_cons
            item["iso_likelihood_label"] = LIKELIHOOD_LABELS[info_like]
            item["iso_consequence_label"] = CONSEQUENCE_LABELS[info_cons]
            item["risk_likelihood"] = LIKELIHOOD_SHORT_LABELS[info_like]
            item["iso_risk_score_25"] = info_score_25
            item["iso_matrix_level"] = info_level
            item["iso_acceptance_decision"] = info_decision
            item["iso_acceptance_color"] = info_color
            item["residual_likelihood_5"] = res_like
            item["residual_consequence_5"] = res_cons
            item["residual_risk_score_25"] = res_25
            item["residual_matrix_level"] = res_lvl
            item["residual_acceptance_decision"] = "Kabul Edilebilir"
            item["residual_acceptance_color"] = "green"
            enriched.append(item)
            continue

        actionable_count += 1
        actionable_categories[category] = actionable_categories.get(category, 0) + 1

        base_like, base_cons = _base_iso_5x5_for_finding(category, raw_sev, title, desc)
        eff_cons = base_cons
        eff_like = base_like

        # Sektör profili kalibrasyonu (ISO 27005 Md. 6.1–6.2)
        if category in cons_boost_cats:
            eff_cons = min(5, eff_cons + 1)
        if category in like_boost_cats:
            eff_like = min(5, eff_like + 1)

        # Varlık kritikliği kalibrasyonu (ISO 27005 Ek A.2.2)
        if criticality == "critical":
            eff_cons = min(5, eff_cons + 1)
        elif criticality == "high" and category in {"crypto", "auth", "vuln"}:
            eff_cons = min(5, eff_cons + 1)

        # Mevcut kontrollerin olasılık kalibrasyonu (ISO 27005 Md. 7.3.2–7.3.3)
        if tls_valid is False and category == "crypto":
            eff_like = min(5, eff_like + 1)
        if missing_headers_count >= 3 and category == "header":
            eff_like = min(5, eff_like + 1)

        risk_25 = eff_like * eff_cons
        matrix_level: IsoRiskLevel = ISO_27005_TABLE_A3[eff_like][eff_cons]
        decision_label, decision_color = _acceptance_decision(matrix_level, profile, category)

        # Artık Risk Hesabı (ISO 27005 Md. 3.1.17 & 8.6.3)
        res_like = 1 if auto_patchable else max(1, eff_like - 2)
        res_cons = max(1, eff_cons - 1)
        res_25 = res_like * res_cons
        res_level: IsoRiskLevel = ISO_27005_TABLE_A3[res_like][res_cons]
        res_decision, res_color = _acceptance_decision(res_level, profile, category)

        matrix_grid[eff_like - 1][eff_cons - 1] += 1
        residual_matrix_grid[res_like - 1][res_cons - 1] += 1
        matrix_counts[matrix_level] += 1
        acceptance_counts[decision_color] += 1

        rank = ISO_LEVEL_RANK[matrix_level]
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

        res_rank = ISO_LEVEL_RANK[res_level]
        if (res_rank, res_25, color_priority[res_color]) > (
            worst_res_rank,
            worst_res_score_25,
            color_priority[worst_res_acc_color],
        ):
            worst_res_rank = res_rank
            worst_res_score_25 = res_25
            worst_res_matrix_level = res_level
            worst_res_acc_color = res_color
            worst_res_acc_decision = res_decision

        item["is_informational"] = False
        item["severity"] = _ISO_LEVEL_TO_INTERNAL_SEVERITY[matrix_level]
        item["info_exposure_tier"] = None
        item["info_exposure_scale_5"] = 0
        item["info_penalty"] = 0
        item["iso_likelihood_5"] = eff_like
        item["iso_consequence_5"] = eff_cons
        item["iso_likelihood_label"] = LIKELIHOOD_LABELS[eff_like]
        item["iso_consequence_label"] = CONSEQUENCE_LABELS[eff_cons]
        item["risk_likelihood"] = LIKELIHOOD_SHORT_LABELS[eff_like]
        item["iso_risk_score_25"] = risk_25
        item["iso_matrix_level"] = matrix_level
        item["iso_acceptance_decision"] = decision_label
        item["iso_acceptance_color"] = decision_color
        item["residual_likelihood_5"] = res_like
        item["residual_consequence_5"] = res_cons
        item["residual_risk_score_25"] = res_25
        item["residual_matrix_level"] = res_level
        item["residual_acceptance_decision"] = res_decision
        item["residual_acceptance_color"] = res_color
        enriched.append(item)

    enriched.sort(
        key=lambda x: (
            1 if x.get("is_informational") else 0,
            -color_priority.get(str(x.get("iso_acceptance_color", "green")), 1),
            -ISO_LEVEL_RANK.get(x.get("iso_matrix_level", "Çok Düşük"), 1),
            -int(x.get("iso_risk_score_25", 0)),
            -int(x.get("iso_consequence_5", 0)),
            -int(x.get("iso_likelihood_5", 0)),
            str(x.get("title", "")).lower(),
        )
    )

    overall_iso_level: IsoRiskLevel = worst_matrix_level if actionable_count > 0 else "Çok Düşük"
    overall_info_level: IsoRiskLevel = worst_info_level if info_count > 0 else "Çok Düşük"

    if overall_info_level in {"Yüksek", "Çok Yüksek"}:
        info_exposure_level: Literal["Düşük", "Orta", "Yüksek"] = "Yüksek"
    elif overall_info_level == "Orta":
        info_exposure_level = "Orta"
    else:
        info_exposure_level = "Düşük"

    soa_entries = _build_soa_entries(
        actionable_categories=actionable_categories,
        security_headers=security_headers,
        tls_valid=tls_valid,
        profile=profile,
        pii_role=eff_pii_role,
    )

    summary = {
        "sector_profile": profile,
        "sector_profile_label": meta["short_label"],
        "applied_standards": list(meta["standards"]),
        "risk_appetite": meta["risk_appetite"],
        "risk_owner": eff_risk_owner,
        "asset_criticality": criticality,
        "asset_criticality_label": crit_meta["label"],
        "pii_role": eff_pii_role,
        "pii_role_label": PII_ROLE_LABELS[eff_pii_role],
        "existing_controls_notes": existing_controls_notes,
        "security_score": None,
        "iso_risk_score_25": worst_score_25,
        "iso_max_likelihood_5": worst_likelihood,
        "iso_max_consequence_5": worst_consequence,
        "iso_matrix_level": overall_iso_level,
        "iso_acceptance_color": worst_acceptance_color,
        "iso_acceptance_decision": worst_acceptance_decision,
        "iso_27005_risk_level": overall_iso_level,
        "residual_iso_risk_score_25": worst_res_score_25,
        "residual_iso_matrix_level": worst_res_matrix_level,
        "residual_iso_acceptance_color": worst_res_acc_color,
        "residual_iso_acceptance_decision": worst_res_acc_decision,
        "info_iso_risk_score_25": worst_info_score_25,
        "info_iso_max_likelihood_5": worst_info_like,
        "info_iso_max_consequence_5": worst_info_cons,
        "info_iso_matrix_level": overall_info_level,
        "info_iso_acceptance_color": worst_info_acc_color,
        "info_iso_acceptance_decision": worst_info_acc_decision,
        "info_exposure_score": None,
        "info_exposure_scale_5": max_info_scale_5,
        "info_exposure_level": info_exposure_level,
        "actionable_findings_count": actionable_count,
        "info_findings_count": info_count,
        "auto_patchable_count": auto_patchable_count,
        "risk_assessment_methodology": ISO_27005_2022_METHODOLOGY,
        "soa_entries": soa_entries,
        "scope_boundaries": list(SCOPE_BOUNDARIES),
        "future_roadmap": list(FUTURE_ROADMAP),
        "iso_matrix_summary": {
            "matrix_grid": matrix_grid,
            "residual_matrix_grid": residual_matrix_grid,
            "matrix_counts": matrix_counts,
            "acceptance_counts": acceptance_counts,
            "info_matrix_grid": info_matrix_grid,
            "info_matrix_counts": info_matrix_counts,
            "info_tier_counts": info_tier_counts,
        },
    }
    return enriched, summary