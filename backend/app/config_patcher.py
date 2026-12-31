from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any, Literal

ConfigType = Literal["caddyfile", "nginx", "htaccess", "vercel"]

MAX_CONFIG_BYTES = 128 * 1024  # 128 KB güvenlik limiti

SAFE_PATCH_RULES: dict[str, dict[str, str]] = {
    "csp-hardening": {
        "id": "csp-hardening",
        "title": "Content-Security-Policy (CSP) Sıkılaştırma (unsafe-inline Kaldırma)",
        "iso_control": "ISO 27002 A.8.9 / A.8.26",
        "header_name": "Content-Security-Policy",
        "header_value": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data: blob:; font-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        ),
        "description": "CSP başlığındaki unsafe-inline direktifini kaldırarak XSS riskini azaltır.",
    },
    "hsts-header": {
        "id": "hsts-header",
        "title": "Strict-Transport-Security (HSTS) Ekleme",
        "iso_control": "ISO 27002 A.8.24 / A.8.9",
        "header_name": "Strict-Transport-Security",
        "header_value": "max-age=31536000; includeSubDomains",
        "description": "Tarayıcıları her zaman şifreli HTTPS bağlantısı kullanmaya zorlar.",
    },
    "xcto-header": {
        "id": "xcto-header",
        "title": "X-Content-Type-Options: nosniff Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "X-Content-Type-Options",
        "header_value": "nosniff",
        "description": "MIME türü tahmin (content sniffing) saldırılarını önler.",
    },
    "xfo-header": {
        "id": "xfo-header",
        "title": "X-Frame-Options: DENY Ekleme",
        "iso_control": "ISO 27002 A.8.9 / A.8.26",
        "header_name": "X-Frame-Options",
        "header_value": "DENY",
        "description": "Sayfanın başka sitelerde iframe içine alınmasını (Clickjacking) engeller.",
    },
    "referrer-policy": {
        "id": "referrer-policy",
        "title": "Referrer-Policy Ekleme",
        "iso_control": "ISO 27002 A.8.9 / A.8.12",
        "header_name": "Referrer-Policy",
        "header_value": "strict-origin-when-cross-origin",
        "description": "Dış bağlantılara giden hassas URL/yol bilgisini sınırlar.",
    },
    "permissions-policy": {
        "id": "permissions-policy",
        "title": "Permissions-Policy Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "Permissions-Policy",
        "header_value": "geolocation=(), microphone=(), camera=()",
        "description": "Kamera, mikrofon ve konum gibi tarayıcı API'lerini kısıtlar.",
    },
    "coep-header": {
        "id": "coep-header",
        "title": "Cross-Origin-Embedder-Policy (COEP) Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "Cross-Origin-Embedder-Policy",
        "header_value": "require-corp",
        "description": "Çapraz köken kaynak izolasyonu sağlar.",
    },
    "coop-header": {
        "id": "coop-header",
        "title": "Cross-Origin-Opener-Policy (COOP) Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "Cross-Origin-Opener-Policy",
        "header_value": "same-origin",
        "description": "Pencere bağlamını çapraz köken saldırılara karşı izole eder.",
    },
    "corp-header": {
        "id": "corp-header",
        "title": "Cross-Origin-Resource-Policy (CORP) Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "Cross-Origin-Resource-Policy",
        "header_value": "same-origin",
        "description": "Uygulama kaynaklarının yetkisiz sitelerce yüklenmesini engeller.",
    },
    "x-permitted-cdp": {
        "id": "x-permitted-cdp",
        "title": "X-Permitted-Cross-Domain-Policies: none Ekleme",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "X-Permitted-Cross-Domain-Policies",
        "header_value": "none",
        "description": "Çapraz alan adı politika dosyası erişimini kapatır.",
    },
    "hide-server-banner": {
        "id": "hide-server-banner",
        "title": "Sunucu Sürüm / İmza Başlıklarını Gizleme (-Server / -X-Powered-By)",
        "iso_control": "ISO 27002 A.8.9 / A.8.12",
        "header_name": "Server",
        "header_value": "",
        "description": "HTTP yanıtlarından sunucu yazılım ve sürüm ifşasını kaldırır.",
    },
    "cache-control-hardening": {
        "id": "cache-control-hardening",
        "title": "Cache-Control Sıkılaştırma (no-store)",
        "iso_control": "ISO 27002 A.8.9 / A.8.12",
        "header_name": "Cache-Control",
        "header_value": "no-store, max-age=0",
        "description": "Hassas yanıtların tarayıcı veya vekil sunucularda önbelleğe alınmasını önler.",
    },
}


class ConfigPatchError(ValueError):
    pass


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def detect_config_type(filename: str, explicit_type: str | None = None) -> ConfigType:
    if explicit_type:
        low = explicit_type.strip().lower()
        if low in {"caddyfile", "nginx", "htaccess", "vercel"}:
            return low  # type: ignore[return-value]
        raise ConfigPatchError(
            "Desteklenmeyen yapılandırma türü. Yalnızca Caddyfile, nginx.conf, .htaccess ve vercel.json desteklenir."
        )

    name = (filename or "").strip().lower()
    if "caddy" in name:
        return "caddyfile"
    if name.endswith(".conf") or "nginx" in name:
        return "nginx"
    if "htaccess" in name:
        return "htaccess"
    if name.endswith("vercel.json") or name.endswith(".json"):
        return "vercel"
    raise ConfigPatchError(
        "Dosya türü algılanamadı. Lütfen Caddyfile, nginx.conf, .htaccess veya vercel.json seçin."
    )


def validate_config_content(content: str, config_type: ConfigType) -> str:
    if not isinstance(content, str) or not content.strip():
        raise ConfigPatchError("Yüklenen yapılandırma dosyası boş olamaz.")
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise ConfigPatchError("Yapılandırma dosyası 128 KB güvenlik sınırını aşıyor.")
    if "\x00" in content:
        raise ConfigPatchError("İkili (binary) dosya yüklenemez; yalnızca düz metin yapılandırma dosyaları kabul edilir.")
    normalized = content.replace("\r\n", "\n")
    if config_type == "vercel":
        try:
            parsed = json.loads(normalized)
        except json.JSONDecodeError as exc:
            raise ConfigPatchError(f"vercel.json geçerli bir JSON değil: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ConfigPatchError("vercel.json kök nesnesi bir JSON objesi olmalıdır.")
    return normalized


def build_unified_diff(
    before: str,
    after: str,
    *,
    from_label: str,
    to_label: str,
) -> str:
    lines = list(
        difflib.unified_diff(
            before.splitlines(),
            after.splitlines(),
            fromfile=from_label,
            tofile=to_label,
            lineterm="",
            n=2,
        )
    )
    return "\n".join(lines)


def recommended_rules_from_report(report_results: dict[str, Any]) -> list[dict[str, str]]:
    """Tarama raporundaki otomatik yamalanabilir bulgulardan uygulanabilir kuralları çıkarır."""
    seen: list[str] = []
    findings = report_results.get("findings")
    if isinstance(findings, list):
        for f in findings:
            if not isinstance(f, dict):
                continue
            rule_id = f.get("patch_rule_id")
            if isinstance(rule_id, str) and rule_id in SAFE_PATCH_RULES and rule_id not in seen:
                seen.append(rule_id)

    # Pasif başlık taramasında eksik kalan temel başlıkları da öner
    headers = report_results.get("security_headers")
    header_to_rule = {
        "strict-transport-security": "hsts-header",
        "content-security-policy": "csp-hardening",
        "x-content-type-options": "xcto-header",
        "x-frame-options": "xfo-header",
        "referrer-policy": "referrer-policy",
        "permissions-policy": "permissions-policy",
    }
    if isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and h.get("present") is False:
                rid = header_to_rule.get(str(h.get("name", "")).strip().lower())
                if rid and rid not in seen:
                    seen.append(rid)

    return [dict(SAFE_PATCH_RULES[rid]) for rid in seen]


def _patch_caddyfile(content: str, rule_ids: Sequence[str]) -> tuple[str, list[str]]:
    lines = content.splitlines()
    applied: list[str] = []

    # 1. Mevcut CSP satırında 'unsafe-inline' varsa yerinde sıkılaştır
    if "csp-hardening" in rule_ids:
        csp_updated = False
        new_lines: list[str] = []
        for line in lines:
            if re.search(r"content-security-policy", line, re.IGNORECASE):
                updated_line = re.sub(r"\s*'unsafe-inline'", "", line, flags=re.IGNORECASE)
                updated_line = re.sub(r"\s*'unsafe-eval'", "", updated_line, flags=re.IGNORECASE)
                if updated_line != line:
                    csp_updated = True
                new_lines.append(updated_line)
            else:
                new_lines.append(line)
        lines = new_lines
        if csp_updated:
            applied.append("csp-hardening")

    # 2. Eklenecek / güncellenecek başlık direktiflerini hazırla
    directives: list[tuple[str, str]] = []
    joined_lower = "\n".join(lines).lower()
    for rid in rule_ids:
        if rid in applied:
            continue
        rule = SAFE_PATCH_RULES[rid]
        if rid == "hide-server-banner":
            if "-server" not in joined_lower:
                directives.append((rid, "-Server"))
            if "-x-powered-by" not in joined_lower:
                directives.append((rid, "-X-Powered-By"))
            if "-via" not in joined_lower:
                directives.append((rid, "-Via"))
            continue

        h_name = rule["header_name"]
        h_val = rule["header_value"]
        if h_name.lower() not in joined_lower:
            directives.append((rid, f'{h_name} "{h_val}"'))

    if not directives:
        return "\n".join(lines) + ("\n" if content.endswith("\n") else ""), applied

    # Mevcut `header {` bloğu varsa içine ekle
    header_block_idx = None
    header_indent = "\t"
    for idx, line in enumerate(lines):
        m = re.match(r"^(\s*)header(?:\s+\S+)?\s*\{\s*$", line)
        if m:
            header_block_idx = idx
            header_indent = m.group(1) + "\t"
            break

    if header_block_idx is not None:
        insert_lines = [f"{header_indent}{d}" for _, d in directives]
        lines = lines[: header_block_idx + 1] + insert_lines + lines[header_block_idx + 1 :]
    else:
        # İlk site bloğunun içine `header { ... }` aç; yoksa sona ekle
        site_open_idx = None
        site_indent = "\t"
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and stripped.endswith("{"):
                site_open_idx = idx
                leading = re.match(r"^(\s*)", line)
                site_indent = (leading.group(1) if leading else "") + "\t"
                break

        block = [f"{site_indent}header {{"] + [
            f"{site_indent}\t{d}" for _, d in directives
        ] + [f"{site_indent}}}"]

        if site_open_idx is not None:
            lines = lines[: site_open_idx + 1] + block + lines[site_open_idx + 1 :]
        else:
            lines = lines + ["", "# BERSEZ Güvenli Yapılandırma Yaması"] + block

    for rid, _ in directives:
        if rid not in applied:
            applied.append(rid)

    return "\n".join(lines) + "\n", applied


def _patch_nginx(content: str, rule_ids: Sequence[str]) -> tuple[str, list[str]]:
    lines = content.splitlines()
    applied: list[str] = []

    if "csp-hardening" in rule_ids:
        csp_updated = False
        new_lines: list[str] = []
        for line in lines:
            if re.search(r"content-security-policy", line, re.IGNORECASE):
                updated_line = re.sub(r"\s*'unsafe-inline'", "", line, flags=re.IGNORECASE)
                updated_line = re.sub(r"\s*'unsafe-eval'", "", updated_line, flags=re.IGNORECASE)
                if updated_line != line:
                    csp_updated = True
                new_lines.append(updated_line)
            else:
                new_lines.append(line)
        lines = new_lines
        if csp_updated:
            applied.append("csp-hardening")

    joined_lower = "\n".join(lines).lower()
    directives: list[tuple[str, str]] = []
    for rid in rule_ids:
        if rid in applied:
            continue
        rule = SAFE_PATCH_RULES[rid]
        if rid == "hide-server-banner":
            if "server_tokens off;" not in joined_lower:
                directives.append((rid, "server_tokens off;"))
            continue
        h_name = rule["header_name"]
        h_val = rule["header_value"]
        if h_name.lower() not in joined_lower:
            directives.append((rid, f'add_header {h_name} "{h_val}" always;'))

    if not directives:
        return "\n".join(lines) + ("\n" if content.endswith("\n") else ""), applied

    server_idx = None
    indent = "    "
    for idx, line in enumerate(lines):
        m = re.match(r"^(\s*)server\s*\{\s*$", line)
        if m:
            server_idx = idx
            indent = m.group(1) + "    "
            break

    insert_lines = [f"{indent}# BERSEZ Güvenli Yapılandırma Yaması"] + [
        f"{indent}{d}" for _, d in directives
    ]
    if server_idx is not None:
        lines = lines[: server_idx + 1] + insert_lines + lines[server_idx + 1 :]
    else:
        lines = lines + [""] + insert_lines

    for rid, _ in directives:
        if rid not in applied:
            applied.append(rid)

    return "\n".join(lines) + "\n", applied


def _patch_htaccess(content: str, rule_ids: Sequence[str]) -> tuple[str, list[str]]:
    lines = content.splitlines()
    applied: list[str] = []

    if "csp-hardening" in rule_ids:
        csp_updated = False
        new_lines: list[str] = []
        for line in lines:
            if re.search(r"content-security-policy", line, re.IGNORECASE):
                updated_line = re.sub(r"\s*'unsafe-inline'", "", line, flags=re.IGNORECASE)
                if updated_line != line:
                    csp_updated = True
                new_lines.append(updated_line)
            else:
                new_lines.append(line)
        lines = new_lines
        if csp_updated:
            applied.append("csp-hardening")

    joined_lower = "\n".join(lines).lower()
    directives: list[tuple[str, str]] = []
    for rid in rule_ids:
        if rid in applied:
            continue
        rule = SAFE_PATCH_RULES[rid]
        if rid == "hide-server-banner":
            if "header always unset x-powered-by" not in joined_lower:
                directives.append((rid, "Header always unset X-Powered-By"))
            if "header always unset server" not in joined_lower:
                directives.append((rid, "Header always unset Server"))
            continue
        h_name = rule["header_name"]
        h_val = rule["header_value"]
        if h_name.lower() not in joined_lower:
            directives.append((rid, f'Header always set {h_name} "{h_val}"'))

    if not directives:
        return "\n".join(lines) + ("\n" if content.endswith("\n") else ""), applied

    block = [
        "",
        "# BERSEZ Güvenli Yapılandırma Yaması",
        "<IfModule mod_headers.c>",
        *[f"    {d}" for _, d in directives],
        "</IfModule>",
    ]
    lines = lines + block
    for rid, _ in directives:
        if rid not in applied:
            applied.append(rid)

    return "\n".join(lines) + "\n", applied


def _patch_vercel(content: str, rule_ids: Sequence[str]) -> tuple[str, list[str]]:
    data = json.loads(content)
    headers_list = data.get("headers")
    if not isinstance(headers_list, list):
        headers_list = []
        data["headers"] = headers_list

    target_block = None
    for entry in headers_list:
        if isinstance(entry, dict) and entry.get("source") in {"/(.*)", "/(.*)?"}:
            target_block = entry
            break
    if target_block is None:
        target_block = {"source": "/(.*)", "headers": []}
        headers_list.append(target_block)

    kv_list = target_block.get("headers")
    if not isinstance(kv_list, list):
        kv_list = []
        target_block["headers"] = kv_list

    existing_by_key = {
        str(item.get("key", "")).lower(): item
        for item in kv_list
        if isinstance(item, dict) and isinstance(item.get("key"), str)
    }

    applied: list[str] = []
    for rid in rule_ids:
        rule = SAFE_PATCH_RULES[rid]
        if rid == "hide-server-banner":
            # vercel.json X-Powered-By gizleme destekler
            if "x-powered-by" not in existing_by_key:
                kv_list.append({"key": "X-Powered-By", "value": ""})
                applied.append(rid)
            continue

        h_name = rule["header_name"]
        h_val = rule["header_value"]
        key_low = h_name.lower()
        if rid == "csp-hardening" and key_low in existing_by_key:
            cur_val = str(existing_by_key[key_low].get("value", ""))
            cleaned = re.sub(r"\s*'unsafe-inline'", "", cur_val, flags=re.IGNORECASE)
            if cleaned != cur_val:
                existing_by_key[key_low]["value"] = cleaned
                applied.append(rid)
            continue

        if key_low not in existing_by_key:
            kv_list.append({"key": h_name, "value": h_val})
            existing_by_key[key_low] = kv_list[-1]
            applied.append(rid)

    return json.dumps(data, ensure_ascii=False, indent=2) + "\n", applied


def apply_safe_config_patch(
    content: str,
    config_type: ConfigType,
    rule_ids: Sequence[str],
) -> tuple[str, list[str]]:
    clean_content = validate_config_content(content, config_type)
    valid_rules: list[str] = []
    for rid in rule_ids:
        key = rid.strip()
        if key not in SAFE_PATCH_RULES:
            raise ConfigPatchError(
                f"'{key}' kuralı güvenli otomatik yama kapsamında değil (ISO 27002 A.8.32 sınırı)."
            )
        if key not in valid_rules:
            valid_rules.append(key)

    if not valid_rules:
        raise ConfigPatchError("Uygulanacak en az bir güvenli yama kuralı seçmelisiniz.")

    if config_type == "caddyfile":
        return _patch_caddyfile(clean_content, valid_rules)
    if config_type == "nginx":
        return _patch_nginx(clean_content, valid_rules)
    if config_type == "htaccess":
        return _patch_htaccess(clean_content, valid_rules)
    if config_type == "vercel":
        return _patch_vercel(clean_content, valid_rules)
    raise ConfigPatchError(f"Desteklenmeyen yapılandırma türü: {config_type}")