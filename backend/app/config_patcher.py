from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections.abc import Sequence
from typing import Any, Literal

ConfigType = Literal["caddyfile", "nginx", "htaccess", "vercel"]

MAX_CONFIG_BYTES = 128 * 1024  # 128 KB güvenlik limiti

# BİLİNÇLİ KAPSAM SINIRI (ISO/IEC 27002:2022 A.8.8, A.8.9, A.8.19, A.8.32):
# Yalnızca canlı uygulamayı bozmayan, tek satır ekle/çıkar ile uygulanabilen 7 güvenli başlık kuralı.
# CSP, COEP/COOP/CORP, Cache-Control, TLS şifre takımları ve uygulama kaynak kodu kapsam dışıdır.
SAFE_PATCH_RULES: dict[str, dict[str, str]] = {
    "hide-server-banner": {
        "id": "hide-server-banner",
        "title": "Sunucu Sürüm / İmza Başlığını Kaldır (-Server / -X-Powered-By)",
        "iso_control": "ISO 27002 A.8.9 / A.8.12",
        "header_name": "Server",
        "header_value": "",
        "description": "Tek satırla sunucu yazılım/sürüm ifşasını gizler; uygulama davranışını etkilemez.",
    },
    "xcto-header": {
        "id": "xcto-header",
        "title": "X-Content-Type-Options: nosniff Ekle",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "X-Content-Type-Options",
        "header_value": "nosniff",
        "description": "Tek satır eklemeyle MIME türü tahmin (content sniffing) saldırılarını önler.",
    },
    "xfo-header": {
        "id": "xfo-header",
        "title": "X-Frame-Options: DENY Ekle",
        "iso_control": "ISO 27002 A.8.9 / A.8.26",
        "header_name": "X-Frame-Options",
        "header_value": "DENY",
        "description": "Tek satır eklemeyle sayfanın başka sitelerde iframe içine alınmasını engeller.",
    },
    "referrer-policy": {
        "id": "referrer-policy",
        "title": "Referrer-Policy Ekle",
        "iso_control": "ISO 27002 A.8.9 / A.8.12",
        "header_name": "Referrer-Policy",
        "header_value": "strict-origin-when-cross-origin",
        "description": "Tek satır eklemeyle dış bağlantılara giden hassas yol bilgisini sınırlar.",
    },
    "permissions-policy": {
        "id": "permissions-policy",
        "title": "Permissions-Policy Ekle",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "Permissions-Policy",
        "header_value": "geolocation=(), microphone=(), camera=()",
        "description": "Tek satır eklemeyle kullanılmayan tarayıcı donanım izinlerini kısıtlar.",
    },
    "hsts-header": {
        "id": "hsts-header",
        "title": "Strict-Transport-Security (HSTS) Ekle",
        "iso_control": "ISO 27002 A.8.24 / A.8.9",
        "header_name": "Strict-Transport-Security",
        "header_value": "max-age=31536000; includeSubDomains",
        "description": "Tek satır eklemeyle tarayıcıları HTTPS üzerinden bağlanmaya zorlar.",
    },
    "x-permitted-cdp": {
        "id": "x-permitted-cdp",
        "title": "X-Permitted-Cross-Domain-Policies: none Ekle",
        "iso_control": "ISO 27002 A.8.9",
        "header_name": "X-Permitted-Cross-Domain-Policies",
        "header_value": "none",
        "description": "Tek satır eklemeyle çapraz alan adı politika dosyası erişimini kapatır.",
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
            "Desteklenmeyen dosya türü. Yalnızca Caddyfile, nginx.conf, .htaccess ve vercel.json desteklenir."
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
    """Yalnızca raporda yakalanan ve basit 1-satır kapsamına giren kuralları önerir."""
    seen: list[str] = []
    findings = report_results.get("findings")
    if isinstance(findings, list):
        for f in findings:
            if not isinstance(f, dict):
                continue
            rule_id = f.get("patch_rule_id")
            if isinstance(rule_id, str) and rule_id in SAFE_PATCH_RULES and rule_id not in seen:
                seen.append(rule_id)

    headers = report_results.get("security_headers")
    header_to_rule = {
        "strict-transport-security": "hsts-header",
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
    directives: list[tuple[str, str]] = []
    joined_lower = "\n".join(lines).lower()

    for rid in rule_ids:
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
            lines = lines + ["", "# BERSEZ Basit 1-Satir Guvenlik Yamasi"] + block

    for rid, _ in directives:
        if rid not in applied:
            applied.append(rid)

    return "\n".join(lines) + "\n", applied


def _patch_nginx(content: str, rule_ids: Sequence[str]) -> tuple[str, list[str]]:
    lines = content.splitlines()
    applied: list[str] = []
    joined_lower = "\n".join(lines).lower()
    directives: list[tuple[str, str]] = []

    for rid in rule_ids:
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

    insert_lines = [f"{indent}# BERSEZ Basit 1-Satir Guvenlik Yamasi"] + [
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
    joined_lower = "\n".join(lines).lower()
    directives: list[tuple[str, str]] = []

    for rid in rule_ids:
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
        "# BERSEZ Basit 1-Satir Guvenlik Yamasi",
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
            if "x-powered-by" not in existing_by_key:
                kv_list.append({"key": "X-Powered-By", "value": ""})
                applied.append(rid)
            continue

        h_name = rule["header_name"]
        h_val = rule["header_value"]
        key_low = h_name.lower()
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
                f"'{key}' kuralı basit 1-satır güvenli yama sınırı dışındadır (ISO 27002 A.8.32)."
            )
        if key not in valid_rules:
            valid_rules.append(key)

    if not valid_rules:
        raise ConfigPatchError("Uygulanacak en az bir basit güvenli yama kuralı seçmelisiniz.")

    if config_type == "caddyfile":
        return _patch_caddyfile(clean_content, valid_rules)
    if config_type == "nginx":
        return _patch_nginx(clean_content, valid_rules)
    if config_type == "htaccess":
        return _patch_htaccess(clean_content, valid_rules)
    if config_type == "vercel":
        return _patch_vercel(clean_content, valid_rules)
    raise ConfigPatchError(f"Desteklenmeyen yapılandırma türü: {config_type}")