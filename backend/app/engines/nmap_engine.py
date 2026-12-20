import re
import subprocess
from urllib.parse import urlsplit
from xml.etree import ElementTree

from app.engines.base import EngineFinding, EngineResult, EngineStatus
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NMAP_MAX_XML_BYTES = 20_000_000
NMAP_TIMEOUT_SECONDS = 45
COMMON_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8000,8080,8443,8888,9000,27017"

INSECURE_PROTOCOLS: dict[int, tuple[str, str, str]] = {
    21: (
        "high",
        "Şifresiz FTP Protokolü Açık (Port 21)",
        "FTP trafiği kimlik bilgilerini ve verileri düz metin iletir; SFTP/FTPS kullanılmalı ve eski FTP sunucu sürümlerindeki bilinen zafiyetler yamalanmalıdır.",
    ),
    23: (
        "critical",
        "Eski ve Şifresiz Telnet Protokolü Açık (Port 23)",
        "Telnet oturum verisini şifresiz iletir ve kimlik bilgisi ele geçirme saldırılarına açıktır; devre dışı bırakılıp SSH kullanılmalıdır.",
    ),
    445: (
        "high",
        "Dışa Açık SMB Dosya Paylaşım Portu (Port 445)",
        "İnternete açık SMB servisi eski protokol sürümlerinde (SMBv1/v2) uzaktan kod yürütme ve bilgi sızıntısı zafiyetlerine yol açabilir.",
    ),
    3389: (
        "medium",
        "Dışa Açık Uzak Masaüstü Protokolü (RDP - Port 3389)",
        "RDP doğrudan internete açık bırakılmamalı; VPN ve NLA arkasında sınırlandırılıp güncel güvenlik yamaları uygulanmalıdır.",
    ),
}

LEGACY_VERSION_RULES: list[tuple[str, str, str, str]] = [
    (
        r"apache httpd\s+2\.4\.(?:[0-9]|[1-4][0-9]|50)\b",
        "high",
        "Eski Apache HTTP Server Sürümü Tespit Edildi",
        "Tespit edilen Apache 2.4.x sürümü yol geçişi (CVE-2021-41773 / CVE-2021-42013) ve HTTP kaçakçılığı açıklarına karşı risk taşır; güncel sürüme yükseltilmelidir.",
    ),
    (
        r"openssh\s+[1-7]\.",
        "medium",
        "Eski OpenSSH Sürümü Tespit Edildi",
        "OpenSSH 7.x ve altı sürümler güncel kriptografik sertleştirmelerden yoksundur ve bilinen kimlik doğrulama/protokol açıklarına açıktır; OpenSSH 9.x+ önerilir.",
    ),
    (
        r"nginx\s+1\.(?:[0-9]|1[0-9]|2[0-4])\.",
        "medium",
        "Güncel Olmayan Nginx Sürümü Tespit Edildi",
        "Eski Nginx sürümleri HTTP/2 Rapid Reset ve istek işleme açıkları içerebilir; güncel kararlı sürüme geçilmelidir.",
    ),
    (
        r"php/[457]\.",
        "high",
        "Yaşam Döngüsü Sona Ermiş (EOL) PHP Sürümü",
        "Destek süresi bitmiş PHP sürümleri güvenlik yaması almaz ve bilinen kod yürütme/enjekte açıklarına karşı savunmasızdır; PHP 8.2+ sürümüne yükseltilmelidir.",
    ),
]


def _failure(status: EngineStatus, message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="nmap",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"open_port": "info", "legacy_protocol": "high"},
    )


def _port_sort_key(item: dict[str, object]) -> int:
    port_val = item.get("port")
    if isinstance(port_val, int) and not isinstance(port_val, bool):
        return port_val
    return 0


def _finding_port_sort_key(finding: EngineFinding) -> tuple[int, str]:
    port_val = finding.evidence.get("port")
    port_num = port_val if isinstance(port_val, int) and not isinstance(port_val, bool) else 0
    return (port_num, finding.finding_id)


def _build_nmap_command(hostname: str, *, use_syn: bool) -> list[str]:
    scan_type = "-sS" if use_syn else "-sT"
    return [
        "nmap",
        scan_type,
        "-sV",
        "--version-intensity",
        "2",
        "-p",
        COMMON_PORTS,
        "-T4",
        "-Pn",
        "-n",
        "--max-retries",
        "1",
        "--host-timeout",
        "35s",
        "--script-timeout",
        "10s",
        "-oX",
        "-",
        hostname,
    ]


def _run_subprocess(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=NMAP_TIMEOUT_SECONDS,
        check=False,
    )


def run_nmap_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    hostname = urlsplit(canonical_target).hostname
    if not hostname:
        return _failure("failed", "Hedef adresi geçerli bir alan adı içermiyor.")

    scan_profile = "Hızlı Servis & Sürüm Analizi (-p seçili portlar -sS -sV -T4)"
    try:
        result = _run_subprocess(_build_nmap_command(hostname, use_syn=True))
        stderr_lower = (result.stderr or "").lower()
        if result.returncode != 0 and (
            "requires root" in stderr_lower
            or "privileged" in stderr_lower
            or "operation not permitted" in stderr_lower
        ):
            scan_profile = "Hızlı Servis & Sürüm Analizi (-p seçili portlar -sT -sV -T4)"
            result = _run_subprocess(_build_nmap_command(hostname, use_syn=False))
    except subprocess.TimeoutExpired:
        return _failure(
            "timed_out",
            f"Nmap {NMAP_TIMEOUT_SECONDS} saniye içinde tamamlanamadı; sonraki motora geçildi.",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _failure("failed", f"Nmap çalıştırılamadı: {str(exc)[:300]}")

    output = result.stdout or ""
    if result.returncode != 0:
        return _failure(
            "failed",
            "Nmap komutu başarısız oldu.",
            exit_code=result.returncode,
            error=(result.stderr or "").strip()[:500],
        )
    if len(output) > NMAP_MAX_XML_BYTES:
        return _failure(
            "failed",
            "Nmap XML çıktısı boyut sınırını aştı.",
            output_bytes=len(output),
        )

    try:
        root = ElementTree.fromstring(output)
    except ElementTree.ParseError:
        return _failure("failed", "Nmap XML çıktısı okunamadı.")

    host = root.find("./host")
    if host is None:
        return _failure("failed", "Nmap çıktısında hedef host sonucu bulunamadı.")

    status_node = host.find("status")
    host_status = (
        status_node.attrib.get("state", "unknown")
        if status_node is not None
        else "unknown"
    )
    findings: list[EngineFinding] = []
    open_ports: list[dict[str, object]] = []

    for port_node in host.findall("./ports/port"):
        state_node = port_node.find("state")
        if state_node is None or state_node.attrib.get("state") != "open":
            continue
        try:
            port_number = int(port_node.attrib["portid"])
        except (KeyError, ValueError):
            return _failure("failed", "Nmap çıktısında geçersiz port numarası bulundu.")

        protocol = port_node.attrib.get("protocol", "tcp")
        service_node = port_node.find("service")
        service_was_probed = (
            service_node is not None
            and service_node.attrib.get("method") == "probed"
        )
        service_name = (
            service_node.attrib.get("name", "")[:100]
            if service_node is not None
            else ""
        )
        product = (
            service_node.attrib.get("product", "")[:150]
            if service_node is not None
            else ""
        )
        version = (
            service_node.attrib.get("version", "")[:100]
            if service_node is not None
            else ""
        )
        extrainfo = (
            service_node.attrib.get("extrainfo", "")[:150]
            if service_node is not None
            else ""
        )

        if port_number in INSECURE_PROTOCOLS:
            sev, proto_title, proto_desc = INSECURE_PROTOCOLS[port_number]
            findings.append(
                EngineFinding(
                    finding_id=f"nmap-legacy-proto-{port_number}",
                    title=proto_title,
                    severity=sev,  # type: ignore[arg-type]
                    description=proto_desc,
                    confidence="High",
                    evidence={
                        "port": port_number,
                        "protocol": protocol,
                        "service": service_name or None,
                    },
                )
            )

        banner_text = f"{product} {version} {extrainfo}".strip().lower()
        if banner_text:
            for pattern, sev, ver_title, ver_desc in LEGACY_VERSION_RULES:
                if re.search(pattern, banner_text):
                    findings.append(
                        EngineFinding(
                            finding_id=f"nmap-legacy-ver-{port_number}",
                            title=f"{ver_title} ({product} {version})".strip(),
                            severity=sev,  # type: ignore[arg-type]
                            description=ver_desc,
                            confidence="Medium",
                            evidence={
                                "port": port_number,
                                "product": product,
                                "version": version,
                                "extrainfo": extrainfo or None,
                            },
                        )
                    )

        port_summary: dict[str, object] = {
            "port": port_number,
            "protocol": protocol,
            "state": "open",
            "service": service_name or None,
            "product": product or None,
            "version": version or None,
            "extrainfo": extrainfo or None,
            "service_detection": "probed" if service_was_probed else "unconfirmed",
        }
        open_ports.append(port_summary)

        detected_service = " ".join(
            value for value in (service_name, product, version, extrainfo) if value
        )
        findings.append(
            EngineFinding(
                finding_id=f"{protocol}-{port_number}",
                title=f"Açık {protocol.upper()} portu: {port_number}",
                severity="info",
                description=(
                    f"Nmap hedef sunucuda açık {protocol.upper()} portu ({port_number}) tespit etti."
                    + (f" Servis/sürüm bilgisi: {detected_service}." if detected_service else "")
                ),
                confidence="High" if service_was_probed else "Low",
                evidence={
                    "port": port_number,
                    "protocol": protocol,
                    "state": "open",
                    "service": service_name or None,
                    "product": product or None,
                    "version": version or None,
                    "extrainfo": extrainfo or None,
                    "service_detection": "probed" if service_was_probed else "unconfirmed",
                },
            )
        )

    open_ports.sort(key=_port_sort_key)
    findings.sort(key=_finding_port_sort_key)

    return EngineResult(
        tool_name="nmap",
        status="completed",
        findings=findings,
        raw_summary={
            "message": (
                f"Nmap ({scan_profile}) taramasını tamamladı, {len(open_ports)} açık port "
                f"ve servis/sürüm bilgisi topladı."
                if host_status == "up"
                else "Nmap hedef sunucunun erişilebilir olduğunu doğrulayamadı."
            ),
            "target": canonical_target,
            "profile": scan_profile,
            "host_status": host_status,
            "ports": open_ports,
            "raw_xml": output[:50_000],
        },
        severity_hints={"open_port": "info", "legacy_protocol": "high"},
    )