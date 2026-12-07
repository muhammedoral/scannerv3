import re
import subprocess
from urllib.parse import urlsplit
from xml.etree import ElementTree

from app.engines.base import EngineFinding, EngineResult, EngineStatus
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NMAP_MAX_XML_BYTES = 20_000_000
NMAP_TIMEOUT_SECONDS = 120

INSECURE_PROTOCOLS: dict[int, tuple[str, str, str]] = {
    21: (
        "high",
        "Şifresiz FTP Protokolü Açık (Port 21)",
        "FTP trafiği kimlik bilgilerini ve verileri düz metin (cleartext) iletir; SFTP/FTPS kullanılmalıdır.",
    ),
    23: (
        "critical",
        "Eski ve Şifresiz Telnet Protokolü Açık (Port 23)",
        "Telnet tüm oturum verisini şifresiz iletir ve kimlik bilgisi dinleme saldırılarına açıktır; SSH ile değiştirilmelidir.",
    ),
    445: (
        "high",
        "Dışa Açık SMB Dosya Paylaşım Portu (Port 445)",
        "İnternete açık SMB servisi eski protokol sürümlerinde (SMBv1/v2) uzaktan kod yürütme ve bilgi sızıntısı riski taşır.",
    ),
    3389: (
        "medium",
        "Dışa Açık Uzak Masaüstü Protokolü (RDP - Port 3389)",
        "RDP servisi doğrudan internete açık bırakılmamalı, VPN ve NLA arkasında sınırlandırılmalıdır.",
    ),
}

LEGACY_VERSION_RULES: list[tuple[str, str, str, str]] = [
    (
        r"apache httpd\s+2\.4\.(?:[0-9]|[1-4][0-9]|50)\b",
        "high",
        "Eski Apache HTTP Server Sürümü Tespit Edildi",
        "Tespit edilen Apache 2.4.x sürümü bilinen yol geçişi (CVE-2021-41773 / CVE-2021-42013) ve HTTP kaçakçılığı zafiyetlerine açık olabilir.",
    ),
    (
        r"openssh\s+[1-7]\.",
        "medium",
        "Eski OpenSSH Sürümü Tespit Edildi",
        "OpenSSH 7.x ve altı sürümler güncel kriptografik sertleştirmelerden yoksundur; OpenSSH 9.x+ sürümüne yükseltilmelidir.",
    ),
    (
        r"nginx\s+1\.(?:[0-9]|1[0-9]|2[0-4])\.",
        "medium",
        "Güncel Olmayan Nginx Sürümü Tespit Edildi",
        "Eski Nginx sürümleri HTTP/2 Rapid Reset ve bellek yönetimi zafiyetleri içerebilir.",
    ),
    (
        r"php/[457]\.",
        "high",
        "Yaşam Döngüsü Sona Ermiş (EOL) PHP Sürümü",
        "Destek süresi bitmiş PHP sürümleri güvenlik yaması almamaktadır; PHP 8.2+ sürümüne geçilmelidir.",
    ),
]


def _failure(status: EngineStatus, message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="nmap",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"open_port": "info", "legacy_protocol": "high"},
    )


def _build_nmap_command(hostname: str, *, aggressive: bool) -> list[str]:
    scripts = "default,ssl-enum-ciphers,ssh2-enum-algos,http-server-header"
    profile_args = (
        ["-p-", "-sV", "-O", "--script", scripts, "-T4"]
        if aggressive
        else ["-p-", "-sT", "-sV", "--script", scripts, "-T4"]
    )
    return [
        "nmap",
        *profile_args,
        "-Pn",
        "-n",
        "--max-retries",
        "1",
        "--host-timeout",
        "90s",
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

    scan_profile = "-p- -sV -O + protokol/sürüm betikleri (-T4)"
    try:
        result = _run_subprocess(_build_nmap_command(hostname, aggressive=True))
        stderr_lower = (result.stderr or "").lower()
        if result.returncode != 0 and (
            "requires root" in stderr_lower
            or "privileged" in stderr_lower
            or "operation not permitted" in stderr_lower
        ):
            scan_profile = "-p- -sT -sV + protokol/sürüm betikleri (-T4)"
            result = _run_subprocess(_build_nmap_command(hostname, aggressive=False))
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
    os_matches: list[dict[str, str]] = []

    for osmatch in host.findall("./os/osmatch")[:3]:
        os_name = osmatch.attrib.get("name", "").strip()[:200]
        os_accuracy = osmatch.attrib.get("accuracy", "").strip()[:10]
        if not os_name:
            continue
        os_matches.append({"name": os_name, "accuracy": os_accuracy})
        findings.append(
            EngineFinding(
                finding_id=f"nmap-os-{len(os_matches)}",
                title=f"OS Detection: {os_name}",
                severity="info",
                description=(
                    f"Nmap işletim sistemi tespiti hedef sunucunun '{os_name}' "
                    f"(doğruluk: %{os_accuracy}) olabileceğini belirledi."
                ),
                confidence="Medium",
                evidence={"os_name": os_name, "os_accuracy": os_accuracy},
            )
        )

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

        banner_text = f"{product} {version}".strip().lower()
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
            "service_detection": "probed" if service_was_probed else "unconfirmed",
        }
        script_observations: list[dict[str, str]] = []
        script_findings: list[EngineFinding] = []
        for script_node in port_node.findall("./script"):
            script_id = script_node.attrib.get("id", "").strip()[:100]
            script_output = " ".join(
                script_node.attrib.get("output", "").split()
            )[:1_200]
            if not script_id or not script_output:
                continue
            script_observations.append({"id": script_id, "output": script_output})

            script_sev: str = "info"
            if script_id == "ssl-enum-ciphers" and any(
                weak in script_output for weak in ("TLSv1.0", "TLSv1.1", "SSLv3", "RC4", "3DES")
            ):
                script_sev = "high"

            script_findings.append(
                EngineFinding(
                    finding_id=f"nmap-script-{protocol}-{port_number}-{script_id}",
                    title=(
                        f"Eski TLS/Şifreleme Protokolü Tespit Edildi (port {port_number})"
                        if script_sev == "high"
                        else f"Nmap script: {script_id} (port {port_number})"
                    ),
                    severity=script_sev,  # type: ignore[arg-type]
                    description=(
                        "Sunucu kullanımdan kalkmış TLS 1.0/1.1 veya zayıf şifreleme paketlerini destekliyor; yalnızca TLS 1.2 ve TLS 1.3 açık bırakılmalıdır."
                        if script_sev == "high"
                        else f"Nmap {script_id} betiği hedef servis hakkında teknik veri topladı."
                    ),
                    confidence="High" if script_sev == "high" else "Medium",
                    evidence={
                        "port": port_number,
                        "protocol": protocol,
                        "script_id": script_id,
                        "script_output": script_output,
                    },
                )
            )

        if script_observations:
            port_summary["scripts"] = script_observations
        open_ports.append(port_summary)
        detected_service = " ".join(
            value for value in (service_name, product, version) if value
        )
        findings.append(
            EngineFinding(
                finding_id=f"{protocol}-{port_number}",
                title=f"Open {protocol.upper()} port {port_number}",
                severity="info",
                description=(
                    f"Nmap hedef sunucuda açık {protocol.upper()} portu ({port_number}) tespit etti."
                    + (f" Servis bilgisi: {detected_service}." if detected_service else "")
                ),
                confidence="High" if service_was_probed else "Low",
                evidence={
                    "port": port_number,
                    "protocol": protocol,
                    "state": "open",
                    "service": service_name or None,
                    "product": product or None,
                    "version": version or None,
                    "service_detection": "probed" if service_was_probed else "unconfirmed",
                },
            )
        )
        findings.extend(script_findings)

    return EngineResult(
        tool_name="nmap",
        status="completed",
        findings=findings,
        raw_summary={
            "message": (
                f"Nmap ({scan_profile}) taramasını tamamladı, {len(open_ports)} açık port "
                f"ve protokol/sürüm kontrolü gerçekleştirdi."
                if host_status == "up"
                else "Nmap hedef sunucunun erişilebilir olduğunu doğrulayamadı."
            ),
            "target": canonical_target,
            "profile": scan_profile,
            "host_status": host_status,
            "os_matches": os_matches,
            "ports": open_ports,
            "raw_xml": output[:50_000],
        },
        severity_hints={"open_port": "info", "legacy_protocol": "high"},
    )