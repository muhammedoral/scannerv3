import subprocess
from urllib.parse import urlsplit
from xml.etree import ElementTree

from app.engines.base import EngineFinding, EngineResult, EngineStatus
from app.target_policy import LAB_TARGET_URL, validate_allowed_target_url

NMAP_MAX_XML_BYTES = 20_000_000


def _failure(status: EngineStatus, message: str, **summary: object) -> EngineResult:
    return EngineResult(
        tool_name="nmap",
        status=status,
        raw_summary={"message": message, **summary},
        severity_hints={"open_port": "info"},
    )


def _build_nmap_command(hostname: str, *, aggressive: bool) -> list[str]:
    profile_args = ["-p-", "-A", "-T2"] if aggressive else ["-p-", "-sT", "-sV", "-sC", "-T2"]
    return [
        "nmap",
        *profile_args,
        "-Pn",
        "-n",
        "--max-retries",
        "1",
        "-oX",
        "-",
        hostname,
    ]


def _run_subprocess(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=None,
        check=False,
    )


def run_nmap_engine(target_url: str = LAB_TARGET_URL) -> EngineResult:
    canonical_target = validate_allowed_target_url(target_url)
    hostname = urlsplit(canonical_target).hostname
    if not hostname:
        return _failure("failed", "Hedef adresi geçerli bir alan adı içermiyor.")

    scan_profile = "-p- -A -T2"
    try:
        result = _run_subprocess(_build_nmap_command(hostname, aggressive=True))
        stderr_lower = (result.stderr or "").lower()
        if result.returncode != 0 and (
            "requires root" in stderr_lower
            or "privileged" in stderr_lower
            or "operation not permitted" in stderr_lower
        ):
            scan_profile = "-p- -sT -sV -sC -T2 (root yetkisi olmadan tüm portlar)"
            result = _run_subprocess(_build_nmap_command(hostname, aggressive=False))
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
                evidence={
                    "os_name": os_name,
                    "os_accuracy": os_accuracy,
                },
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
            script_findings.append(
                EngineFinding(
                    finding_id=f"nmap-script-{protocol}-{port_number}-{script_id}",
                    title=f"Nmap script: {script_id} (port {port_number})",
                    severity="info",
                    description=(
                        f"Nmap {script_id} betiği hedef servis hakkında teknik veri topladı."
                    ),
                    confidence="Medium",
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
                f"Nmap ({scan_profile}) 65.535 TCP portunun tamamını taradı "
                f"ve {len(open_ports)} açık port tespit etti."
                if host_status == "up"
                else "Nmap hedef sunucunun erişilebilir olduğunu doğrulayamadı."
            ),
            "target": canonical_target,
            "profile": scan_profile,
            "host_status": host_status,
            "os_matches": os_matches,
            "ports": open_ports,
        },
        severity_hints={"open_port": "info"},
    )