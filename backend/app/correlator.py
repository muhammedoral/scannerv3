import re
from collections import defaultdict
from urllib.parse import parse_qsl, urlsplit

from app.engines.base import EngineFinding, EngineResult, Severity, is_in_scope_url
from app.schemas import CorrelatedFinding

_WEAK_SEVERITIES: frozenset[Severity] = frozenset({"info", "low"})
_TYPE_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("xss", ("xss", "cross-site scripting", "reflected input")),
    ("sql-injection", ("sql injection", "sqli")),
    ("security-header", ("security header", "content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options")),
    ("cookie-security", ("cookie", "httponly", "samesite")),
    ("tls", ("tls", "ssl", "cipher", "certificate")),
    ("cve", ("cve-",)),
    ("exposed-path", ("directory", "path", "robots.txt", "backup", "admin")),
    ("open-port", ("open tcp port", "open udp port", "open port")),
)


def _normalized(value: str) -> str:
    return re.sub(r"\s+", " ", value.casefold()).strip()


def _finding_type(finding: EngineFinding) -> str:
    text = _normalized(" ".join((finding.title, finding.description)))
    text += " " + _normalized(" ".join(str(value) for value in finding.evidence.values() if value is not None))
    for finding_type, markers in _TYPE_MARKERS:
        if any(marker in text for marker in markers):
            return finding_type
    return re.sub(r"[^a-z0-9]+", "-", _normalized(finding.title)).strip("-")[:100] or "observation"


def _location_and_parameters(finding: EngineFinding, target_url: str) -> tuple[str, tuple[str, ...]]:
    candidate_url = finding.url or target_url
    if not is_in_scope_url(candidate_url, target_url):
        candidate_url = target_url
    parsed = urlsplit(candidate_url)
    path = parsed.path or "/"
    parameters = {
        key.casefold()
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
        if key
    }
    parameter = finding.evidence.get("parameter")
    if isinstance(parameter, str) and parameter.strip():
        parameters.add(parameter.strip().casefold())
    return path[:500], tuple(sorted(parameters)[:20])


def correlate_findings(
    engine_results: list[EngineResult],
    target_url: str,
) -> tuple[list[CorrelatedFinding], list[CorrelatedFinding]]:
    grouped: dict[tuple[str, tuple[str, ...], str], list[tuple[str, EngineFinding]]] = defaultdict(list)
    for engine in engine_results:
        for finding in engine.findings:
            path, parameters = _location_and_parameters(finding, target_url)
            grouped[(path, parameters, _finding_type(finding))].append((engine.tool_name, finding))

    confirmed: list[CorrelatedFinding] = []
    candidates: list[CorrelatedFinding] = []
    for (path, parameters, _), observations in grouped.items():
        unique_tools = sorted({tool for tool, _ in observations})
        representative = max(
            observations,
            key=lambda item: (len(item[1].evidence), item[1].confidence == "High"),
        )[1]
        evidence = {
            key: value
            for _, finding in observations
            for key, value in finding.evidence.items()
            if value is not None
        }
        weak_single_observation = (
            len(unique_tools) == 1
            and representative.severity in _WEAK_SEVERITIES
            and representative.confidence != "High"
            and len(evidence) < 2
        )
        confidence_score = (
            min(99, 90 + 5 * (len(unique_tools) - 2))
            if len(unique_tools) >= 2
            else 35 if weak_single_observation else 70
        )
        item = CorrelatedFinding(
            title=representative.title[:300],
            severity=representative.severity,
            source_tools=unique_tools,
            location=path,
            parameters=list(parameters),
            description=" ".join(dict.fromkeys(f.description for _, f in observations))[:3_000],
            confidence_score=confidence_score,
            false_positive_candidate=weak_single_observation,
            reason=(
                "Tek motorun düşük ciddiyetli ve sınırlı kanıtlı gözlemi; doğrulanması gerekir."
                if weak_single_observation
                else f"{len(unique_tools)} motorun ortak gözlemi."
                if len(unique_tools) > 1
                else "Tek motor gözlemi; mevcut kanıt seviyesi dikkate alınarak değerlendirilmiştir."
            ),
            evidence=evidence,
        )
        (candidates if weak_single_observation else confirmed).append(item)
    return confirmed, candidates
```[cite: 10]

Sıradaki dosya **`database.py`**; devam edelim mi?