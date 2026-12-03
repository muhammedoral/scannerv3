from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical", "unknown"]
EngineStatus = Literal["completed", "partial", "failed", "timed_out"]


class EngineFinding(BaseModel):
    finding_id: str
    title: str
    severity: Severity = "unknown"
    description: str
    url: str | None = None
    confidence: str | None = None
    evidence: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class EngineResult(BaseModel):
    tool_name: str
    status: EngineStatus
    findings: list[EngineFinding] = Field(default_factory=list)
    raw_summary: dict[str, object] = Field(default_factory=dict)
    severity_hints: dict[str, Severity] = Field(default_factory=dict)


def bounded_text(value: object, max_length: int) -> str | None:
    if not isinstance(value, str):
        return None
    return value[:max_length] or None


def _effective_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def is_in_scope_url(candidate_url: str, target_url: str) -> bool:
    try:
        candidate = urlsplit(candidate_url)
        target = urlsplit(target_url)
        cand_scheme = candidate.scheme.lower()
        targ_scheme = target.scheme.lower()
        return (
            cand_scheme == targ_scheme
            and candidate.hostname is not None
            and target.hostname is not None
            and candidate.hostname.lower() == target.hostname.lower()
            and _effective_port(cand_scheme, candidate.port)
            == _effective_port(targ_scheme, target.port)
            and candidate.username is None
            and candidate.password is None
        )
    except ValueError:
        return False