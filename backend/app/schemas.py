from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.engines.base import EngineResult

RiskLevel = Literal["Düşük", "Orta", "Yüksek", "Kritik"]
RiskLikelihood = Literal["Düşük", "Orta", "Yüksek"]
ImpactLevel = Literal["Yok", "Düşük", "Orta", "Yüksek", "Belirsiz"]

ISO_27005_RISK_METHOD = (
    "Proje risk matrisi: kanıtla desteklenen olasılık (1–3) ile gizlilik, bütünlük "
    "ve erişilebilirlik etkilerinin en yükseği (0–3; kanıt yetersizse ihtiyatlı olarak "
    "Orta=2) çarpılır. 0–2 Düşük, 3–4 Orta, 5–6 Yüksek, 7–9 Kritik olarak "
    "sınıflandırılır. Bu proje matrisi ISO/IEC 27005 risk değerlendirme yaklaşımını "
    "uygular; standart tek bir evrensel formül dayatmaz."
)

_LIKELIHOOD_POINTS: dict[RiskLikelihood, int] = {"Düşük": 1, "Orta": 2, "Yüksek": 3}
_IMPACT_POINTS: dict[ImpactLevel, int] = {
    "Yok": 0,
    "Düşük": 1,
    "Orta": 2,
    "Yüksek": 3,
    "Belirsiz": 2,
}
_SEVERITY_POINTS: dict[str, int] = {
    "info": 0,
    "low": 1,
    "unknown": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _finding_risk_score(
    likelihood: RiskLikelihood,
    confidentiality: ImpactLevel,
    integrity: ImpactLevel,
    availability: ImpactLevel,
) -> int:
    impact = max(
        _IMPACT_POINTS[confidentiality],
        _IMPACT_POINTS[integrity],
        _IMPACT_POINTS[availability],
    )
    return _LIKELIHOOD_POINTS[likelihood] * impact


def _risk_level_for_score(score: int) -> RiskLevel:
    if score >= 7:
        return "Kritik"
    if score >= 5:
        return "Yüksek"
    if score >= 3:
        return "Orta"
    return "Düşük"


class DomainChallengeRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    owner_key: str | None = Field(default=None, max_length=128)


class DomainChallengeResponse(BaseModel):
    id: str
    hostname: str
    verified: bool
    dns_record_name: str | None = None
    dns_record_value: str | None = None
    expires_at: datetime | None = None
    owner_key: str | None = None


class VerifyDomainResponse(BaseModel):
    id: str
    hostname: str
    verified: bool


class ScanCreateRequest(BaseModel):
    domain_id: str
    authorization_confirmed: bool


class LabChallengeRequest(BaseModel):
    target_url: str = "http://juice-shop:3000"
    owner_key: str | None = Field(default=None, max_length=128)


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain_id: str
    target_url: str
    status: str
    progress: int
    message: str
    created_at: datetime
    updated_at: datetime


class TLSCertificateResult(BaseModel):
    valid: bool
    subject: str | None
    issuer: str | None
    not_before: datetime | None
    not_after: datetime | None
    days_remaining: int | None
    error: str | None


class SecurityHeaderResult(BaseModel):
    name: str
    description: str
    present: bool
    value: str | None


class ZapAlert(BaseModel):
    name: str
    risk: str
    confidence: str | None
    url: str
    description: str | None
    solution: str | None


class ZapResult(BaseModel):
    status: Literal["completed", "failed", "timed_out"]
    message: str
    alerts: list[ZapAlert] = Field(default_factory=list)


class NmapScriptResult(BaseModel):
    id: str
    output: str


class NmapPortResult(BaseModel):
    target_ip: str | None = None
    port: int
    protocol: str
    state: str
    service: str | None
    product: str | None
    version: str | None
    scripts: list[NmapScriptResult] = Field(default_factory=list)


class NmapOsMatch(BaseModel):
    name: str
    accuracy: int


class NmapResult(BaseModel):
    status: Literal["completed", "partial", "failed"]
    message: str
    host_status: Literal["up", "down", "unknown"] = "unknown"
    addresses_checked: list[str] = Field(default_factory=list)
    ports: list[NmapPortResult] = Field(default_factory=list)
    os_matches: list[NmapOsMatch] = Field(default_factory=list)


class SeverityDistribution(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    unknown: int = 0


class PriorityAction(BaseModel):
    priority: int
    title: str
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"]
    risk_level: RiskLevel
    risk_score: int
    source_tool: str
    location: str
    action: str


class AIAnalysisFinding(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"]
    owasp_category: str = Field(min_length=1, max_length=200)
    source_tool: str = Field(min_length=1, max_length=80)
    location: str = Field(min_length=1, max_length=1_000)
    threat_scenario: str = Field(min_length=1, max_length=2_000)
    impact: str = Field(min_length=1, max_length=2_000)
    risk_likelihood: RiskLikelihood
    confidentiality_impact: ImpactLevel
    integrity_impact: ImpactLevel
    availability_impact: ImpactLevel
    business_continuity_impact: str = Field(min_length=1, max_length=1_500)
    risk_rationale: str = Field(min_length=1, max_length=1_500)
    risk_treatment: Literal["Azaltma", "Kabul", "Kaçınma", "Paylaşma"]
    description: str = Field(min_length=1, max_length=3_000)
    short_term_actions: list[str] = Field(min_length=1, max_length=8)
    long_term_actions: list[str] = Field(min_length=1, max_length=8)
    remediation_code: str = Field(min_length=1, max_length=12_000)

    @computed_field
    @property
    def risk_score(self) -> int:
        return _finding_risk_score(
            self.risk_likelihood,
            self.confidentiality_impact,
            self.integrity_impact,
            self.availability_impact,
        )

    @computed_field
    @property
    def risk_level(self) -> RiskLevel:
        return _risk_level_for_score(self.risk_score)


def _severity_distribution_for(
    findings: Sequence[AIAnalysisFinding],
) -> SeverityDistribution:
    counts = {severity: 0 for severity in _SEVERITY_POINTS}
    for finding in findings:
        counts[finding.severity] += 1
    return SeverityDistribution(**counts)


def _priority_action_plan_for(
    findings: Sequence[AIAnalysisFinding],
) -> list[PriorityAction]:
    ranked_findings = sorted(
        enumerate(findings),
        key=lambda item: (
            item[1].risk_score,
            _SEVERITY_POINTS[item[1].severity],
            -item[0],
        ),
        reverse=True,
    )
    return [
        PriorityAction(
            priority=priority,
            title=finding.title,
            severity=finding.severity,
            risk_level=finding.risk_level,
            risk_score=finding.risk_score,
            source_tool=finding.source_tool,
            location=finding.location,
            action=(
                finding.short_term_actions[0]
                if finding.short_term_actions
                else "Aksiyon önerisi mevcut raporda belirtilmemiş."
            ),
        )
        for priority, (_, finding) in enumerate(ranked_findings[:5], start=1)
    ]


class ScanReportFinding(AIAnalysisFinding):
    location: str = "Mevcut raporda konum belirtilmemiş."
    threat_scenario: str = "Mevcut raporda tehdit senaryosu belirtilmemiş."
    impact: str = "Mevcut raporda etki belirtilmemiş."
    risk_likelihood: RiskLikelihood = "Orta"
    confidentiality_impact: ImpactLevel = "Belirsiz"
    integrity_impact: ImpactLevel = "Belirsiz"
    availability_impact: ImpactLevel = "Belirsiz"
    business_continuity_impact: str = "Mevcut raporda belirtilmemiş."
    risk_rationale: str = "Mevcut raporda risk gerekçesi belirtilmemiş."
    risk_treatment: Literal["Azaltma", "Kabul", "Kaçınma", "Paylaşma"] = "Azaltma"
    short_term_actions: list[str] = Field(default_factory=list)
    long_term_actions: list[str] = Field(default_factory=list)


class CorrelatedFinding(BaseModel):
    title: str
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"]
    source_tools: list[str]
    location: str
    parameters: list[str] = Field(default_factory=list)
    description: str
    confidence_score: int = Field(ge=0, le=100)
    false_positive_candidate: bool
    reason: str
    evidence: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class CorrelationSummary(BaseModel):
    total_groups: int = 0
    corroborated_groups: int = 0
    false_positive_candidates: int = 0


class AIAnalysisResult(BaseModel):
    security_score: int = Field(ge=0, le=100)
    executive_summary: str = Field(min_length=1, max_length=5_000)
    finding_locations_summary: str = Field(min_length=1, max_length=3_000)
    findings: list[AIAnalysisFinding] = Field(max_length=500)
    detected_stack: list[str] = Field(default_factory=list, max_length=30)
    false_positive_candidates: list[CorrelatedFinding] = Field(default_factory=list, max_length=500)
    correlation_summary: CorrelationSummary = Field(default_factory=CorrelationSummary)

    @computed_field
    @property
    def iso_27005_risk_level(self) -> RiskLevel:
        if not self.findings:
            return "Düşük"
        return max(self.findings, key=lambda finding: finding.risk_score).risk_level

    @computed_field
    @property
    def risk_assessment_methodology(self) -> str:
        return ISO_27005_RISK_METHOD

    @computed_field
    @property
    def severity_distribution(self) -> SeverityDistribution:
        return _severity_distribution_for(self.findings)

    @computed_field
    @property
    def priority_action_plan(self) -> list[PriorityAction]:
        return _priority_action_plan_for(self.findings)

    @computed_field
    @property
    def owasp_distribution(self) -> dict[str, int]:
        distribution: dict[str, int] = {}
        for finding in self.findings:
            category = finding.owasp_category.strip() or "N/A"
            distribution[category] = distribution.get(category, 0) + 1
        return distribution


class ScanReportResponse(BaseModel):
    scan_id: str
    target_url: str
    scan_mode: Literal["public", "lab"] = "public"
    checked_at: datetime
    checked_ip: str | None
    http_status: int | None
    http_error: str | None
    tls: TLSCertificateResult
    security_headers: list[SecurityHeaderResult]
    engines: list[EngineResult] = Field(default_factory=list)
    security_score: int | None = Field(default=None, ge=0, le=100)
    iso_27005_risk_level: Literal["Düşük", "Orta", "Yüksek", "Kritik"] | None = None
    executive_summary: str | None = Field(default=None, max_length=5_000)
    finding_locations_summary: str | None = Field(default=None, max_length=3_000)
    risk_assessment_methodology: str = ISO_27005_RISK_METHOD
    severity_distribution: SeverityDistribution | None = None
    priority_action_plan: list[PriorityAction] = Field(default_factory=list, max_length=5)
    findings: list[ScanReportFinding] = Field(default_factory=list)
    detected_stack: list[str] = Field(default_factory=list)
    false_positive_candidates: list[CorrelatedFinding] = Field(default_factory=list)
    correlation_summary: CorrelationSummary = Field(default_factory=CorrelationSummary)
    owasp_distribution: dict[str, int] = Field(default_factory=dict)
    zap: ZapResult | None = None
    nmap: NmapResult | None = None

    @model_validator(mode="after")
    def populate_legacy_risk_summaries(self) -> "ScanReportResponse":
        if self.severity_distribution is None:
            self.severity_distribution = _severity_distribution_for(self.findings)
        if not self.priority_action_plan:
            self.priority_action_plan = _priority_action_plan_for(self.findings)
        if self.iso_27005_risk_level is None:
            self.iso_27005_risk_level = (
                max(self.findings, key=lambda finding: finding.risk_score).risk_level
                if self.findings
                else "Düşük"
            )
        return self
