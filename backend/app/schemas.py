from collections.abc import Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.engines.base import EngineResult
from app.iso_scoring import (
    ISO_27005_2022_METHODOLOGY,
    ISO_LEVEL_RANK,
    ISO_RISK_LEVELS,
    AssetCriticality,
    IsoRiskLevel,
    PiiRole,
    SectorProfile,
    enrich_and_score_findings,
)

ImpactLevel = Literal["Yok", "Düşük", "Orta", "Yüksek", "Belirsiz"]
ConfigTypeLiteral = Literal["caddyfile", "nginx", "htaccess", "vercel"]

ISO_27005_RISK_METHOD = ISO_27005_2022_METHODOLOGY
_ACCEPTANCE_PRIORITY: dict[str, int] = {"green": 1, "amber": 2, "red": 3}


class DomainChallengeRequest(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    owner_key: str | None = Field(default=None, max_length=128)


class DomainChallengeResponse(BaseModel):
    id: str
    hostname: str
    verified: bool
    owner_key: str | None = None


class ScanCreateRequest(BaseModel):
    domain_id: str
    authorization_confirmed: bool
    sector_profile: SectorProfile = "general"
    risk_owner: str | None = Field(default=None, max_length=120)
    asset_criticality: AssetCriticality | None = None
    pii_role: PiiRole | None = None


class LabChallengeRequest(BaseModel):
    target_url: str = "http://juice-shop:3000"
    owner_key: str | None = Field(default=None, max_length=128)


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain_id: str
    target_url: str
    sector_profile: SectorProfile = "general"
    risk_owner: str = "Sistem Yöneticisi"
    asset_criticality: AssetCriticality = "standard"
    pii_role: PiiRole = "none"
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
    """Dahili uyumluluk için tutulur; birincil dağıtım iso_matrix_summary.matrix_counts'tur."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    unknown: int = 0


class PriorityAction(BaseModel):
    priority: int
    title: str
    iso_matrix_level: IsoRiskLevel
    risk_level: IsoRiskLevel
    risk_score: int
    source_tool: str
    location: str
    action: str


class SoAEntry(BaseModel):
    control_id: str
    control_name: str
    status: str
    justification: str


class AIAnalysisFinding(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"] = "low"
    owasp_category: str = Field(min_length=1, max_length=200)
    source_tool: str = Field(min_length=1, max_length=80)
    location: str = Field(min_length=1, max_length=1_000)
    threat_scenario: str = Field(min_length=1, max_length=2_000)
    impact: str = Field(min_length=1, max_length=2_000)
    risk_likelihood: str = "Olası"
    confidentiality_impact: ImpactLevel = "Belirsiz"
    integrity_impact: ImpactLevel = "Belirsiz"
    availability_impact: ImpactLevel = "Belirsiz"
    business_continuity_impact: str = Field(min_length=1, max_length=1_500)
    risk_rationale: str = Field(min_length=1, max_length=1_500)
    risk_treatment: Literal["Azaltma", "Kabul", "Kaçınma", "Paylaşma"] = "Azaltma"
    description: str = Field(min_length=1, max_length=3_000)
    short_term_actions: list[str] = Field(min_length=1, max_length=8)
    long_term_actions: list[str] = Field(min_length=1, max_length=8)
    remediation_code: str = Field(min_length=1, max_length=12_000)

    # Tek Düzlem: ISO/IEC 27005:2022 5×5 Matris + Artık Risk + ISO 27701 + 2. ISO 0–25 Bilgi
    is_informational: bool = False
    iso_likelihood_5: int = Field(default=2, ge=1, le=5)
    iso_consequence_5: int = Field(default=2, ge=1, le=5)
    iso_likelihood_label: str = "2 - Düşük (Rather Unlikely)"
    iso_consequence_label: str = "2 - Belirgin (Significant)"
    iso_risk_score_25: int = Field(default=4, ge=1, le=25)
    iso_matrix_level: IsoRiskLevel = "Düşük"
    iso_acceptance_decision: str = "Kabul Edilebilir"
    iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    residual_likelihood_5: int = Field(default=1, ge=1, le=5)
    residual_consequence_5: int = Field(default=1, ge=1, le=5)
    residual_risk_score_25: int = Field(default=1, ge=1, le=25)
    residual_matrix_level: IsoRiskLevel = "Çok Düşük"
    residual_acceptance_decision: str = "Kabul Edilebilir"
    residual_acceptance_color: Literal["green", "amber", "red"] = "green"
    iso_controls: list[str] = Field(default_factory=list)
    sector_controls: list[str] = Field(default_factory=list)
    pii_principal_impact: str | None = None
    info_exposure_tier: str | None = None
    info_exposure_scale_5: int = Field(default=0, ge=0, le=5)
    info_penalty: int = 0
    auto_patchable: bool = False
    patch_rule_id: str | None = None
    patch_scope_note: str | None = None

    @computed_field
    @property
    def risk_score(self) -> int:
        return self.iso_risk_score_25

    @computed_field
    @property
    def risk_level(self) -> IsoRiskLevel:
        return self.iso_matrix_level


def _severity_distribution_for(
    findings: Sequence[AIAnalysisFinding],
) -> SeverityDistribution:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for finding in findings:
        key = "info" if finding.is_informational else finding.severity
        if key in counts:
            counts[key] += 1
    return SeverityDistribution(**counts)


def _priority_action_plan_for(
    findings: Sequence[AIAnalysisFinding],
) -> list[PriorityAction]:
    actionable = [f for f in findings if not f.is_informational]
    ranked_findings = sorted(
        enumerate(actionable),
        key=lambda item: (
            _ACCEPTANCE_PRIORITY.get(item[1].iso_acceptance_color, 1),
            ISO_LEVEL_RANK.get(item[1].iso_matrix_level, 1),
            item[1].iso_risk_score_25,
            item[1].iso_likelihood_5,
            item[1].iso_consequence_5,
            -item[0],
        ),
        reverse=True,
    )
    return [
        PriorityAction(
            priority=priority,
            title=finding.title,
            iso_matrix_level=finding.iso_matrix_level,
            risk_level=finding.iso_matrix_level,
            risk_score=finding.iso_risk_score_25,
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
    risk_likelihood: str = "Olası"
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
    security_score: int | None = None
    executive_summary: str = Field(min_length=1, max_length=5_000)
    finding_locations_summary: str = Field(min_length=1, max_length=3_000)
    findings: list[AIAnalysisFinding] = Field(max_length=500)
    detected_stack: list[str] = Field(default_factory=list, max_length=30)
    false_positive_candidates: list[CorrelatedFinding] = Field(default_factory=list, max_length=500)
    correlation_summary: CorrelationSummary = Field(default_factory=CorrelationSummary)

    sector_profile: SectorProfile = "general"
    sector_profile_label: str = "Genel (ISO 27001/27002/27005)"
    applied_standards: list[str] = Field(default_factory=list)
    risk_appetite: str = "Dengeli"
    risk_owner: str = "Sistem Yöneticisi"
    asset_criticality: AssetCriticality = "standard"
    asset_criticality_label: str = "Standart İş Varlığı"
    pii_role: PiiRole = "none"
    pii_role_label: str = "Kişisel Veri İşleme Kapsamı Belirtilmedi"
    existing_controls_notes: list[str] = Field(default_factory=list)

    iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    iso_max_likelihood_5: int = Field(default=0, ge=0, le=5)
    iso_max_consequence_5: int = Field(default=0, ge=0, le=5)
    iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    iso_acceptance_decision: str = "Kabul Edilebilir"

    residual_iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    residual_iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    residual_iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    residual_iso_acceptance_decision: str = "Kabul Edilebilir"

    info_exposure_score: int | None = None
    info_iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    info_iso_max_likelihood_5: int = Field(default=0, ge=0, le=5)
    info_iso_max_consequence_5: int = Field(default=0, ge=0, le=5)
    info_iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    info_iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    info_iso_acceptance_decision: str = "Kabul Edilebilir"
    info_exposure_scale_5: int = Field(default=0, ge=0, le=5)
    info_exposure_level: Literal["Düşük", "Orta", "Yüksek"] = "Düşük"
    actionable_findings_count: int = 0
    info_findings_count: int = 0
    auto_patchable_count: int = 0
    soa_entries: list[SoAEntry] = Field(default_factory=list)
    scope_boundaries: list[str] = Field(default_factory=list)
    future_roadmap: list[str] = Field(default_factory=list)
    iso_matrix_summary: dict[str, Any] = Field(default_factory=dict)

    @computed_field
    @property
    def iso_27005_risk_level(self) -> IsoRiskLevel:
        return self.iso_matrix_level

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
            if finding.is_informational:
                continue
            category = finding.owasp_category.strip() or "N/A"
            distribution[category] = distribution.get(category, 0) + 1
        return distribution


class ScanReportResponse(BaseModel):
    scan_id: str
    target_url: str
    scan_mode: Literal["public", "external", "lab"] = "public"
    sector_profile: SectorProfile = "general"
    sector_profile_label: str = "Genel (ISO 27001/27002/27005)"
    applied_standards: list[str] = Field(default_factory=list)
    risk_appetite: str = "Dengeli"
    risk_owner: str = "Sistem Yöneticisi"
    asset_criticality: AssetCriticality = "standard"
    asset_criticality_label: str = "Standart İş Varlığı"
    pii_role: PiiRole = "none"
    pii_role_label: str = "Kişisel Veri İşleme Kapsamı Belirtilmedi"
    existing_controls_notes: list[str] = Field(default_factory=list)
    checked_at: datetime
    checked_ip: str | None
    http_status: int | None
    http_error: str | None
    tls: TLSCertificateResult
    security_headers: list[SecurityHeaderResult]
    engines: list[EngineResult] = Field(default_factory=list)
    security_score: int | None = None
    iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    iso_max_likelihood_5: int = Field(default=0, ge=0, le=5)
    iso_max_consequence_5: int = Field(default=0, ge=0, le=5)
    iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    iso_acceptance_decision: str = "Kabul Edilebilir"
    residual_iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    residual_iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    residual_iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    residual_iso_acceptance_decision: str = "Kabul Edilebilir"
    iso_27005_risk_level: str | None = None
    info_exposure_score: int | None = None
    info_iso_risk_score_25: int = Field(default=0, ge=0, le=25)
    info_iso_max_likelihood_5: int = Field(default=0, ge=0, le=5)
    info_iso_max_consequence_5: int = Field(default=0, ge=0, le=5)
    info_iso_matrix_level: IsoRiskLevel = "Çok Düşük"
    info_iso_acceptance_color: Literal["green", "amber", "red"] = "green"
    info_iso_acceptance_decision: str = "Kabul Edilebilir"
    info_exposure_scale_5: int = Field(default=0, ge=0, le=5)
    info_exposure_level: Literal["Düşük", "Orta", "Yüksek"] | None = None
    actionable_findings_count: int = 0
    info_findings_count: int = 0
    auto_patchable_count: int = 0
    soa_entries: list[SoAEntry] = Field(default_factory=list)
    scope_boundaries: list[str] = Field(default_factory=list)
    future_roadmap: list[str] = Field(default_factory=list)
    iso_matrix_summary: dict[str, Any] = Field(default_factory=dict)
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
    def ensure_pure_iso_27005(self) -> "ScanReportResponse":
        # Eski kayıtlar veya 0–25 bilgi puanı eksik raporları saf ISO 27005'e otomatik kalibre et
        has_info_items = any(
            (f.is_informational or f.severity == "info") for f in self.findings
        )
        has_legacy_label = (
            not self.soa_entries
            or self.iso_27005_risk_level not in ISO_RISK_LEVELS
            or any((not f.is_informational and f.severity == "unknown") for f in self.findings)
            or (has_info_items and self.info_iso_risk_score_25 == 0)
            or (self.info_findings_count > 0 and self.info_iso_risk_score_25 == 0)
            or (has_info_items and not self.iso_matrix_summary.get("info_matrix_counts"))
        )
        if self.findings and has_legacy_label:
            raw_dicts = [f.model_dump() for f in self.findings]
            header_dicts = [h.model_dump() for h in self.security_headers]
            enriched, iso_summary = enrich_and_score_findings(
                raw_dicts,
                sector_profile=self.sector_profile,
                risk_owner=self.risk_owner,
                asset_criticality=self.asset_criticality,
                pii_role=self.pii_role,
                security_headers=header_dicts,
                tls_valid=self.tls.valid,
            )
            self.findings = [ScanReportFinding.model_validate(item) for item in enriched]
            self.sector_profile = iso_summary["sector_profile"]
            self.sector_profile_label = iso_summary["sector_profile_label"]
            self.applied_standards = iso_summary["applied_standards"]
            self.risk_appetite = iso_summary["risk_appetite"]
            self.risk_owner = iso_summary["risk_owner"]
            self.asset_criticality = iso_summary["asset_criticality"]
            self.asset_criticality_label = iso_summary["asset_criticality_label"]
            self.pii_role = iso_summary["pii_role"]
            self.pii_role_label = iso_summary["pii_role_label"]
            self.existing_controls_notes = iso_summary["existing_controls_notes"]
            self.security_score = None
            self.iso_risk_score_25 = iso_summary["iso_risk_score_25"]
            self.iso_max_likelihood_5 = iso_summary["iso_max_likelihood_5"]
            self.iso_max_consequence_5 = iso_summary["iso_max_consequence_5"]
            self.iso_matrix_level = iso_summary["iso_matrix_level"]
            self.iso_acceptance_color = iso_summary["iso_acceptance_color"]
            self.iso_acceptance_decision = iso_summary["iso_acceptance_decision"]
            self.residual_iso_risk_score_25 = iso_summary["residual_iso_risk_score_25"]
            self.residual_iso_matrix_level = iso_summary["residual_iso_matrix_level"]
            self.residual_iso_acceptance_color = iso_summary["residual_iso_acceptance_color"]
            self.residual_iso_acceptance_decision = iso_summary["residual_iso_acceptance_decision"]
            self.iso_27005_risk_level = iso_summary["iso_27005_risk_level"]
            self.info_iso_risk_score_25 = iso_summary["info_iso_risk_score_25"]
            self.info_iso_max_likelihood_5 = iso_summary["info_iso_max_likelihood_5"]
            self.info_iso_max_consequence_5 = iso_summary["info_iso_max_consequence_5"]
            self.info_iso_matrix_level = iso_summary["info_iso_matrix_level"]
            self.info_iso_acceptance_color = iso_summary["info_iso_acceptance_color"]
            self.info_iso_acceptance_decision = iso_summary["info_iso_acceptance_decision"]
            self.info_exposure_score = None
            self.info_exposure_scale_5 = iso_summary["info_exposure_scale_5"]
            self.info_exposure_level = iso_summary["info_exposure_level"]
            self.actionable_findings_count = iso_summary["actionable_findings_count"]
            self.info_findings_count = iso_summary["info_findings_count"]
            self.auto_patchable_count = iso_summary["auto_patchable_count"]
            self.soa_entries = [SoAEntry.model_validate(s) for s in iso_summary["soa_entries"]]
            self.scope_boundaries = iso_summary["scope_boundaries"]
            self.future_roadmap = iso_summary["future_roadmap"]
            self.iso_matrix_summary = iso_summary["iso_matrix_summary"]

        self.security_score = None
        self.info_exposure_score = None
        self.iso_27005_risk_level = self.iso_matrix_level
        self.severity_distribution = _severity_distribution_for(self.findings)
        self.priority_action_plan = _priority_action_plan_for(self.findings)
        if self.info_exposure_level is None:
            self.info_exposure_level = "Düşük"
        return self


# ================== YAPILANDIRMA YAMA & ROLLBACK ŞEMALARI ==================

class SafePatchRuleInfo(BaseModel):
    id: str
    title: str
    iso_control: str
    header_name: str
    header_value: str
    description: str


class ConfigUploadRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=128)
    config_type: ConfigTypeLiteral | None = None
    content: str = Field(min_length=1, max_length=131_072)


class ConfigPatchRequest(BaseModel):
    base_revision_id: str
    rule_ids: list[str] = Field(min_length=1, max_length=20)


class ConfigRevisionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    filename: str
    config_type: str
    version_number: int
    action_type: Literal["original", "patched", "rollback"]
    parent_revision_id: str | None = None
    sha256_hash: str
    applied_rules: list[str] = Field(default_factory=list)
    diff_text: str = ""
    content: str
    created_at: datetime


class ConfigWorkspaceResponse(BaseModel):
    scan_id: str
    recommended_rules: list[SafePatchRuleInfo] = Field(default_factory=list)
    all_safe_rules: list[SafePatchRuleInfo] = Field(default_factory=list)
    revisions: list[ConfigRevisionResponse] = Field(default_factory=list)