import hmac
import io
import json
import time
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from kombu.exceptions import OperationalError
from sqlalchemy import desc, inspect, select, text, update
from sqlalchemy.orm import Session

from app.audit_log import record_audit_event
from app.config import settings
from app.config_patcher import (
    SAFE_PATCH_RULES,
    ConfigPatchError,
    apply_safe_config_patch,
    build_unified_diff,
    detect_config_type,
    recommended_rules_from_report,
    sha256_text,
    validate_config_content,
)
from app.database import Base, SessionLocal, engine, get_db
from app.domain_verification import issue_owner_key, owner_key_matches
from app.iso_scoring import (
    list_sector_profiles,
    normalize_asset_criticality,
    normalize_pii_role,
    normalize_risk_owner,
    normalize_sector_profile,
)
from app.models import AuditLog, ConfigRevision, Domain, DomainAccess, Scan, ScanReport
from app.notifier import normalize_email, send_scan_notification
from app.rate_limits import (
    DAILY_SCAN_LIMIT,
    DAILY_SCAN_WINDOW_SECONDS,
    enforce_rate_limits,
)
from app.schemas import (
    ConfigPatchRequest,
    ConfigRevisionResponse,
    ConfigUploadRequest,
    ConfigWorkspaceResponse,
    DomainChallengeRequest,
    DomainChallengeResponse,
    LabChallengeRequest,
    SafePatchRuleInfo,
    ScanCreateRequest,
    ScanReportResponse,
    ScanResponse,
)
from app.target_policy import (
    LAB_TARGET_HOSTNAME,
    LAB_TARGET_URL,
    TargetPolicyError,
    allowed_target_urls,
    is_lab_target_url,
    resolve_scan_target,
    validate_allowed_target_url,
)
from app.tasks import prepare_scan
from app.worker import celery_app

AUDIT_JSONL_PATH = Path("/app/logs/audit.jsonl")
STALE_SCAN_MINUTES = 15


class ScanCreatePayload(ScanCreateRequest):
    notify_email: str | None = None


def require_admin_access(
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> str:
    if settings.admin_access_key is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Sunucuda ADMIN_ACCESS_KEY tanımlı değil; erişim güvenlik nedeniyle kapalı.",
        )
    expected = settings.admin_access_key.get_secret_value().strip()
    if not expected or not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bu platform yalnızca yetkili yönetici erişimine açıktır. Geçersiz erişim anahtarı.",
        )
    return x_admin_key.strip()


def request_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_authorized_scan(scan_id: str, owner_key: str, db: Session) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Tarama işi bulunamadı.")

    access = db.get(DomainAccess, scan.domain_id)
    if access is None or not owner_key_matches(owner_key, access.owner_key_hash):
        raise HTTPException(
            status_code=403,
            detail="Bu tarama işine erişim anahtarı geçersiz.",
        )
    return scan


def _cleanup_stale_scans(db: Session, domain_id: str) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=STALE_SCAN_MINUTES)
    db.execute(
        update(Scan)
        .where(
            Scan.domain_id == domain_id,
            Scan.status.in_(("queued", "running")),
            Scan.updated_at < cutoff,
        )
        .values(
            status="failed",
            message="Zaman aşımı nedeniyle takılı kalan eski tarama otomatik kapatıldı.",
            updated_at=datetime.now(timezone.utc),
        )
    )
    db.commit()


def _create_domain_challenge_record(
    hostname: str,
    owner_key: str | None,
    db: Session,
) -> DomainChallengeResponse:
    now = datetime.now(timezone.utc)
    domain = db.scalar(select(Domain).where(Domain.hostname == hostname))
    if domain is None:
        domain = Domain(
            id=str(uuid4()),
            hostname=hostname,
            verified_at=now,
        )
        db.add(domain)
        db.flush()
    else:
        domain.verified_at = domain.verified_at or now
        domain.verification_token_hash = None
        domain.challenge_expires_at = None

    access = db.get(DomainAccess, domain.id)
    if access is None:
        access = DomainAccess(domain_id=domain.id)
        db.add(access)
        db.flush()

    if not owner_key_matches(owner_key, access.owner_key_hash):
        owner_key, owner_key_hash = issue_owner_key()
        access.owner_key_hash = owner_key_hash
        access.pending_owner_key_hash = None

    db.commit()
    return DomainChallengeResponse(
        id=domain.id,
        hostname=domain.hostname,
        verified=True,
        owner_key=owner_key,
    )


def _safe_filename(raw_name: str) -> str:
    base = Path(raw_name.strip()).name
    cleaned = "".join(ch if ch.isalnum() or ch in {".", "-", "_"} else "_" for ch in base)
    return (cleaned or "config.conf")[:120]


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    cols = {col["name"] for col in inspect(engine).get_columns("scans")}
    with engine.begin() as conn:
        if "notify_email" not in cols:
            conn.execute(text("ALTER TABLE scans ADD COLUMN notify_email VARCHAR(255)"))
        if "sector_profile" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scans ADD COLUMN sector_profile VARCHAR(32) NOT NULL DEFAULT 'general'"
                )
            )
        if "risk_owner" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scans ADD COLUMN risk_owner VARCHAR(120) NOT NULL DEFAULT 'Sistem Yöneticisi'"
                )
            )
        if "asset_criticality" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scans ADD COLUMN asset_criticality VARCHAR(24) NOT NULL DEFAULT 'standard'"
                )
            )
        if "pii_role" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scans ADD COLUMN pii_role VARCHAR(24) NOT NULL DEFAULT 'none'"
                )
            )
    yield


app = FastAPI(title="BERSEZ API", version="2.0.0", lifespan=lifespan)

_allowed_origins = [
    origin.strip()
    for origin in settings.frontend_origin.split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins or ["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Domain-Key", "X-Admin-Key"],
)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/sector-profiles", dependencies=[Depends(require_admin_access)])
def get_sector_profiles() -> dict[str, object]:
    return {"profiles": list_sector_profiles()}


@app.get("/api/v1/auth/check")
def check_admin_auth(
    http_request: Request,
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="admin_login",
        outcome="allowed",
        detail="Yönetici oturumu doğrulandı.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    return {"authenticated": True}


@app.get("/api/v1/audit-logs")
def list_audit_logs(
    limit: int = 100,
    _: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    safe_limit = max(1, min(500, limit))
    rows = db.scalars(
        select(AuditLog).order_by(desc(AuditLog.created_at)).limit(safe_limit)
    ).all()
    return [
        {
            "id": row.id,
            "created_at": row.created_at.isoformat(),
            "actor_hash": row.actor_hash,
            "client_ip": row.client_ip,
            "action": row.action,
            "outcome": row.outcome,
            "hostname": row.hostname,
            "scan_id": row.scan_id,
            "detail": row.detail,
        }
        for row in rows
    ]


@app.get("/api/v1/targets", dependencies=[Depends(require_admin_access)])
def get_allowed_targets(http_response: Response) -> dict[str, list[str]]:
    http_response.headers["Cache-Control"] = "no-store"
    targets = allowed_target_urls()
    if not settings.lab_mode_enabled:
        targets = frozenset(
            target for target in targets if not is_lab_target_url(target)
        )
    return {"targets": sorted(targets)}


@app.post(
    "/api/v1/domains/verification-challenges",
    response_model=DomainChallengeResponse,
)
def create_domain_challenge(
    request: DomainChallengeRequest,
    http_request: Request,
    http_response: Response,
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> DomainChallengeResponse:
    http_response.headers["Cache-Control"] = "no-store"
    try:
        target_url, _ = resolve_scan_target(
            request.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
        record_audit_event(
            db,
            request=http_request,
            actor_token=admin_key,
            action="target_lookup",
            outcome="blocked",
            hostname=request.hostname.strip().lower()[:253],
            detail=f"Yasaklı/geçersiz hedef engellendi: {exc}",
            jsonl_path=AUDIT_JSONL_PATH,
        )
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    hostname = urlsplit(target_url).hostname
    if hostname is None:
        raise HTTPException(status_code=403, detail="Geçersiz hedef alan adı.")

    enforce_rate_limits(
        (
            ("challenge-ip", request_ip(http_request), 100, 3600),
            ("challenge-host", hostname, 100, 3600),
        )
    )
    challenge = _create_domain_challenge_record(hostname, request.owner_key, db)
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="challenge_created",
        outcome="allowed",
        hostname=hostname,
        detail="Hedef oturumu doğrudan taramaya hazırlandı.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    return challenge


@app.post(
    "/api/v1/lab/verification-challenges",
    response_model=DomainChallengeResponse,
)
def create_lab_challenge(
    lab_request: LabChallengeRequest,
    http_request: Request,
    http_response: Response,
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> DomainChallengeResponse:
    if not settings.lab_mode_enabled:
        raise HTTPException(status_code=404, detail="Yerel laboratuvar modu etkin değil.")

    try:
        validate_allowed_target_url(LAB_TARGET_URL)
    except TargetPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    http_response.headers["Cache-Control"] = "no-store"
    enforce_rate_limits(
        (
            ("lab-challenge-ip", request_ip(http_request), 100, 3600),
            ("lab-challenge-target", LAB_TARGET_HOSTNAME, 100, 3600),
        )
    )
    challenge = _create_domain_challenge_record(LAB_TARGET_HOSTNAME, lab_request.owner_key, db)
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="lab_challenge_created",
        outcome="allowed",
        hostname=LAB_TARGET_HOSTNAME,
        detail="Yerel laboratuvar hedefi hazırlandı.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    return challenge


@app.get(
    "/api/v1/domains/{domain_id}/active-scan",
    response_model=ScanResponse | None,
    dependencies=[Depends(require_admin_access)],
)
def get_active_domain_scan(
    domain_id: str,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> Scan | None:
    http_response.headers["Cache-Control"] = "no-store"
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Alan adı kaydı bulunamadı.")

    access = db.get(DomainAccess, domain.id)
    if access is None or not owner_key_matches(x_domain_key, access.owner_key_hash):
        raise HTTPException(status_code=403, detail="Bu alan adına erişim anahtarı geçersiz.")

    _cleanup_stale_scans(db, domain.id)
    return db.scalar(
        select(Scan)
        .where(Scan.domain_id == domain.id, Scan.status.in_(("queued", "running")))
        .order_by(desc(Scan.created_at))
        .limit(1)
    )


@app.get(
    "/api/v1/domains/{domain_id}/scans/history",
    dependencies=[Depends(require_admin_access)],
)
def get_domain_scan_history(
    domain_id: str,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    http_response.headers["Cache-Control"] = "no-store"
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Alan adı kaydı bulunamadı.")

    access = db.get(DomainAccess, domain.id)
    if access is None or not owner_key_matches(x_domain_key, access.owner_key_hash):
        raise HTTPException(status_code=403, detail="Bu alan adına erişim anahtarı geçersiz.")

    scans = db.scalars(
        select(Scan)
        .where(Scan.domain_id == domain.id, Scan.status == "completed")
        .order_by(desc(Scan.created_at))
        .limit(20)
    ).all()

    history: list[dict[str, object]] = []
    for s in reversed(scans):
        rep = db.get(ScanReport, s.id)
        if rep is None or not isinstance(rep.results, dict):
            continue
        history.append(
            {
                "scan_id": s.id,
                "created_at": s.created_at.isoformat(),
                "sector_profile": rep.results.get("sector_profile", getattr(s, "sector_profile", "general")),
                "security_score": rep.results.get("security_score"),
                "info_exposure_score": rep.results.get("info_exposure_score"),
                "iso_27005_risk_level": rep.results.get("iso_27005_risk_level"),
            }
        )
    return history


@app.post(
    "/api/v1/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_scan(
    request: ScanCreatePayload,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> ScanResponse:
    http_response.headers["Cache-Control"] = "no-store"
    if not request.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Tarama için hedef üzerinde yetkiniz olduğunu onaylamalısınız.",
        )

    notify_email = normalize_email(request.notify_email)
    if notify_email is None:
        raise HTTPException(
            status_code=400,
            detail="PDF rapor ve ham verilerin gönderilebilmesi için geçerli bir e-posta adresi girmelisiniz.",
        )

    domain = db.get(Domain, request.domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Alan adı kaydı bulunamadı.")

    access = db.get(DomainAccess, domain.id)
    if access is None or not owner_key_matches(x_domain_key, access.owner_key_hash):
        raise HTTPException(
            status_code=403,
            detail="Bu alan adına ait erişim anahtarı geçersiz.",
        )

    try:
        target_url, _ = resolve_scan_target(
            domain.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    if domain.verified_at is None:
        domain.verified_at = datetime.now(timezone.utc)

    _cleanup_stale_scans(db, domain.id)

    active_scan = db.scalar(
        select(Scan)
        .where(Scan.domain_id == domain.id, Scan.status.in_(("queued", "running")))
        .order_by(desc(Scan.created_at))
        .limit(1)
    )
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Bu alan adı için zaten çalışan bir tarama işi var "
                f"(ID: {active_scan.id[:8]}, ilerleme: %{active_scan.progress})."
            ),
        )

    enforce_rate_limits(
        (
            (
                "scan-ip",
                request_ip(http_request),
                DAILY_SCAN_LIMIT,
                DAILY_SCAN_WINDOW_SECONDS,
            ),
            (
                "scan-domain",
                domain.id,
                DAILY_SCAN_LIMIT,
                DAILY_SCAN_WINDOW_SECONDS,
            ),
        )
    )

    sector_profile = normalize_sector_profile(request.sector_profile)
    risk_owner = normalize_risk_owner(request.risk_owner)
    asset_criticality = normalize_asset_criticality(request.asset_criticality)
    pii_role = normalize_pii_role(request.pii_role, sector_profile)
    scan = Scan(
        id=str(uuid4()),
        domain_id=domain.id,
        target_url=target_url,
        notify_email=notify_email,
        sector_profile=sector_profile,
        risk_owner=risk_owner,
        asset_criticality=asset_criticality,
        pii_role=pii_role,
        authorization_confirmed=True,
        status="queued",
        progress=0,
        message="Tam tarama işi kuyruğa alındı; ISO/IEC 27005 bağlamı ve denetim kaydı oluşturuldu.",
    )
    db.add(scan)
    db.flush()
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="scan_started",
        outcome="allowed",
        hostname=domain.hostname,
        scan_id=scan.id,
        detail=f"Tam tarama başlatıldı ({target_url}), profil: {sector_profile}, alıcı: {notify_email}.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    db.refresh(scan)

    try:
        prepare_scan.apply_async(args=(scan.id,), task_id=scan.id)
    except OperationalError as exc:
        scan.status = "failed"
        scan.message = "İş kuyruğuna erişilemedi; tarama başlatılamadı."
        scan.updated_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"{scan.message} İş kimliği: {scan.id}",
        ) from exc

    return scan


@app.post(
    "/api/v1/scans/{scan_id}/cancel",
    response_model=ScanResponse,
)
def cancel_scan(
    scan_id: str,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> Scan:
    http_response.headers["Cache-Control"] = "no-store"
    scan = get_authorized_scan(scan_id, x_domain_key, db)
    if scan.status in {"queued", "running"}:
        prev_progress = scan.progress
        recipient = scan.notify_email
        scan.status = "failed"
        scan.message = "Tarama kullanıcı tarafından iptal edildi."
        scan.updated_at = datetime.now(timezone.utc)
        record_audit_event(
            db,
            request=http_request,
            actor_token=admin_key,
            action="scan_cancelled",
            outcome="allowed",
            hostname=urlsplit(scan.target_url).hostname,
            scan_id=scan.id,
            detail="Aktif tarama kullanıcı tarafından iptal edildi.",
            jsonl_path=AUDIT_JSONL_PATH,
        )
        db.commit()
        db.refresh(scan)
        try:
            celery_app.control.revoke(scan.id, terminate=True, signal="SIGTERM")
        except Exception:
            pass
        send_scan_notification(
            scan_id=scan.id,
            target_url=scan.target_url,
            status="cancelled",
            progress=prev_progress,
            message=f"Tarama %{prev_progress} aşamasında kullanıcı tarafından iptal edildi.",
            recipient=recipient,
        )
    return scan


@app.get(
    "/api/v1/scans/{scan_id}",
    response_model=ScanResponse,
    dependencies=[Depends(require_admin_access)],
)
def get_scan(
    scan_id: str,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> Scan:
    http_response.headers["Cache-Control"] = "no-store"
    return get_authorized_scan(scan_id, x_domain_key, db)


@app.get(
    "/api/v1/scans/{scan_id}/report",
    response_model=ScanReportResponse,
)
def get_scan_report(
    scan_id: str,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> ScanReportResponse:
    http_response.headers["Cache-Control"] = "no-store"
    scan = get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None:
        raise HTTPException(
            status_code=409,
            detail="Tarama raporu henüz hazır değil.",
        )
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="report_viewed",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan_id,
        detail="Tarama raporu görüntülendi.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    return ScanReportResponse.model_validate(report.results)


# ================== GÜVENLİ YAPILANDIRMA YAMA & SÜRÜM GERİ ALMA (ROLLBACK) ==================


@app.get(
    "/api/v1/scans/{scan_id}/config-workspace",
    response_model=ConfigWorkspaceResponse,
    dependencies=[Depends(require_admin_access)],
)
def get_config_workspace(
    scan_id: str,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> ConfigWorkspaceResponse:
    http_response.headers["Cache-Control"] = "no-store"
    get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None or not isinstance(report.results, dict):
        raise HTTPException(status_code=409, detail="Tarama raporu henüz hazır değil.")

    revisions = db.scalars(
        select(ConfigRevision)
        .where(ConfigRevision.scan_id == scan_id)
        .order_by(desc(ConfigRevision.version_number), desc(ConfigRevision.created_at))
    ).all()

    return ConfigWorkspaceResponse(
        scan_id=scan_id,
        recommended_rules=[
            SafePatchRuleInfo(**r) for r in recommended_rules_from_report(report.results)
        ],
        all_safe_rules=[SafePatchRuleInfo(**r) for r in SAFE_PATCH_RULES.values()],
        revisions=[ConfigRevisionResponse.model_validate(rev) for rev in revisions],
    )


@app.post(
    "/api/v1/scans/{scan_id}/config-revisions/upload",
    response_model=ConfigRevisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def upload_config_revision(
    scan_id: str,
    payload: ConfigUploadRequest,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> ConfigRevisionResponse:
    http_response.headers["Cache-Control"] = "no-store"
    scan = get_authorized_scan(scan_id, x_domain_key, db)

    safe_name = _safe_filename(payload.filename)
    try:
        config_type = detect_config_type(safe_name, payload.config_type)
        clean_content = validate_config_content(payload.content, config_type)
    except ConfigPatchError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    latest = db.scalar(
        select(ConfigRevision)
        .where(ConfigRevision.scan_id == scan_id)
        .order_by(desc(ConfigRevision.version_number))
        .limit(1)
    )
    next_version = (latest.version_number + 1) if latest else 1

    revision = ConfigRevision(
        id=str(uuid4()),
        scan_id=scan.id,
        domain_id=scan.domain_id,
        filename=safe_name,
        config_type=config_type,
        version_number=next_version,
        action_type="original",
        parent_revision_id=latest.id if latest else None,
        sha256_hash=sha256_text(clean_content),
        applied_rules=[],
        diff_text="",
        content=clean_content,
    )
    db.add(revision)
    db.flush()
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="config_uploaded",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan.id,
        detail=f"Yapılandırma yedeği oluşturuldu: {safe_name} (v{next_version}, {config_type}).",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    db.refresh(revision)
    return ConfigRevisionResponse.model_validate(revision)


@app.post(
    "/api/v1/scans/{scan_id}/config-revisions/patch",
    response_model=ConfigRevisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def patch_config_revision(
    scan_id: str,
    payload: ConfigPatchRequest,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> ConfigRevisionResponse:
    http_response.headers["Cache-Control"] = "no-store"
    scan = get_authorized_scan(scan_id, x_domain_key, db)

    base_rev = db.get(ConfigRevision, payload.base_revision_id)
    if base_rev is None or base_rev.scan_id != scan.id:
        raise HTTPException(status_code=404, detail="Temel yapılandırma sürümü bulunamadı.")

    try:
        patched_content, applied_rules = apply_safe_config_patch(
            base_rev.content,
            base_rev.config_type,  # type: ignore[arg-type]
            payload.rule_ids,
        )
    except ConfigPatchError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not applied_rules or patched_content == base_rev.content:
        raise HTTPException(
            status_code=400,
            detail="Seçilen güvenli kurallar dosyada zaten tanımlı; yeni değişiklik gerekmedi.",
        )

    latest = db.scalar(
        select(ConfigRevision)
        .where(ConfigRevision.scan_id == scan_id)
        .order_by(desc(ConfigRevision.version_number))
        .limit(1)
    )
    next_version = (latest.version_number + 1) if latest else 2

    diff_text = build_unified_diff(
        base_rev.content,
        patched_content,
        from_label=f"{base_rev.filename} (v{base_rev.version_number})",
        to_label=f"{base_rev.filename} (v{next_version} - yamalı)",
    )

    new_rev = ConfigRevision(
        id=str(uuid4()),
        scan_id=scan.id,
        domain_id=scan.domain_id,
        filename=base_rev.filename,
        config_type=base_rev.config_type,
        version_number=next_version,
        action_type="patched",
        parent_revision_id=base_rev.id,
        sha256_hash=sha256_text(patched_content),
        applied_rules=applied_rules,
        diff_text=diff_text,
        content=patched_content,
    )
    db.add(new_rev)
    db.flush()
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="config_patched",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan.id,
        detail=(
            f"Güvenli yapılandırma yaması üretildi: {base_rev.filename} "
            f"(v{base_rev.version_number} -> v{next_version}, kurallar: {', '.join(applied_rules)})."
        ),
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    db.refresh(new_rev)
    return ConfigRevisionResponse.model_validate(new_rev)


@app.post(
    "/api/v1/scans/{scan_id}/config-revisions/{revision_id}/rollback",
    response_model=ConfigRevisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def rollback_config_revision(
    scan_id: str,
    revision_id: str,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> ConfigRevisionResponse:
    http_response.headers["Cache-Control"] = "no-store"
    scan = get_authorized_scan(scan_id, x_domain_key, db)

    target_rev = db.get(ConfigRevision, revision_id)
    if target_rev is None or target_rev.scan_id != scan.id:
        raise HTTPException(status_code=404, detail="Geri yüklenecek sürüm bulunamadı.")

    latest = db.scalar(
        select(ConfigRevision)
        .where(ConfigRevision.scan_id == scan_id)
        .order_by(desc(ConfigRevision.version_number))
        .limit(1)
    )
    next_version = (latest.version_number + 1) if latest else (target_rev.version_number + 1)
    prev_content = latest.content if latest else target_rev.content
    prev_ver_num = latest.version_number if latest else target_rev.version_number

    diff_text = build_unified_diff(
        prev_content,
        target_rev.content,
        from_label=f"{target_rev.filename} (v{prev_ver_num})",
        to_label=f"{target_rev.filename} (v{next_version} - v{target_rev.version_number} geri alımı)",
    )

    restored = ConfigRevision(
        id=str(uuid4()),
        scan_id=scan.id,
        domain_id=scan.domain_id,
        filename=target_rev.filename,
        config_type=target_rev.config_type,
        version_number=next_version,
        action_type="rollback",
        parent_revision_id=target_rev.id,
        sha256_hash=target_rev.sha256_hash,
        applied_rules=list(target_rev.applied_rules or []),
        diff_text=diff_text,
        content=target_rev.content,
    )
    db.add(restored)
    db.flush()
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="config_rollback",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan.id,
        detail=(
            f"Yapılandırma geri alındı (ISO 27002 A.8.19): {target_rev.filename} "
            f"(v{target_rev.version_number} -> v{next_version})."
        ),
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    db.refresh(restored)
    return ConfigRevisionResponse.model_validate(restored)


@app.get(
    "/api/v1/scans/{scan_id}/config-revisions/{revision_id}/download",
    dependencies=[Depends(require_admin_access)],
)
def download_config_revision(
    scan_id: str,
    revision_id: str,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    get_authorized_scan(scan_id, x_domain_key, db)
    rev = db.get(ConfigRevision, revision_id)
    if rev is None or rev.scan_id != scan_id:
        raise HTTPException(status_code=404, detail="Yapılandırma sürümü bulunamadı.")

    download_name = f"v{rev.version_number}-{rev.filename}"
    return PlainTextResponse(
        content=rev.content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{download_name}"'},
    )


# ================== HAM ANALİZ ÇIKTILARI & SSE ==================


@app.get("/api/v1/scans/{scan_id}/artifacts")
def list_scan_artifacts(
    scan_id: str,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    _: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None:
        raise HTTPException(status_code=409, detail="Tarama raporu henüz hazır değil.")

    engines = report.results.get("engines", [])
    return {
        "scan_id": scan_id,
        "artifacts": [
            {
                "tool_name": eng.get("tool_name"),
                "status": eng.get("status"),
                "findings_count": len(eng.get("findings", [])),
                "raw_summary": eng.get("raw_summary", {}),
            }
            for eng in engines
            if isinstance(eng, dict)
        ],
    }


@app.get("/api/v1/scans/{scan_id}/artifacts/{tool_name}")
def download_scan_artifact(
    scan_id: str,
    tool_name: str,
    http_request: Request,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    scan = get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None:
        raise HTTPException(status_code=409, detail="Tarama raporu henüz hazır değil.")

    engines = report.results.get("engines", [])
    matched = next(
        (eng for eng in engines if isinstance(eng, dict) and eng.get("tool_name") == tool_name),
        None,
    )
    if matched is None:
        raise HTTPException(status_code=404, detail=f"'{tool_name}' motoruna ait çıktı bulunamadı.")

    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="artifact_downloaded",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan_id,
        detail=f"{tool_name} motorunun ham çıktısı indirildi.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()

    content = json.dumps(matched, ensure_ascii=False, indent=2)
    return PlainTextResponse(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="bersez-{scan_id[:8]}-{tool_name}-raw.json"'
        },
    )


@app.get("/api/v1/scans/{scan_id}/artifacts-archive")
def download_all_artifacts_archive(
    scan_id: str,
    http_request: Request,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> Response:
    scan = get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None:
        raise HTTPException(status_code=409, detail="Tarama raporu henüz hazır değil.")

    engines = report.results.get("engines", [])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "ozet-rapor/rapor.json",
            json.dumps(report.results, ensure_ascii=False, indent=2),
        )
        for idx, eng in enumerate(engines, start=1):
            if not isinstance(eng, dict):
                continue
            raw_tool = str(eng.get("tool_name") or f"motor-{idx}").strip()
            safe_folder = "".join(
                ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in raw_tool
            )
            zf.writestr(
                f"{safe_folder}/{safe_folder}-ham.json",
                json.dumps(eng, ensure_ascii=False, indent=2),
            )
            raw_summary = eng.get("raw_summary")
            if isinstance(raw_summary, dict) and isinstance(raw_summary.get("raw_xml"), str):
                zf.writestr(f"{safe_folder}/{safe_folder}-ham.xml", raw_summary["raw_xml"])

    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="artifacts_archive_downloaded",
        outcome="allowed",
        hostname=urlsplit(scan.target_url).hostname,
        scan_id=scan_id,
        detail="Tüm motorlar için ayrı klasör ve ham dosya içeren arşiv indirildi.",
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="bersez-{scan_id[:8]}-motor-arsivi.zip"'
        },
    )


@app.get(
    "/api/v1/scans/{scan_id}/events",
    dependencies=[Depends(require_admin_access)],
)
def scan_events(
    scan_id: str,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    get_authorized_scan(scan_id, x_domain_key, db)

    def event_stream():
        last_payload = None
        while True:
            with SessionLocal() as session:
                scan = session.get(Scan, scan_id)
                if scan is None:
                    yield 'event: error\ndata: {"detail":"Tarama işi bulunamadı."}\n\n'
                    return

                payload = ScanResponse.model_validate(scan).model_dump(mode="json")
                encoded = json.dumps(payload, ensure_ascii=False)
                is_terminal = scan.status in {"completed", "blocked", "failed"}
                if encoded != last_payload:
                    yield f"event: status\ndata: {encoded}\n\n"
                    last_payload = encoded

            if is_terminal:
                return

            yield ": keep-alive\n\n"
            time.sleep(1)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )