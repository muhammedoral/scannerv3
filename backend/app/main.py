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
from app.database import Base, SessionLocal, engine, get_db
from app.domain_verification import (
    DNS_RECORD_PREFIX,
    check_dns_txt_ownership,
    issue_dns_challenge,
    issue_owner_key,
    owner_key_matches,
)
from app.models import AuditLog, Domain, DomainAccess, Scan, ScanReport
from app.notifier import normalize_email, send_scan_notification
from app.rate_limits import (
    DAILY_SCAN_LIMIT,
    DAILY_SCAN_WINDOW_SECONDS,
    enforce_rate_limits,
)
from app.schemas import (
    DomainChallengeRequest,
    DomainChallengeResponse,
    LabChallengeRequest,
    ScanCreateRequest,
    ScanReportResponse,
    ScanResponse,
    VerifyDomainResponse,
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
DNS_CHALLENGE_TTL_HOURS = 24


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
    *,
    require_dns: bool,
) -> DomainChallengeResponse:
    now = datetime.now(timezone.utc)
    domain = db.scalar(select(Domain).where(Domain.hostname == hostname))
    if domain is None:
        domain = Domain(
            id=str(uuid4()),
            hostname=hostname,
            verified_at=None if require_dns else now,
        )
        db.add(domain)
        db.flush()

    access = db.get(DomainAccess, domain.id)
    if access is None:
        access = DomainAccess(domain_id=domain.id)
        db.add(access)
        db.flush()

    key_matches = owner_key_matches(owner_key, access.owner_key_hash)

    # DNS doğrulaması kapalıysa (veya lab hedefiyse) doğrudan onayla
    if not require_dns:
        domain.verified_at = domain.verified_at or now
        domain.verification_token_hash = None
        domain.challenge_expires_at = None
        if not key_matches:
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

    # Aynı sahip anahtarıyla daha önce DNS doğrulaması yapılmışsa tekrar sorma
    if domain.verified_at is not None and key_matches:
        db.commit()
        return DomainChallengeResponse(
            id=domain.id,
            hostname=domain.hostname,
            verified=True,
            owner_key=owner_key,
        )

    # Yeni veya farklı oturum için DNS TXT sahiplik challenge'ı üret
    if not key_matches:
        owner_key, owner_key_hash = issue_owner_key()
        access.owner_key_hash = owner_key_hash
        access.pending_owner_key_hash = None

    record_name, token_value, token_hash = issue_dns_challenge(hostname)
    expires_at = now + timedelta(hours=DNS_CHALLENGE_TTL_HOURS)
    domain.verified_at = None
    domain.verification_token_hash = token_hash
    domain.challenge_expires_at = expires_at
    db.commit()

    return DomainChallengeResponse(
        id=domain.id,
        hostname=domain.hostname,
        verified=False,
        dns_record_name=record_name,
        dns_record_value=token_value,
        expires_at=expires_at,
        owner_key=owner_key,
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    cols = {col["name"] for col in inspect(engine).get_columns("scans")}
    if "notify_email" not in cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE scans ADD COLUMN notify_email VARCHAR(255)"))
    yield


app = FastAPI(title="BERSEZ API", version="1.4.0", lifespan=lifespan)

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
    require_dns = settings.domain_verification_required and not is_lab_target_url(target_url)
    challenge = _create_domain_challenge_record(
        hostname,
        request.owner_key,
        db,
        require_dns=require_dns,
    )
    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="challenge_created",
        outcome="allowed",
        hostname=hostname,
        detail=(
            "DNS TXT sahiplik doğrulama kaydı oluşturuldu."
            if not challenge.verified
            else "Doğrulanmış hedef oturumu hazırlandı."
        ),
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
    challenge = _create_domain_challenge_record(
        LAB_TARGET_HOSTNAME,
        lab_request.owner_key,
        db,
        require_dns=False,
    )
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


@app.post(
    "/api/v1/domains/{domain_id}/verify",
    response_model=VerifyDomainResponse,
)
def verify_domain(
    domain_id: str,
    http_request: Request,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    admin_key: str = Depends(require_admin_access),
    db: Session = Depends(get_db),
) -> VerifyDomainResponse:
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Alan adı doğrulama kaydı bulunamadı.")

    try:
        target_url, _ = resolve_scan_target(
            domain.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    access = db.get(DomainAccess, domain.id)
    if access is None or not owner_key_matches(x_domain_key, access.owner_key_hash):
        raise HTTPException(status_code=403, detail="Alan adı erişim anahtarı geçersiz.")

    enforce_rate_limits(
        (
            ("verify-ip", request_ip(http_request), 200, 3600),
            ("verify-domain", domain.id, 100, 3600),
        )
    )

    if domain.verified_at is not None:
        return VerifyDomainResponse(id=domain.id, hostname=domain.hostname, verified=True)

    require_dns = settings.domain_verification_required and not is_lab_target_url(target_url)
    if require_dns:
        now = datetime.now(timezone.utc)
        if domain.challenge_expires_at is not None:
            exp = (
                domain.challenge_expires_at
                if domain.challenge_expires_at.tzinfo is not None
                else domain.challenge_expires_at.replace(tzinfo=timezone.utc)
            )
            if exp < now:
                raise HTTPException(
                    status_code=400,
                    detail="DNS doğrulama kodunun süresi doldu. Hedefi yeniden hazırlayıp yeni TXT kaydı alın.",
                )

        if not check_dns_txt_ownership(domain.hostname, domain.verification_token_hash):
            record_audit_event(
                db,
                request=http_request,
                actor_token=admin_key,
                action="domain_verify_failed",
                outcome="blocked",
                hostname=domain.hostname,
                detail="DNS TXT kaydı eşleşmedi veya henüz yayılmadı.",
                jsonl_path=AUDIT_JSONL_PATH,
            )
            db.commit()
            raise HTTPException(
                status_code=400,
                detail=(
                    f"'{DNS_RECORD_PREFIX}.{domain.hostname}' için beklenen TXT kaydı bulunamadı. "
                    "DNS panelinizden kaydı ekleyip yayılması için 1–2 dakika bekledikten sonra tekrar deneyin."
                ),
            )

    domain.verified_at = datetime.now(timezone.utc)
    domain.verification_token_hash = None
    domain.challenge_expires_at = None

    record_audit_event(
        db,
        request=http_request,
        actor_token=admin_key,
        action="domain_verified",
        outcome="allowed",
        hostname=domain.hostname,
        detail=(
            "Alan adı sahipliği DNS TXT kaydı ile doğrulandı."
            if require_dns
            else "Alan adı doğrulaması politikaya göre onaylandı."
        ),
        jsonl_path=AUDIT_JSONL_PATH,
    )
    db.commit()
    return VerifyDomainResponse(id=domain.id, hostname=domain.hostname, verified=True)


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
                "security_score": rep.results.get("security_score"),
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

    require_dns = settings.domain_verification_required and not is_lab_target_url(target_url)
    if require_dns and domain.verified_at is None:
        raise HTTPException(
            status_code=403,
            detail="Tarama başlatmadan önce DNS TXT kaydı ile alan adı sahipliğini doğrulamalısınız.",
        )
    if not require_dns and domain.verified_at is None:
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

    scan = Scan(
        id=str(uuid4()),
        domain_id=domain.id,
        target_url=target_url,
        notify_email=notify_email,
        authorization_confirmed=True,
        status="queued",
        progress=0,
        message="Tam tarama işi (11 motor) kuyruğa alındı; denetim kaydı oluşturuldu.",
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
        detail=f"Tam tarama başlatıldı ({target_url}) — tüm 11 motor, alıcı: {notify_email}.",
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