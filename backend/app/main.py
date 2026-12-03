import hmac
import json
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from kombu.exceptions import OperationalError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, SessionLocal, engine, get_db
from app.domain_verification import (
    issue_owner_key,
    owner_key_matches,
)
from app.models import Domain, DomainAccess, Scan, ScanReport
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


def require_admin_access(
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> None:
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


def request_ip(request: Request) -> str:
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


def _create_domain_challenge_record(
    hostname: str,
    owner_key: str | None,
    db: Session,
) -> DomainChallengeResponse:
    domain = db.scalar(select(Domain).where(Domain.hostname == hostname))
    if domain is None:
        domain = Domain(
            id=str(uuid4()),
            hostname=hostname,
            verified_at=datetime.now(timezone.utc),
        )
        db.add(domain)
        db.flush()
    else:
        domain.verified_at = domain.verified_at or datetime.now(timezone.utc)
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


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="ScannerV3 API", version="1.0.0", lifespan=lifespan)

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


@app.get("/api/v1/auth/check", dependencies=[Depends(require_admin_access)])
def check_admin_auth() -> dict[str, bool]:
    return {"authenticated": True}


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
    dependencies=[Depends(require_admin_access)],
)
def create_domain_challenge(
    request: DomainChallengeRequest,
    http_request: Request,
    http_response: Response,
    db: Session = Depends(get_db),
) -> DomainChallengeResponse:
    http_response.headers["Cache-Control"] = "no-store"
    try:
        target_url, _ = resolve_scan_target(
            request.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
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
    return _create_domain_challenge_record(hostname, request.owner_key, db)


@app.post(
    "/api/v1/lab/verification-challenges",
    response_model=DomainChallengeResponse,
    dependencies=[Depends(require_admin_access)],
)
def create_lab_challenge(
    lab_request: LabChallengeRequest,
    http_request: Request,
    http_response: Response,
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
    return _create_domain_challenge_record(
        LAB_TARGET_HOSTNAME,
        lab_request.owner_key,
        db,
    )


@app.post(
    "/api/v1/domains/{domain_id}/verify",
    response_model=VerifyDomainResponse,
    dependencies=[Depends(require_admin_access)],
)
def verify_domain(
    domain_id: str,
    http_request: Request,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> VerifyDomainResponse:
    domain = db.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Alan adı doğrulama kaydı bulunamadı.")

    try:
        resolve_scan_target(
            domain.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    access = db.get(DomainAccess, domain.id)
    if access is None:
        raise HTTPException(status_code=403, detail="Alan adı doğrulama anahtarı bulunamadı.")

    if not (domain.verified_at and owner_key_matches(x_domain_key, access.owner_key_hash)):
        raise HTTPException(
            status_code=403,
            detail="Hedef anahtarı geçersiz veya hedef henüz doğrulanmadı.",
        )

    enforce_rate_limits(
        (
            ("verify-ip", request_ip(http_request), 200, 3600),
            ("verify-domain", domain.id, 100, 3600),
        )
    )
    return VerifyDomainResponse(id=domain.id, hostname=domain.hostname, verified=True)


@app.post(
    "/api/v1/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_admin_access)],
)
def create_scan(
    request: ScanCreateRequest,
    http_request: Request,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> ScanResponse:
    http_response.headers["Cache-Control"] = "no-store"
    if not request.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Tarama için hedef üzerinde yetkiniz olduğunu onaylamalısınız.",
        )

    domain = db.get(Domain, request.domain_id)
    if domain is None or domain.verified_at is None:
        raise HTTPException(
            status_code=403,
            detail="Tarama başlatmadan önce alan adının sahipliğini doğrulayın.",
        )
    access = db.get(DomainAccess, domain.id)
    if access is None or not owner_key_matches(x_domain_key, access.owner_key_hash):
        raise HTTPException(
            status_code=403,
            detail="Bu doğrulanmış alan adının sahibi olduğunuzu kanıtlayan anahtar geçersiz.",
        )

    active_scan = db.scalar(
        select(Scan.id)
        .where(Scan.domain_id == domain.id, Scan.status.in_(("queued", "running")))
        .limit(1)
    )
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Bu alan adı için zaten çalışan bir tarama işi var.",
        )

    try:
        target_url, _ = resolve_scan_target(
            domain.hostname,
            lab_mode_enabled=settings.lab_mode_enabled,
        )
    except TargetPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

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
        authorization_confirmed=True,
        status="queued",
        progress=0,
        message="Tarama işi kuyruğa alındı.",
    )
    db.add(scan)
    db.flush()
    db.commit()
    db.refresh(scan)

    try:
        prepare_scan.delay(scan.id)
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
    dependencies=[Depends(require_admin_access)],
)
def get_scan_report(
    scan_id: str,
    http_response: Response,
    x_domain_key: str = Header(alias="X-Domain-Key"),
    db: Session = Depends(get_db),
) -> ScanReportResponse:
    http_response.headers["Cache-Control"] = "no-store"
    get_authorized_scan(scan_id, x_domain_key, db)
    report = db.get(ScanReport, scan_id)
    if report is None:
        raise HTTPException(
            status_code=409,
            detail="Tarama raporu henüz hazır değil.",
        )
    return ScanReportResponse.model_validate(report.results)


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
                    yield "event: error\ndata: {\"detail\":\"Tarama işi bulunamadı.\"}\n\n"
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