from __future__ import annotations

import asyncio
import csv
import io
import uuid
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi import Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    verify_session_token,
)
from app.cluster import build_cluster_analysis
from app.config import BASE_DIR
from app.dossier import (
    build_claims_and_scoring,
    render_dossier_pdf_bytes,
    render_printable_dossier_html,
)
from app.forensics import SCREENSHOT_DIR, run_deep_forensics
from app.hunter import DEFAULT_HUNT_KEYWORDS, run_auto_hunt
from app.netra_ai import analyze_with_netra, is_netra_configured
from app.scanner import ScanOptions, run_batch_scan
from app.security import (
    SecurityWAFMiddleware,
    clear_failed_logins,
    get_client_ip,
    record_failed_login,
)
from app.storage import VALID_CLAIM_STATUSES, ScannerStore
from app.validator import validate_and_canonicalize

STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="GarudaWatch",
    version="2.1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
store = ScannerStore()
app.add_middleware(SecurityWAFMiddleware, store_getter=lambda: store)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=40)
    password: str = Field(..., min_length=1, max_length=200)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=6, max_length=128)


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=6, max_length=128)


class ValidateRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=2000)


class ScanRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1, max_length=500)
    concurrency: int = Field(default=8, ge=1, le=20)
    timeout_seconds: float = Field(default=12.0, ge=2.0, le=30.0)
    check_cloaking: bool = True
    discover_outbound: bool = False
    max_discovered_per_seed: int = Field(default=8, ge=1, le=30)
    discover_subdomains_crt: bool = False
    check_sitemap: bool = False
    proxy_url: str | None = None
    request_delay_ms: int = Field(default=0, ge=0, le=5000)


class ManualFindingRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=400)
    severity: str = Field(default="HIGH", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    category: str = Field(default="Judol Aktif", min_length=2, max_length=80)
    description: str = Field(..., min_length=3, max_length=1000)
    claim_status: str = Field(default="pending_review")
    team_notes: str = Field(default="", max_length=500)


class ImportClaimedRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=2000)
    claim_status: str = Field(default="pending_review")
    note: str = Field(default="Sinkronisasi entri sudah disubmit tim", max_length=300)


class ClaimUpdateRequest(BaseModel):
    claim_status: str
    team_notes: str | None = None


class BulkStatusRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=500)
    claim_status: str


class HuntRequest(BaseModel):
    keywords: list[str] = Field(default_factory=lambda: list(DEFAULT_HUNT_KEYWORDS[:4]), max_length=10)
    tlds: list[str] = Field(default_factory=lambda: ["*", ".com", ".co.id", ".go.id"], max_length=13)
    seed_domains: list[str] = Field(default_factory=list, max_length=25)
    max_targets: int = Field(default=35, ge=1, le=120)
    probe_injection_paths: bool = True
    check_cloaking: bool = True
    discover_outbound: bool = True


class UnbanRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)


class ForensicsRequest(BaseModel):
    take_screenshots: bool = True
    use_ai: bool = True


class DossierUpdateRequest(BaseModel):
    submission_id: str | None = Field(default=None, max_length=40)
    team_name: str | None = Field(default=None, max_length=80)
    contact_email: str | None = Field(default=None, max_length=120)
    category_claim: str | None = Field(default=None, max_length=40)
    extra_domains: list[str] | None = Field(default=None, max_length=30)
    abuse_tickets: list[dict[str, Any]] | None = Field(default=None, max_length=10)
    closing_notes: str | None = Field(default=None, max_length=1000)


def get_current_user(request: Request) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = verify_session_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Silakan login terlebih dahulu.")
    return user


def require_leader(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user.get("role") != "leader":
        raise HTTPException(
            status_code=403,
            detail="Akses ditolak: aksi ini khusus Ketua Tim (Simon).",
        )
    return user


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="UI not found")
    return FileResponse(index_path)


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


# ---- Auth Endpoints ----
@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    ip = get_client_ip(request)
    user = store.authenticate_user(req.username, req.password)
    if not user:
        banned = record_failed_login(store, ip, req.username)
        if banned:
            raise HTTPException(
                status_code=403,
                detail="Terlalu banyak percobaan login gagal. IP Anda diblokir sementara (30 menit).",
            )
        raise HTTPException(status_code=401, detail="Username atau password salah.")
    clear_failed_logins(ip)
    token = create_session_token(user["username"], user["display_name"], user["role"])
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )
    return {"user": user}


@app.post("/api/auth/logout")
async def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
async def auth_me(request: Request) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = verify_session_token(token)
    return {"authenticated": bool(user), "user": user}


@app.post("/api/auth/change-password")
async def change_password(
    req: ChangePasswordRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, bool]:
    ok_auth = store.authenticate_user(user["username"], req.current_password)
    if not ok_auth:
        raise HTTPException(status_code=400, detail="Password lama tidak cocok.")
    store.update_password(user["username"], req.new_password)
    return {"ok": True}


@app.get("/api/users")
async def list_team_users(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"users": store.list_users(), "current_user": user}


@app.post("/api/users/{username}/reset-password")
async def reset_member_password(
    username: str,
    req: ResetPasswordRequest,
    _leader: dict[str, Any] = Depends(require_leader),
) -> dict[str, bool]:
    ok = store.update_password(username, req.new_password)
    if not ok:
        raise HTTPException(status_code=404, detail="Anggota tidak ditemukan.")
    return {"ok": True}


# ---- Validation & Scanning ----
@app.post("/api/validate")
async def validate_urls(
    req: ValidateRequest,
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    results = []
    seen_batch: set[str] = set()
    for raw in req.urls:
        v = validate_and_canonicalize(raw)
        d = v.to_dict()
        existing = store.get_by_canonical(v.canonical_url) if v.canonical_url else None
        in_batch_dup = bool(v.canonical_url and v.canonical_url in seen_batch)
        if v.canonical_url:
            seen_batch.add(v.canonical_url)
        d["duplicate_in_batch"] = in_batch_dup
        d["existing_claim"] = (
            {
                "id": existing["id"],
                "claim_status": existing["claim_status"],
                "claimed_by": existing["claimed_by"],
                "reported_by": existing["reported_by"],
                "severity": existing["severity"],
                "updated_at": existing["updated_at"],
            }
            if existing
            else None
        )
        results.append(d)
    return {"results": results}


@app.post("/api/scan")
async def start_scan(
    req: ScanRequest,
    wait: bool = Query(default=False),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    cleaned_targets = [t.strip() for t in req.targets if t and t.strip()]
    if not cleaned_targets:
        raise HTTPException(status_code=400, detail="Minimal satu URL atau domain harus diisi.")

    job_id = str(uuid.uuid4())[:12]
    actor = user["display_name"]
    store.create_job(job_id=job_id, total=len(cleaned_targets), created_by=actor)

    opts = ScanOptions(
        concurrency=req.concurrency,
        timeout_seconds=req.timeout_seconds,
        check_cloaking=req.check_cloaking,
        discover_outbound=req.discover_outbound,
        max_discovered_per_seed=req.max_discovered_per_seed,
        discover_subdomains_crt=req.discover_subdomains_crt,
        check_sitemap=req.check_sitemap,
        proxy_url=req.proxy_url.strip() if req.proxy_url and req.proxy_url.strip() else None,
        request_delay_ms=req.request_delay_ms,
    )

    recent_items: list[dict[str, Any]] = []

    async def _run() -> None:
        try:
            async def on_item(res, completed: int, total: int) -> None:
                saved, _ = store.upsert_finding(res.to_dict(), reported_by=actor)
                recent_items.append(saved)
                store.update_job(
                    job_id,
                    completed=completed,
                    total=total,
                    recent_items=recent_items,
                )

            await run_batch_scan(cleaned_targets, opts, on_result=on_item)
            store.update_job(job_id, status="completed", recent_items=recent_items)
        except Exception as exc:
            store.update_job(job_id, status="failed", error=str(exc))

    if wait:
        await _run()
        job = store.get_job(job_id) or {}
        return {
            "job_id": job_id,
            "status": job.get("status", "completed"),
            "completed": job.get("completed", 0),
            "total": job.get("total", len(cleaned_targets)),
            "items": recent_items,
            "error": job.get("error"),
        }

    asyncio.create_task(_run())
    return {
        "job_id": job_id,
        "status": "running",
        "completed": 0,
        "total": len(cleaned_targets),
    }


@app.get("/api/scan/{job_id}")
async def get_scan_job(
    job_id: str,
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job scan tidak ditemukan.")
    return job


# ---- Findings, Manual Entry, Atomic Claim & Report ----
@app.get("/api/findings")
async def get_findings(
    severity: str | None = Query(default=None),
    claim_status: str | None = Query(default=None),
    valid_only: bool = Query(default=False),
    search: str | None = Query(default=None),
    member: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    items = store.list_findings(
        severity=severity,
        claim_status=claim_status,
        valid_only=valid_only,
        search=search,
        member=member,
        limit=limit,
    )
    return {"items": items, "stats": store.get_stats()}


@app.post("/api/findings/manual")
async def create_manual_finding(
    req: ManualFindingRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if req.claim_status not in VALID_CLAIM_STATUSES:
        raise HTTPException(status_code=400, detail="claim_status tidak valid.")
    v = validate_and_canonicalize(req.url)
    if not v.is_valid or not v.canonical_url or not v.submit_url:
        raise HTTPException(
            status_code=400,
            detail=f"URL tidak lolos aturan hackathon: {'; '.join(v.reasons)}",
        )

    existing = store.get_by_canonical(v.canonical_url)
    if existing and existing["claim_status"] in ("pending_review", "valid"):
        holder = existing["claimed_by"] or "tim"
        raise HTTPException(
            status_code=409,
            detail=f"Link '{v.canonical_url}' sudah ada & diklaim oleh {holder} ({existing['claim_status']}).",
        )

    score_map = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 45, "LOW": 20}
    actor = user["display_name"]
    payload = {
        "raw_input": req.url.strip(),
        "source": "manual",
        "is_valid_rule": True,
        "rule_reasons": [],
        "submit_url": v.submit_url,
        "canonical_url": v.canonical_url,
        "host": v.host,
        "status_code": None,
        "final_url": v.submit_url,
        "elapsed_ms": 0,
        "score": score_map.get(req.severity, 70),
        "severity": req.severity,
        "category": req.category,
        "description": f"[{req.severity} - {req.category}] (Input Manual oleh {actor}). {req.description.strip()}",
        "title": "Input Manual Anggota",
        "meta_description": "",
        "matched_signals": [{"label": "verifikasi manual anggota", "category": "manual", "weight": 70, "location": "manual"}],
        "redirect_chain": [],
        "cloaking_detected": False,
        "is_public_institution_compromise": False,
        "discovered_links": [],
        "evidence_snippet": req.description.strip()[:360],
    }
    saved, _ = store.upsert_finding(
        payload,
        reported_by=actor,
        initial_claim_status=req.claim_status,
        claimed_by=actor,
        team_notes=req.team_notes.strip(),
        is_manual=True,
    )
    return {"item": saved, "stats": store.get_stats()}


@app.post("/api/findings/import-claimed")
async def import_claimed_urls(
    req: ImportClaimedRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if req.claim_status not in VALID_CLAIM_STATUSES:
        raise HTTPException(status_code=400, detail="claim_status tidak valid.")

    actor = user["display_name"]
    imported = 0
    skipped_invalid = 0
    already_claimed = 0

    for raw in req.urls:
        line = raw.strip()
        if not line:
            continue
        v = validate_and_canonicalize(line)
        if not v.is_valid or not v.canonical_url or not v.submit_url:
            skipped_invalid += 1
            continue
        existing = store.get_by_canonical(v.canonical_url)
        if existing:
            if existing["claim_status"] in ("pending_review", "valid"):
                already_claimed += 1
            else:
                store.update_claim_status(
                    existing["id"],
                    req.claim_status,
                    team_notes=req.note,
                    actor_name=actor,
                )
                imported += 1
            continue

        payload = {
            "raw_input": line,
            "source": "import",
            "is_valid_rule": True,
            "rule_reasons": [],
            "submit_url": v.submit_url,
            "canonical_url": v.canonical_url,
            "host": v.host,
            "status_code": None,
            "final_url": v.submit_url,
            "elapsed_ms": 0,
            "score": 70,
            "severity": "HIGH",
            "category": "Sudah Disubmit (Import Tim)",
            "description": f"[HIGH] Diimport oleh {actor} sebagai entri berstatus '{req.claim_status}' untuk mencegah duplikat tim.",
            "title": "",
            "meta_description": "",
            "matched_signals": [],
            "redirect_chain": [],
            "cloaking_detected": False,
            "is_public_institution_compromise": False,
            "discovered_links": [],
            "evidence_snippet": "",
        }
        store.upsert_finding(
            payload,
            reported_by=actor,
            initial_claim_status=req.claim_status,
            claimed_by=actor,
            team_notes=req.note,
            is_manual=True,
        )
        imported += 1

    return {
        "imported": imported,
        "already_claimed": already_claimed,
        "skipped_invalid": skipped_invalid,
        "stats": store.get_stats(),
    }


@app.post("/api/findings/{finding_id}/claim")
async def claim_finding(
    finding_id: int,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    actor = user["display_name"]
    item, conflict = store.atomic_claim_finding(finding_id, actor)
    if conflict == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    if conflict:
        raise HTTPException(status_code=409, detail=conflict)
    return {"item": item, "stats": store.get_stats()}


@app.post("/api/findings/bulk-status")
async def bulk_status_update(
    req: BulkStatusRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if req.claim_status not in VALID_CLAIM_STATUSES:
        raise HTTPException(status_code=400, detail="claim_status tidak valid.")
    updated = store.bulk_update_status(req.ids, req.claim_status, actor_name=user["display_name"])
    return {"updated": updated, "stats": store.get_stats()}


@app.patch("/api/findings/{finding_id}")
async def update_finding(
    finding_id: int,
    req: ClaimUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if req.claim_status not in VALID_CLAIM_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"claim_status harus salah satu dari: {', '.join(VALID_CLAIM_STATUSES)}",
        )
    updated = store.update_claim_status(
        finding_id,
        req.claim_status,
        req.team_notes,
        actor_name=user["display_name"],
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    return {"item": updated, "stats": store.get_stats()}


@app.delete("/api/findings/{finding_id}")
async def remove_finding(
    finding_id: int,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    existing = store.get_by_id(finding_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    if user["role"] != "leader" and existing["reported_by"] not in ("", user["display_name"]):
        raise HTTPException(
            status_code=403,
            detail="Hanya Ketua (Simon) atau pelapor asli yang boleh menghapus temuan ini.",
        )
    store.delete_finding(finding_id)
    return {"deleted": True, "stats": store.get_stats()}


@app.delete("/api/findings")
async def clear_findings(
    _leader: dict[str, Any] = Depends(require_leader),
) -> dict[str, Any]:
    deleted = store.clear_all()
    return {"deleted_count": deleted, "stats": store.get_stats()}


@app.get("/api/stats")
async def get_stats(
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return store.get_stats()


@app.get("/api/report")
async def get_team_report(
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return store.get_team_report()


@app.get("/api/backup")
async def download_backup(
    _leader: dict[str, Any] = Depends(require_leader),
) -> FileResponse:
    if not store.db_path.exists():
        raise HTTPException(status_code=404, detail="Database belum tersedia.")
    return FileResponse(
        store.db_path,
        media_type="application/octet-stream",
        filename="garudawatch_backup.db",
    )


@app.post("/api/hunt")
async def start_auto_hunt(
    req: HuntRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    actor = user["display_name"]
    job_id = str(uuid.uuid4())[:12]
    store.create_job(job_id=job_id, total=1, created_by=actor)

    opts = ScanOptions(
        concurrency=8,
        timeout_seconds=12.0,
        check_cloaking=req.check_cloaking,
        discover_outbound=req.discover_outbound,
        max_discovered_per_seed=6,
    )

    async def _run_hunt_job() -> None:
        recent_items: list[dict[str, Any]] = []
        try:
            targets = await run_auto_hunt(
                keywords=req.keywords,
                tlds=req.tlds,
                seed_domains=req.seed_domains,
                max_targets=req.max_targets,
                probe_injection_paths=req.probe_injection_paths,
            )
            if not targets:
                store.update_job(job_id, status="completed", completed=0, total=0, recent_items=[])
                return
            store.update_job(job_id, total=len(targets))

            async def on_item(res, completed: int, total: int) -> None:
                saved, _ = store.upsert_finding(res.to_dict(), reported_by=actor)
                recent_items.append(saved)
                store.update_job(
                    job_id,
                    completed=completed,
                    total=total,
                    recent_items=recent_items,
                )

            await run_batch_scan(targets, opts, on_result=on_item)
            store.update_job(job_id, status="completed", recent_items=recent_items)
        except Exception as exc:
            store.update_job(job_id, status="failed", error=str(exc))

    asyncio.create_task(_run_hunt_job())
    return {"job_id": job_id, "status": "running", "completed": 0, "total": 1}


@app.get("/api/security")
async def get_security_events(
    _leader: dict[str, Any] = Depends(require_leader),
) -> dict[str, Any]:
    return store.list_security_status()


@app.post("/api/security/unban")
async def unban_ip(
    req: UnbanRequest,
    _leader: dict[str, Any] = Depends(require_leader),
) -> dict[str, Any]:
    ok = store.unban_ip(req.ip.strip())
    return {"unbanned": ok}


# ---- Dossier, Forensics & claims.json Endpoints ----
def _assemble_dossier_bundle(finding: dict[str, Any], dossier_row: dict[str, Any] | None) -> dict[str, Any]:
    meta = dossier_row or {
        "finding_id": finding["id"],
        "submission_id": f"SUB-{finding['id']:06d}",
        "team_name": "Tim Simon",
        "contact_email": "ketua@example.com",
        "category_claim": "judol",
        "extra_domains": [],
        "abuse_tickets": [],
        "closing_notes": "",
        "forensics": {},
        "cluster": {},
    }
    forensics = meta.get("forensics") or {}
    if not forensics:
        forensics = {
            "collected_at": finding.get("updated_at"),
            "seed_domain": finding.get("host") or finding.get("canonical_url") or "",
            "submit_url": finding.get("submit_url") or finding.get("raw_input"),
            "final_url": finding.get("final_url") or finding.get("submit_url"),
            "http_status": finding.get("status_code"),
            "headers": {},
            "dns": {"a_records": [], "ns_records": []},
            "asn": {},
            "rdap": {},
            "tls": {},
            "favicon_mmh3": None,
            "urlscan_permalink": "",
            "redirect_hops": [{"hop": 1, "url": finding.get("submit_url"), "status": finding.get("status_code")}],
            "trackers": {},
            "gambling_elements": {},
            "payments": {},
            "mirror_links": finding.get("discovered_links") or [],
            "apk_links": [],
            "public_checks": [],
            "screenshots": [],
        }

    cluster = meta.get("cluster") or {}
    if not cluster or not cluster.get("cluster_id"):
        others = store.list_other_dossiers(finding["id"])
        cluster = build_cluster_analysis(
            forensics.get("seed_domain") or finding.get("host") or "",
            forensics,
            other_dossiers=others,
            extra_domains=meta.get("extra_domains") or [],
        )

    scoring = build_claims_and_scoring(finding, meta, forensics, cluster)
    return {
        "finding": finding,
        "meta": meta,
        "forensics": forensics,
        "cluster": cluster,
        "scoring": scoring,
    }


@app.post("/api/findings/{finding_id}/forensics")
async def run_finding_forensics(
    finding_id: int,
    req: ForensicsRequest = ForensicsRequest(),
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    target_url = finding.get("submit_url") or finding.get("raw_input")
    try:
        forensics = await run_deep_forensics(
            finding_id, target_url, take_screenshots=req.take_screenshots
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req.use_ai and is_netra_configured():
        ai_res = await analyze_with_netra(finding, forensics)
        if ai_res:
            forensics["ai_analysis"] = ai_res

    existing = store.get_dossier(finding_id)
    extra_domains = (existing or {}).get("extra_domains") or []
    others = store.list_other_dossiers(finding_id)
    cluster = build_cluster_analysis(
        forensics["seed_domain"],
        forensics,
        other_dossiers=others,
        extra_domains=extra_domains,
    )
    saved = store.upsert_dossier(
        finding_id,
        forensics=forensics,
        cluster=cluster,
    )
    return _assemble_dossier_bundle(finding, saved)


@app.post("/api/findings/{finding_id}/ai-analyze")
async def run_finding_ai(
    finding_id: int,
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    if not is_netra_configured():
        raise HTTPException(status_code=400, detail="NETRA_API_KEY belum dikonfigurasi di server.")
    bundle = _assemble_dossier_bundle(finding, store.get_dossier(finding_id))
    forensics = bundle["forensics"]
    ai_res = await analyze_with_netra(finding, forensics)
    if not ai_res:
        raise HTTPException(status_code=502, detail="Gagal menghubungi Netra Runtime AI.")
    forensics["ai_analysis"] = ai_res
    saved = store.upsert_dossier(finding_id, forensics=forensics)
    return _assemble_dossier_bundle(finding, saved)


@app.get("/api/findings/{finding_id}/dossier")
async def get_finding_dossier(
    finding_id: int,
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    dossier_row = store.get_dossier(finding_id)
    return _assemble_dossier_bundle(finding, dossier_row)


@app.patch("/api/findings/{finding_id}/dossier")
async def update_finding_dossier(
    finding_id: int,
    req: DossierUpdateRequest,
    _user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    existing = store.get_dossier(finding_id)
    forensics = (existing or {}).get("forensics") or {}
    extra = req.extra_domains if req.extra_domains is not None else ((existing or {}).get("extra_domains") or [])
    seed_dom = forensics.get("seed_domain") or finding.get("host") or finding.get("canonical_url") or ""
    cluster = build_cluster_analysis(
        seed_dom,
        forensics,
        other_dossiers=store.list_other_dossiers(finding_id),
        extra_domains=extra,
    )
    saved = store.upsert_dossier(
        finding_id,
        submission_id=req.submission_id,
        team_name=req.team_name,
        contact_email=req.contact_email,
        category_claim=req.category_claim,
        extra_domains=req.extra_domains,
        abuse_tickets=req.abuse_tickets,
        closing_notes=req.closing_notes,
        cluster=cluster,
    )
    return _assemble_dossier_bundle(finding, saved)


@app.get("/api/findings/{finding_id}/claims.json")
async def download_claims_json(
    finding_id: int,
    _user: dict[str, Any] = Depends(get_current_user),
):
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    bundle = _assemble_dossier_bundle(finding, store.get_dossier(finding_id))
    cj = bundle["scoring"]["claims_json"]
    return JSONResponse(
        content=cj,
        headers={"Content-Disposition": f'attachment; filename="claims_{cj["submission_id"]}.json"'},
    )


@app.get("/api/findings/{finding_id}/dossier/print", response_class=HTMLResponse)
async def print_dossier_html(
    finding_id: int,
    _user: dict[str, Any] = Depends(get_current_user),
):
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    bundle = _assemble_dossier_bundle(finding, store.get_dossier(finding_id))
    html_doc = render_printable_dossier_html(
        bundle["finding"],
        bundle["meta"],
        bundle["forensics"],
        bundle["cluster"],
        bundle["scoring"],
    )
    return HTMLResponse(content=html_doc)


@app.get("/api/findings/{finding_id}/dossier.pdf")
async def download_dossier_pdf(
    finding_id: int,
    _user: dict[str, Any] = Depends(get_current_user),
):
    finding = store.get_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    bundle = _assemble_dossier_bundle(finding, store.get_dossier(finding_id))
    html_doc = render_printable_dossier_html(
        bundle["finding"],
        bundle["meta"],
        bundle["forensics"],
        bundle["cluster"],
        bundle["scoring"],
        embed_screenshots_base64=True,
    )
    try:
        pdf_bytes = await render_dossier_pdf_bytes(html_doc)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Gagal merender PDF via Playwright: {exc}. Gunakan tombol Print/PDF HTML sebagai alternatif.",
        ) from exc
    sub_id = bundle["scoring"]["claims_json"]["submission_id"]
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="dossier_{sub_id}.pdf"'},
    )


@app.get("/api/screenshots/{finding_id}/{filename}")
async def get_screenshot(
    finding_id: int,
    filename: str,
    _user: dict[str, Any] = Depends(get_current_user),
):
    import re

    if not re.fullmatch(r"[a-z0-9_]+\.png", filename):
        raise HTTPException(status_code=400, detail="Nama file tidak valid.")
    fpath = SCREENSHOT_DIR / str(finding_id) / filename
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Screenshot tidak ditemukan.")
    return FileResponse(fpath, media_type="image/png")


@app.get("/api/export")
async def export_findings(
    format: str = Query(default="csv", pattern="^(csv|json|txt)$"),
    ready_only: bool = Query(default=False),
    _user: dict[str, Any] = Depends(get_current_user),
):
    items = store.list_findings(valid_only=ready_only, limit=2000)
    if ready_only:
        items = [
            it
            for it in items
            if it["severity"] in ("CRITICAL", "HIGH")
            and it["claim_status"] in ("unclaimed", "rejected")
            and it["submit_url"]
        ]

    if format == "json":
        return JSONResponse(content={"items": items})

    if format == "txt":
        lines = [it["submit_url"] or it["raw_input"] for it in items]
        return PlainTextResponse(
            "\n".join(lines),
            headers={"Content-Disposition": 'attachment; filename="ready_to_submit.txt"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "severity",
            "score",
            "category",
            "submit_url",
            "canonical_url",
            "is_valid_rule",
            "claim_status",
            "reported_by",
            "claimed_by",
            "team_notes",
            "status_code",
            "cloaking_detected",
            "title",
            "description",
            "updated_at",
        ]
    )
    for it in items:
        writer.writerow(
            [
                it["id"],
                it["severity"],
                it["score"],
                it["category"],
                it["submit_url"] or "",
                it["canonical_url"] or "",
                it["is_valid_rule"],
                it["claim_status"],
                it["reported_by"],
                it["claimed_by"],
                it["team_notes"],
                it["status_code"] or "",
                it["cloaking_detected"],
                it["title"],
                it["description"],
                it["updated_at"],
            ]
        )

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="scan_findings.csv"'},
    )
