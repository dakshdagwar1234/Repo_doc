from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hmac
import ipaddress
import logging
import os
import threading
import time
from typing import Literal
import uuid

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app import db
from app.github import (
    AccessDeniedError,
    EmptyRepoError,
    GitHubError,
    GitHubTimeoutError,
    RateLimitError,
    RepoNotFoundError,
    get_file_tree,
    get_latest_commit_sha,
    has_branch_in_url,
    parse_repo_url,
)
from app.llm import LLMClient, LLMError
from app.pipeline import SCANNER_VERSION, run_scan
from app.ranker import DEPTH_LIMITS, fetch_and_scan, score_files, select_files

load_dotenv(override=True)

MAX_BODY_BYTES = 2048
SCAN_TIMEOUT_SECONDS = 240.0
_scan_semaphore = threading.Semaphore(2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    db.mark_stale_scans_failed()
    yield


raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173")
allowed_origins = [
    origin.strip() for origin in raw_origins.split(",") if origin.strip()
] or ["http://localhost:5173"]

app = FastAPI(title="Repo Doctor", lifespan=lifespan)


@app.middleware("http")
async def limit_request_body(request: Request, call_next):
    if request.method in ("POST", "PUT", "PATCH"):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request body too large."},
                    )
            except ValueError:
                pass
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "Request body too large."},
            )
    return await call_next(request)


# Register CORS last so it wraps outermost and adds headers even to 413 responses
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["X-Session-Id", "X-Eval-Key", "Content-Type"],
)


class CreateScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., max_length=200)
    focus: Literal["security", "secrets", "all"] = "all"
    depth: Literal["quick", "standard"] = "quick"


def _handle_github_call(func):
    """Run a GitHub-backed handler and map known errors to HTTP status codes."""
    try:
        return func()
    except RepoNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except EmptyRepoError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AccessDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except GitHubTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except GitHubError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail="An unexpected internal error occurred."
        ) from exc


def _require_session_id(x_session_id: str | None) -> str:
    if not x_session_id:
        raise HTTPException(status_code=400, detail="Missing or invalid session id")
    try:
        return str(uuid.UUID(x_session_id.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Missing or invalid session id") from exc


_INTERNAL_IP_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)


def _is_internal_or_unusable_ip(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    return any(addr in net for net in _INTERNAL_IP_NETS)


def _get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        public_from_right: list[str] = []
        for part in reversed(xff.split(",")):
            entry = part.strip()
            if entry and not _is_internal_or_unusable_ip(entry):
                public_from_right.append(entry)
        if public_from_right:
            hops = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1") or "1"))
            idx = hops - 1 if len(public_from_right) >= hops else 0
            return public_from_right[idx]
    return request.client.host if request.client else "unknown"


def _has_valid_eval_key(request: Request) -> bool:
    expected = os.getenv("EVAL_KEY", "").strip()
    provided = request.headers.get("x-eval-key", "").strip()
    return bool(expected and provided and hmac.compare_digest(provided, expected))


def _next_utc_midnight_iso() -> str:
    now = datetime.now(timezone.utc)
    tomorrow = (now + timedelta(days=1)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    return tomorrow.isoformat()


DEFAULT_PER_IP_LIMIT = 20
DEFAULT_GLOBAL_LIMIT = 50
logger = logging.getLogger(__name__)


def _parse_positive_limit(raw: str | None, default: int) -> int:
    if not raw or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return val if val > 0 else default


def get_limits() -> tuple[int, int]:
    per_ip = _parse_positive_limit(
        os.getenv("MAX_SCANS_PER_IP_PER_DAY"), DEFAULT_PER_IP_LIMIT
    )
    global_max = _parse_positive_limit(
        os.getenv("MAX_SCANS_PER_DAY"), DEFAULT_GLOBAL_LIMIT
    )
    if per_ip > global_max:
        logger.warning(
            "MAX_SCANS_PER_IP_PER_DAY (%d) exceeds MAX_SCANS_PER_DAY (%d); clamping per-IP limit to %d.",
            per_ip,
            global_max,
            global_max,
        )
        per_ip = global_max
    return per_ip, global_max


def _run_scan_background(scan_id: str, url: str, focus: str, depth: str) -> None:
    def _safe_append_event(event: dict[str, object]) -> None:
        try:
            db.append_event(scan_id, event)
        except Exception:
            pass

    with _scan_semaphore:
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            db.set_status(scan_id, "running")
            future = executor.submit(
                run_scan,
                url,
                focus=focus,
                depth=depth,
                llm=LLMClient(),
                on_event=_safe_append_event,
            )
            report = future.result(timeout=SCAN_TIMEOUT_SECONDS)
            db.save_report(scan_id, report)
        except FuturesTimeoutError:
            db.fail_scan(scan_id, "Scan took too long")
        except (GitHubError, LLMError) as exc:
            db.fail_scan(scan_id, str(exc))
        except Exception:
            db.fail_scan(scan_id, "Scan failed due to an unexpected error.")
        finally:
            executor.shutdown(wait=False, cancel_futures=True)


@app.api_route("/health", methods=["GET", "HEAD"])
def health() -> dict[str, str]:
    return {"status": "ok"}


def _require_debug_endpoints() -> None:
    if os.getenv("ENABLE_DEBUG_ENDPOINTS", "").strip() != "1":
        raise HTTPException(status_code=404, detail="Not found.")


@app.get("/api/debug/ip")
def debug_ip(request: Request) -> dict[str, object]:
    _require_debug_endpoints()
    hops = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1") or "1"))
    return {
        "xff": request.headers.get("x-forwarded-for", ""),
        "chosen": _get_client_ip(request),
        "client_host": request.client.host if request.client else "unknown",
        "hops": hops,
    }


@app.get("/api/repo-check")
def repo_check(url: str = "") -> dict[str, object]:
    _require_debug_endpoints()
    try:
        owner, repo = parse_repo_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    def _run():
        sha, _ = get_latest_commit_sha(owner, repo)
        files, files_total, truncated = get_file_tree(owner, repo, sha)
        result: dict[str, object] = {
            "owner": owner,
            "repo": repo,
            "sha": sha,
            "files_total": files_total,
            "truncated": truncated,
            "files": [item["path"] for item in files[:10]],
        }
        if has_branch_in_url(url):
            result["note"] = (
                "Branch selection is not supported; scanning the default branch."
            )
        return result

    return _handle_github_call(_run)


@app.get("/api/scan-preview")
def scan_preview(url: str = "", depth: str = "quick") -> dict[str, object]:
    _require_debug_endpoints()
    try:
        owner, repo = parse_repo_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if depth not in DEPTH_LIMITS:
        raise HTTPException(
            status_code=400, detail="Depth must be 'quick' or 'standard'."
        )

    def _run():
        t_start = time.monotonic()
        sha, branch = get_latest_commit_sha(owner, repo)

        t_tree = time.monotonic()
        files, files_total, truncated = get_file_tree(owner, repo, sha)
        candidates = select_files(files, limit=400)
        tree_seconds = round(time.monotonic() - t_tree, 3)

        t_scan = time.monotonic()
        scan_result = fetch_and_scan(
            owner, repo, sha, candidates, timeout_seconds=50.0
        )
        scan_seconds = round(time.monotonic() - t_scan, 3)

        all_hits = scan_result["hits"]
        severity_counts = {"high": 0, "medium": 0, "low": 0}
        for hit in all_hits:
            sev = str(hit["severity"])
            if sev in severity_counts:
                severity_counts[sev] += 1

        ranked = score_files(candidates, all_hits, DEPTH_LIMITS[depth])
        total_seconds = round(time.monotonic() - t_start, 3)
        return {
            "repo": f"{owner}/{repo}",
            "branch": branch,
            "sha": sha[:7],
            "files_total": files_total,
            "truncated": truncated,
            "snapshot_truncated": scan_result["snapshot_truncated"],
            "files_scanned": scan_result["scanned"],
            "files_unreadable": scan_result["unreadable"],
            "files_failed": scan_result["failed"],
            "timed_out": scan_result["timed_out"],
            "hits": {
                "counts": {
                    **severity_counts,
                    "total": len(all_hits),
                },
                "items": all_hits[:20],
            },
            "ranked_files": ranked,
            "timings": {
                "tree_fetch_seconds": tree_seconds,
                "download_and_scan_seconds": scan_seconds,
                "total_seconds": total_seconds,
            },
            "note": (
                "Branch selection is not supported; scanning the default branch."
                if has_branch_in_url(url)
                else None
            ),
        }

    return _handle_github_call(_run)


@app.post("/api/scans")
def create_scan_endpoint(
    body: CreateScanRequest,
    request: Request,
    x_session_id: str | None = Header(default=None),
):
    session_id = _require_session_id(x_session_id)

    try:
        owner, repo = parse_repo_url(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sha, branch = _handle_github_call(lambda: get_latest_commit_sha(owner, repo))

    cached = db.find_cached(owner, repo, sha, body.focus, body.depth, SCANNER_VERSION)
    if cached is not None:
        copied = db.copy_cached_scan(str(cached["id"]), session_id, body.url)
        return JSONResponse(status_code=200, content=copied)

    per_ip_limit, global_limit = get_limits()
    resets_at = _next_utc_midnight_iso()
    client_ip = _get_client_ip(request)
    bypass_ip = _has_valid_eval_key(request)

    if db.count_fresh_scans_today() >= global_limit:
        return JSONResponse(
            status_code=429,
            content={
                "detail": "Daily global scan limit reached. Please try again tomorrow or browse examples.",
                "resets_at": resets_at,
                "examples": True,
            },
        )

    if not bypass_ip and db.get_ip_count(client_ip) >= per_ip_limit:
        return JSONResponse(
            status_code=429,
            content={
                "detail": "Daily scan limit reached for your IP. Please try again tomorrow or browse examples.",
                "resets_at": resets_at,
                "examples": True,
            },
        )

    scan_id = db.create_scan(
        session_id,
        body.url,
        owner,
        repo,
        branch,
        sha,
        body.focus,
        body.depth,
    )
    if not bypass_ip:
        db.bump_ip_count(client_ip)

    thread = threading.Thread(
        target=_run_scan_background,
        args=(scan_id, body.url, body.focus, body.depth),
        daemon=True,
    )
    thread.start()

    return JSONResponse(
        status_code=202,
        content={"id": scan_id, "status": "queued", "cached": False},
    )


@app.get("/api/scans/{scan_id}")
def get_scan_endpoint(scan_id: str) -> dict[str, object]:
    try:
        valid_id = str(uuid.UUID(scan_id.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Scan not found.") from exc

    row = db.get_scan(valid_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    return {
        "id": row["id"],
        "repo": f"{row['owner']}/{row['repo']}",
        "branch": row["branch"],
        "sha": str(row["commit_sha"])[:7],
        "status": row["status"],
        "mode": row["mode"],
        "events": row["events"] or [],
        "report": row["report"] if row["status"] == "done" else None,
        "error": row["error"],
        "cached": bool(row["cached"]),
    }


@app.get("/api/scans")
def list_scans_endpoint(
    x_session_id: str | None = Header(default=None),
) -> list[dict[str, object]]:
    session_id = _require_session_id(x_session_id)
    rows = db.list_scans_for_session(session_id, limit=50)
    return [
        {
            **r,
            "created_at": r["created_at"].isoformat()
            if hasattr(r["created_at"], "isoformat")
            else r["created_at"],
        }
        for r in rows
    ]


@app.get("/api/examples")
def list_examples_endpoint() -> list[dict[str, object]]:
    rows = db.list_examples()
    return [
        {
            **r,
            "created_at": r["created_at"].isoformat()
            if hasattr(r["created_at"], "isoformat")
            else r["created_at"],
        }
        for r in rows
    ]


@app.get("/api/limits")
def get_limits_endpoint(
    request: Request,
    x_session_id: str | None = Header(default=None),
) -> dict[str, object]:
    per_ip_limit, global_limit = get_limits()
    client_ip = _get_client_ip(request)
    ip_used = db.get_ip_count(client_ip)
    global_used = db.count_fresh_scans_today()

    global_left = max(0, global_limit - global_used)
    ip_left = max(0, per_ip_limit - ip_used)
    return {
        "scans_left_today_for_you": min(ip_left, global_left),
        "scans_left_today_global": global_left,
        "resets_at": _next_utc_midnight_iso(),
    }
