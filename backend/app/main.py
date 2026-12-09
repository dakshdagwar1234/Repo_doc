import os
import time

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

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
from app.ranker import DEPTH_LIMITS, fetch_and_scan, score_files, select_files

load_dotenv()

raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173")
allowed_origins = [
    origin.strip() for origin in raw_origins.split(",") if origin.strip()
] or ["http://localhost:5173"]

app = FastAPI(title="Repo Doctor")

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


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


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/repo-check")
def repo_check(url: str = "") -> dict[str, object]:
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
