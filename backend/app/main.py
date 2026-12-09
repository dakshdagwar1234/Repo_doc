import os
import time

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.github import (
    EmptyRepoError,
    GitHubError,
    GitHubTimeoutError,
    RateLimitError,
    RepoNotFoundError,
    RepoTooLargeError,
    get_file_tree,
    get_latest_commit_sha,
    has_branch_in_url,
    parse_repo_url,
)
from app.ranker import DEPTH_LIMITS, fetch_and_scan, score_files

load_dotenv()

raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173")
allowed_origins = [
    origin.strip() for origin in raw_origins.split(",") if origin.strip()
] or ["http://localhost:5173"]

app = FastAPI(title="Repo Doctor")

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _handle_github_call(func):
    """Run a GitHub-backed handler and map known errors to HTTP status codes."""
    try:
        return func()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RepoNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except EmptyRepoError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except (RepoTooLargeError, GitHubTimeoutError, GitHubError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/repo-check")
def repo_check(url: str = "") -> dict[str, object]:
    def _run():
        owner, repo = parse_repo_url(url)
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
    if depth not in DEPTH_LIMITS:
        raise HTTPException(
            status_code=400, detail="Depth must be 'quick' or 'standard'."
        )

    def _run():
        t_start = time.monotonic()
        owner, repo = parse_repo_url(url)
        sha, branch = get_latest_commit_sha(owner, repo)

        t_tree = time.monotonic()
        files, files_total, truncated = get_file_tree(owner, repo, sha)
        tree_seconds = round(time.monotonic() - t_tree, 3)

        t_scan = time.monotonic()
        scan_counts, all_hits, _, snapshot_truncated = fetch_and_scan(
            owner, repo, sha, files, timeout_seconds=50.0
        )
        scan_seconds = round(time.monotonic() - t_scan, 3)

        severity_counts = {"high": 0, "medium": 0, "low": 0}
        for hit in all_hits:
            sev = str(hit["severity"])
            if sev in severity_counts:
                severity_counts[sev] += 1

        ranked = score_files(files, all_hits, DEPTH_LIMITS[depth])
        total_seconds = round(time.monotonic() - t_start, 3)
        result: dict[str, object] = {
            "repo": f"{owner}/{repo}",
            "branch": branch,
            "sha": sha[:7],
            "files_total": files_total,
            "truncated": truncated,
            "snapshot_truncated": snapshot_truncated,
            "files_scanned_by_rules": scan_counts["scanned"],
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
        return result

    return _handle_github_call(_run)
