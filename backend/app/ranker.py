from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
import os
import time

from app.github import get_file_text
from app.rules import CODE_EXTENSIONS, scan_text

SEVERITY_WEIGHTS = {
    "high": 5,
    "medium": 3,
    "low": 1,
}

HIGH_VALUE_KEYWORDS = {
    "route",
    "routes",
    "api",
    "auth",
    "login",
    "user",
    "users",
    "db",
    "database",
    "model",
    "models",
    "config",
    "settings",
    "secret",
    "admin",
    "upload",
}

ENTRY_FILENAMES = {"main", "app", "server", "index"}
PENALTY_DIRS = {"test", "tests", "spec", "example", "examples", "docs", "doc"}

DEPTH_LIMITS = {
    "quick": 10,
    "standard": 20,
}


def fetch_and_scan(
    owner: str,
    repo: str,
    sha: str,
    files: list[dict[str, int | str]],
    timeout_seconds: float = 50.0,
) -> tuple[dict[str, int], list[dict[str, object]]]:
    all_hits: list[dict[str, object]] = []
    scanned = 0
    failed = 0
    deadline = time.monotonic() + timeout_seconds

    def _scan_one(path: str) -> list[dict[str, object]]:
        text = get_file_text(owner, repo, path, sha)
        return scan_text(path, text)

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = {
            executor.submit(_scan_one, str(item["path"])): str(item["path"])
            for item in files
        }
        try:
            for future in as_completed(futures, timeout=max(1.0, deadline - time.monotonic())):
                try:
                    file_hits = future.result()
                    all_hits.extend(file_hits)
                    scanned += 1
                except Exception:
                    failed += 1
        except FuturesTimeoutError:
            for future in futures:
                if not future.done():
                    future.cancel()
                    failed += 1

    return {"scanned": scanned, "failed": failed}, all_hits


def _score_path(path: str, file_hits: list[dict[str, object]]) -> int:
    score = sum(SEVERITY_WEIGHTS.get(str(hit["severity"]), 1) for hit in file_hits)

    lower_path = path.lower()
    parts = lower_path.split("/")
    filename = parts[-1]
    stem, ext = os.path.splitext(filename)

    if any(kw in lower_path for kw in HIGH_VALUE_KEYWORDS):
        score += 3

    if stem in ENTRY_FILENAMES:
        score += 2

    if ext in CODE_EXTENSIONS:
        score += 1

    if any(part in PENALTY_DIRS for part in parts[:-1]) or stem.startswith("test_"):
        score -= 5

    return score


def score_files(
    files: list[dict[str, int | str]],
    hits: list[dict[str, object]],
    limit: int,
) -> list[dict[str, object]]:
    hits_by_file: dict[str, list[dict[str, object]]] = {}
    for hit in hits:
        hits_by_file.setdefault(str(hit["file"]), []).append(hit)

    scored = []
    for item in files:
        path = str(item["path"])
        score = _score_path(path, hits_by_file.get(path, []))
        scored.append({"path": path, "score": score})

    scored.sort(key=lambda entry: (-int(entry["score"]), str(entry["path"])))
    return scored[:limit]


def rank_files(
    files: list[dict[str, int | str]],
    hits: list[dict[str, object]],
    limit: int,
) -> list[str]:
    return [str(entry["path"]) for entry in score_files(files, hits, limit)]
