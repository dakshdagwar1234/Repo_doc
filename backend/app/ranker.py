from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
import os
import re
import time

from app.github import get_file_text
from app.rules import CODE_EXTENSIONS, scan_text

SEVERITY_WEIGHTS = {
    "high": 5,
    "medium": 3,
    "low": 1,
}

MAX_LOW_POINTS_PER_FILE = 3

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
    "configs",
    "setting",
    "settings",
    "secret",
    "secrets",
    "admin",
    "upload",
    "uploads",
}

ENTRY_FILENAMES = {"main", "app", "server", "index"}
PENALTY_DIRS = {
    "test",
    "tests",
    "spec",
    "example",
    "examples",
    "docs",
    "doc",
    "fixtures",
    "mocks",
    "__tests__",
}

DEPTH_LIMITS = {
    "quick": 10,
    "standard": 20,
}

MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024
MAX_SNAPSHOT_LINES = 100


def fetch_and_scan(
    owner: str,
    repo: str,
    sha: str,
    files: list[dict[str, int | str]],
    timeout_seconds: float = 50.0,
    max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
) -> tuple[dict[str, int], list[dict[str, object]], dict[str, str], bool]:
    all_hits: list[dict[str, object]] = []
    snapshot: dict[str, str] = {}
    scanned = 0
    failed = 0
    stored_bytes = 0
    snapshot_truncated = False
    deadline = time.monotonic() + timeout_seconds

    def _scan_one(path: str) -> tuple[str, list[dict[str, object]]]:
        text = get_file_text(owner, repo, path, sha)
        return text, scan_text(path, text)

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = {
            executor.submit(_scan_one, str(item["path"])): str(item["path"])
            for item in files
        }
        try:
            for future in as_completed(
                futures, timeout=max(1.0, deadline - time.monotonic())
            ):
                path = futures[future]
                try:
                    text, file_hits = future.result()
                    all_hits.extend(file_hits)
                    scanned += 1
                    if text:
                        text_bytes = len(text.encode("utf-8"))
                        if not snapshot_truncated and stored_bytes + text_bytes <= max_snapshot_bytes:
                            snapshot[path] = text
                            stored_bytes += text_bytes
                        else:
                            snapshot_truncated = True
                except Exception:
                    failed += 1
        except FuturesTimeoutError:
            for future in futures:
                if not future.done():
                    future.cancel()
                    failed += 1

    return {"scanned": scanned, "failed": failed}, all_hits, snapshot, snapshot_truncated


def read_snapshot_lines(
    snapshot: dict[str, str], path: str, start: int = 1, end: int | None = None
) -> str:
    if path not in snapshot:
        return f"File not found in snapshot: {path}"

    lines = snapshot[path].splitlines()
    start_line = max(1, start)
    max_end = start_line + MAX_SNAPSHOT_LINES - 1
    end_line = max_end if end is None else min(end, max_end)

    if end_line < start_line:
        return ""

    selected = lines[start_line - 1 : end_line]
    return "\n".join(
        f"{line_num}: {line}"
        for line_num, line in enumerate(selected, start=start_line)
    )


def _score_path(path: str, file_hits: list[dict[str, object]]) -> int:
    score = 0
    low_points = 0
    for hit in file_hits:
        sev = str(hit["severity"])
        weight = SEVERITY_WEIGHTS.get(sev, 1)
        if sev == "low":
            low_points += weight
        else:
            score += weight
    # Cap low-severity contribution so noisy hint rules cannot dominate
    score += min(low_points, MAX_LOW_POINTS_PER_FILE)

    lower_path = path.lower()
    parts = lower_path.split("/")
    filename = parts[-1]
    stem, ext = os.path.splitext(filename)
    words = [w for w in re.split(r"[^a-z0-9]+", lower_path) if w]

    if ext in CODE_EXTENSIONS:
        if any(word in HIGH_VALUE_KEYWORDS for word in words):
            score += 3
        if stem in ENTRY_FILENAMES:
            score += 2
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
