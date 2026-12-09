from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
import os
import re
import time

from app.github import GitHubError, RateLimitError, get_file_text
from app.rules import CODE_EXTENSIONS, scan_text, split_lines

SEVERITY_WEIGHTS = {
    "high": 5,
    "medium": 3,
    "low": 1,
}

SEVERITY_ORDER = {
    "high": 0,
    "medium": 1,
    "low": 2,
}

MAX_LOW_POINTS_PER_FILE = 3
MAX_TEST_HIT_POINTS = 1
MAX_CANDIDATES = 400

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
TEST_DIRS = {"test", "tests", "spec", "fixtures", "mocks", "__tests__"}
PENALTY_DIRS = TEST_DIRS | {"example", "examples", "docs", "doc"}

DEPTH_LIMITS = {
    "quick": 10,
    "standard": 20,
}

MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024
MAX_SNAPSHOT_LINES = 100


def _is_security_config_file(filename: str) -> bool:
    return (
        filename == ".env"
        or filename.startswith(".env.")
        or filename == "dockerfile"
        or filename.startswith("dockerfile.")
        or filename.startswith("docker-compose")
        or filename.endswith((".pem", ".key"))
        or filename in {".npmrc", ".pypirc"}
    )


def _is_test_path(path: str) -> bool:
    parts = path.lower().split("/")
    filename = parts[-1]
    stem, _ = os.path.splitext(filename)
    if any(part in TEST_DIRS for part in parts[:-1]):
        return True
    return (
        filename == "conftest.py"
        or stem.startswith("test_")
        or stem.endswith("_test")
        or ".test." in filename
        or ".spec." in filename
    )


def _is_penalty_path(path: str) -> bool:
    if _is_test_path(path):
        return True
    parts = path.lower().split("/")
    return any(part in PENALTY_DIRS for part in parts[:-1])


def fetch_and_scan(
    owner: str,
    repo: str,
    sha: str,
    files: list[dict[str, int | str]],
    timeout_seconds: float = 50.0,
    max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
) -> dict[str, object]:
    all_hits: list[dict[str, object]] = []
    snapshot: dict[str, str] = {}
    scanned = 0
    unreadable = 0
    failed = 0
    skipped_timeout = 0
    stored_bytes = 0
    snapshot_truncated = False
    timed_out = False
    rate_limit_error: RateLimitError | None = None
    deadline = time.monotonic() + timeout_seconds

    def _scan_one(path: str) -> tuple[str, list[dict[str, object]]]:
        text = get_file_text(owner, repo, path, sha)
        return text, scan_text(path, text)

    executor = ThreadPoolExecutor(max_workers=8)
    try:
        futures = {
            executor.submit(_scan_one, str(item["path"])): str(item["path"])
            for item in files
        }
        try:
            for future in as_completed(
                futures, timeout=max(0.1, deadline - time.monotonic())
            ):
                path = futures[future]
                try:
                    text, file_hits = future.result()
                except RateLimitError as exc:
                    failed += 1
                    if rate_limit_error is None:
                        rate_limit_error = exc
                    continue
                except Exception:
                    failed += 1
                    continue

                if not text:
                    unreadable += 1
                    continue

                scanned += 1
                all_hits.extend(file_hits)
                text_bytes = len(text.encode("utf-8"))
                if not snapshot_truncated and stored_bytes + text_bytes <= max_snapshot_bytes:
                    snapshot[path] = text
                    stored_bytes += text_bytes
                else:
                    snapshot_truncated = True
        except FuturesTimeoutError:
            timed_out = True
            for future in futures:
                if not future.done():
                    future.cancel()
                    skipped_timeout += 1
    finally:
        # Do not wait on stuck worker threads once the deadline expires
        executor.shutdown(wait=False, cancel_futures=True)

    attempted = scanned + unreadable + failed
    if not timed_out and files and (
        (scanned == 0 and failed > 0)
        or (attempted > 0 and failed > attempted / 2)
    ):
        if rate_limit_error is not None:
            raise rate_limit_error
        raise GitHubError(
            "GitHub blocked or failed most file downloads. Please try again later."
        )

    all_hits.sort(
        key=lambda h: (
            SEVERITY_ORDER.get(str(h["severity"]), 9),
            str(h["file"]),
            int(h["line"]),
        )
    )

    return {
        "hits": all_hits,
        "snapshot": snapshot,
        "snapshot_truncated": snapshot_truncated,
        "scanned": scanned,
        "unreadable": unreadable,
        "failed": failed,
        "skipped_timeout": skipped_timeout,
        "timed_out": timed_out,
    }


def read_snapshot_lines(
    snapshot: dict[str, str], path: str, start: int = 1, end: int | None = None
) -> str:
    if path not in snapshot:
        return f"File not found in snapshot: {path}"

    lines = split_lines(snapshot[path])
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
    hit_points = 0
    low_points = 0
    for hit in file_hits:
        sev = str(hit["severity"])
        weight = SEVERITY_WEIGHTS.get(sev, 1)
        if sev == "low":
            low_points += weight
        else:
            hit_points += weight
    hit_points += min(low_points, MAX_LOW_POINTS_PER_FILE)

    if _is_test_path(path):
        hit_points = min(hit_points, MAX_TEST_HIT_POINTS)

    score = hit_points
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
    elif _is_security_config_file(filename):
        score += 3

    if _is_penalty_path(path):
        score -= 5

    return score


def select_files(
    files: list[dict[str, int | str]], limit: int = MAX_CANDIDATES
) -> list[dict[str, int | str]]:
    ranked = sorted(
        files,
        key=lambda item: (-_score_path(str(item["path"]), []), str(item["path"])),
    )
    return ranked[:limit]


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
