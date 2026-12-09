import os
import re
from urllib.parse import urlparse

import httpx

GITHUB_API_BASE = "https://api.github.com"
RAW_GITHUB_BASE = "https://raw.githubusercontent.com"
REQUEST_TIMEOUT_SECONDS = 15.0
MAX_FILE_SIZE_BYTES = 100 * 1024
MAX_FILES = 400
MAX_LINES_PER_READ = 100

SKIP_DIRS = {
    "node_modules",
    ".git",
    "dist",
    "build",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    "target",
    "coverage",
}

LOCK_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "gemfile.lock",
    "composer.lock",
    "uv.lock",
    "bun.lock",
    "bun.lockb",
    "shrinkwrap.yaml",
}

SKIP_EXTENSIONS = {
    # Images
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".avif",
    # Fonts
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    # Source maps
    ".map",
    # Binaries, archives, media, and compiled artifacts
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".class", ".jar", ".war",
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".pdf", ".wasm", ".o", ".a", ".lib",
    ".obj", ".sqlite", ".db", ".mp3", ".mp4", ".mov", ".avi", ".wav",
}

_VALID_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class GitHubError(Exception):
    """Base exception for GitHub fetching errors."""


class RepoNotFoundError(GitHubError):
    """Raised when the repository or file does not exist or is private."""


class EmptyRepoError(GitHubError):
    """Raised when the repository has no commits."""


class RateLimitError(GitHubError):
    """Raised when GitHub rejects a request due to rate limiting."""


class RepoTooLargeError(GitHubError):
    """Raised when GitHub truncates the repository file tree."""


class GitHubTimeoutError(GitHubError):
    """Raised when a request to GitHub times out."""


def _build_headers(accept_json: bool = True) -> dict[str, str]:
    headers = {"User-Agent": "Repo-Doctor"}
    if accept_json:
        headers["Accept"] = "application/vnd.github+json"

    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _request_get(url: str, accept_json: bool = True) -> httpx.Response:
    try:
        response = httpx.get(
            url,
            headers=_build_headers(accept_json=accept_json),
            timeout=REQUEST_TIMEOUT_SECONDS,
            follow_redirects=True,
        )
    except httpx.TimeoutException as exc:
        raise GitHubTimeoutError("Request to GitHub timed out. Please try again.") from exc
    except httpx.RequestError as exc:
        raise GitHubError("Network error while contacting GitHub. Please try again.") from exc

    if response.status_code == 404:
        raise RepoNotFoundError("Repository not found or is private.")
    if response.status_code == 409:
        raise EmptyRepoError("This repository is empty.")
    if response.status_code in (403, 429):
        raise RateLimitError(
            "GitHub API rate limit exceeded. Please try again later or set GITHUB_TOKEN."
        )
    if response.is_error:
        raise GitHubError(f"GitHub returned an error (HTTP {response.status_code}).")

    return response


def _should_skip_path(path: str) -> bool:
    parts = path.split("/")
    # Skip excluded directories anywhere in the path
    if any(part in SKIP_DIRS for part in parts):
        return True

    filename = parts[-1].lower()
    if filename in LOCK_FILES or filename.endswith(".lock"):
        return True

    if ".min." in filename:
        return True

    _, ext = os.path.splitext(filename)
    return ext in SKIP_EXTENSIONS


def parse_repo_url(url: str) -> tuple[str, str]:
    if not isinstance(url, str):
        raise ValueError("Please enter a valid GitHub repo URL")

    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError("Please enter a valid GitHub repo URL")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Please enter a valid GitHub repo URL")

    parts = [part for part in parsed.path.split("/") if part]
    # Accept /owner/repo or /owner/repo/tree/<branch>[/...]
    is_repo_root = len(parts) == 2
    is_branch_url = len(parts) >= 4 and parts[2] == "tree"
    if not (is_repo_root or is_branch_url):
        raise ValueError("Please enter a valid GitHub repo URL")

    owner, repo = parts[0], parts[1]
    if is_repo_root and repo.endswith(".git"):
        repo = repo[:-4]

    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Please enter a valid GitHub repo URL")
    if not _VALID_NAME_RE.match(owner) or not _VALID_NAME_RE.match(repo):
        raise ValueError("Please enter a valid GitHub repo URL")

    return owner, repo


def has_branch_in_url(url: str) -> bool:
    """Return True if the GitHub URL includes a /tree/<branch> path."""
    parts = [part for part in urlparse(url.strip()).path.split("/") if part]
    return len(parts) >= 4 and parts[2] == "tree"


def get_latest_commit_sha(owner: str, repo: str) -> tuple[str, str]:
    repo_resp = _request_get(f"{GITHUB_API_BASE}/repos/{owner}/{repo}")
    default_branch = repo_resp.json().get("default_branch")
    if not default_branch:
        raise GitHubError("Could not determine the repository's default branch.")

    commit_resp = _request_get(
        f"{GITHUB_API_BASE}/repos/{owner}/{repo}/commits/{default_branch}"
    )
    sha = commit_resp.json().get("sha")
    if not sha:
        raise EmptyRepoError("This repository is empty.")

    return sha, default_branch


def get_file_tree(
    owner: str, repo: str, sha: str
) -> tuple[list[dict[str, int | str]], int, bool]:
    tree_resp = _request_get(
        f"{GITHUB_API_BASE}/repos/{owner}/{repo}/git/trees/{sha}?recursive=1"
    )
    data = tree_resp.json()
    truncated = bool(data.get("truncated", False))

    files: list[dict[str, int | str]] = []
    files_total = 0

    for item in data.get("tree", []):
        if item.get("type") != "blob":
            continue

        path = item.get("path", "")
        size = item.get("size") or 0

        if size > MAX_FILE_SIZE_BYTES or _should_skip_path(path):
            continue

        files_total += 1
        if len(files) < MAX_FILES:
            files.append({"path": path, "size": size})

    return files, files_total, truncated


def get_file_text(owner: str, repo: str, path: str, sha: str) -> str:
    clean_path = path.lstrip("/")
    raw_resp = _request_get(
        f"{RAW_GITHUB_BASE}/{owner}/{repo}/{sha}/{clean_path}",
        accept_json=False,
    )

    content = raw_resp.content
    if len(content) > MAX_FILE_SIZE_BYTES:
        return ""
    # Null bytes indicate a binary file rather than source text
    if b"\x00" in content:
        return ""

    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def read_file(
    owner: str, repo: str, path: str, sha: str, start: int = 1, end: int | None = None
) -> str:
    clean_path = path.lstrip("/")
    raw_resp = _request_get(
        f"{RAW_GITHUB_BASE}/{owner}/{repo}/{sha}/{clean_path}",
        accept_json=False,
    )

    lines = raw_resp.text.splitlines()
    start_line = max(1, start)
    # Enforce a maximum of 100 lines per call
    max_end = start_line + MAX_LINES_PER_READ - 1
    end_line = max_end if end is None else min(end, max_end)

    if end_line < start_line:
        return ""

    selected = lines[start_line - 1 : end_line]
    return "\n".join(
        f"{line_num}: {line}"
        for line_num, line in enumerate(selected, start=start_line)
    )
