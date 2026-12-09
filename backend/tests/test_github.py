import httpx
import pytest

from app import github
from app.github import (
    AccessDeniedError,
    EmptyRepoError,
    GitHubError,
    GitHubTimeoutError,
    RateLimitError,
    RepoNotFoundError,
    get_file_text,
    get_file_tree,
    get_latest_commit_sha,
    has_branch_in_url,
    parse_repo_url,
)


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/pallets/click", ("pallets", "click")),
        ("https://github.com/pallets/click/", ("pallets", "click")),
        ("https://github.com/pallets/click.git", ("pallets", "click")),
        ("https://github.com/pallets/click.git/", ("pallets", "click")),
        ("https://github.com/pallets/click/tree/main", ("pallets", "click")),
        ("https://github.com/pallets/click/tree/feature/x", ("pallets", "click")),
        ("  https://github.com/pallets/click  ", ("pallets", "click")),
    ],
)
def test_parse_repo_url_valid_cases(url, expected):
    assert parse_repo_url(url) == expected


def test_has_branch_in_url():
    assert has_branch_in_url("https://github.com/pallets/click/tree/main") is True
    assert has_branch_in_url("https://github.com/pallets/click") is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/pallets/click",
        "https://gitlab.com/pallets/click",
        "https://github.com.evil.com/pallets/click",
        "https://evil.com/github.com/pallets/click",
        "https://user@github.com/pallets/click",
        "https://github.com:8080/pallets/click",
        "https://github.com/pallets/click?tab=readme",
        "https://github.com/pallets/click#frag",
        "https://github.com/pallets",
        "",
        None,
        "https://github.com/../click",
        "https://github.com/pallets/click/issues",
    ],
)
def test_parse_repo_url_invalid_cases(bad_url):
    with pytest.raises(ValueError, match="Please enter a valid GitHub repo URL"):
        parse_repo_url(bad_url)


def _swap_client(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport, follow_redirects=True)
    monkeypatch.setattr(github, "_client", client)


def test_github_status_table_and_errors(monkeypatch):
    def make_handler(status, headers=None, content=b"{}", url=None):
        def handler(request):
            if url and str(request.url) != url:
                return httpx.Response(200, json={"default_branch": "main", "sha": "abc"})
            return httpx.Response(status, headers=headers, content=content)

        return handler

    # 200 success
    _swap_client(
        monkeypatch,
        lambda req: httpx.Response(200, json={"default_branch": "main", "sha": "abc1234"}),
    )
    assert get_latest_commit_sha("o", "r") == ("abc1234", "main")

    # 404 -> RepoNotFoundError
    _swap_client(monkeypatch, make_handler(404))
    with pytest.raises(RepoNotFoundError):
        get_latest_commit_sha("o", "r")

    # 409 -> EmptyRepoError
    _swap_client(monkeypatch, make_handler(409))
    with pytest.raises(EmptyRepoError):
        get_latest_commit_sha("o", "r")

    # 403 without rate limit headers -> AccessDeniedError
    _swap_client(monkeypatch, make_handler(403))
    with pytest.raises(AccessDeniedError):
        get_latest_commit_sha("o", "r")

    # 403 with X-RateLimit-Remaining: 0 -> RateLimitError (no GITHUB_TOKEN hint)
    _swap_client(monkeypatch, make_handler(403, headers={"X-RateLimit-Remaining": "0"}))
    with pytest.raises(RateLimitError) as exc_info:
        get_latest_commit_sha("o", "r")
    assert "GITHUB_TOKEN" not in str(exc_info.value)

    # 403 with Retry-After -> RateLimitError
    _swap_client(monkeypatch, make_handler(403, headers={"Retry-After": "60"}))
    with pytest.raises(RateLimitError):
        get_latest_commit_sha("o", "r")

    # 429 -> RateLimitError
    _swap_client(monkeypatch, make_handler(429))
    with pytest.raises(RateLimitError):
        get_latest_commit_sha("o", "r")

    # 451 -> AccessDeniedError
    _swap_client(monkeypatch, make_handler(451))
    with pytest.raises(AccessDeniedError):
        get_latest_commit_sha("o", "r")

    # 500 -> GitHubError
    _swap_client(monkeypatch, make_handler(500))
    with pytest.raises(GitHubError):
        get_latest_commit_sha("o", "r")

    # Malformed JSON -> GitHubError
    _swap_client(monkeypatch, make_handler(200, content=b"not-json"))
    with pytest.raises(GitHubError, match="GitHub returned an unexpected response."):
        get_latest_commit_sha("o", "r")

    # Timeout -> GitHubTimeoutError
    def timeout_handler(request):
        raise httpx.ReadTimeout("timed out")

    _swap_client(monkeypatch, timeout_handler)
    with pytest.raises(GitHubTimeoutError):
        get_latest_commit_sha("o", "r")

    # Untrusted redirect host -> GitHubError
    def redirect_handler(request):
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://evil.com/steal"})
        return httpx.Response(200, json={"default_branch": "main"})

    _swap_client(monkeypatch, redirect_handler)
    with pytest.raises(GitHubError, match="untrusted host"):
        get_latest_commit_sha("o", "r")


def test_tree_filtering_and_symlinks_submodules(monkeypatch):
    tree_items = [
        {"type": "blob", "mode": "100644", "path": "src/app.py", "size": 500},
        {"type": "tree", "mode": "040000", "path": "src", "size": 0},
        {"type": "commit", "mode": "160000", "path": "submod", "size": 0},
        {"type": "blob", "mode": "120000", "path": "link.py", "size": 20},
        {"type": "blob", "mode": "100644", "path": "node_modules/a.js", "size": 100},
        {"type": "blob", "mode": "100644", "path": "package-lock.json", "size": 100},
        {"type": "blob", "mode": "100644", "path": "logo.png", "size": 100},
        {"type": "blob", "mode": "100644", "path": "app.min.js", "size": 100},
        {"type": "blob", "mode": "100644", "path": "huge.py", "size": 200_000},
    ]
    _swap_client(
        monkeypatch,
        lambda req: httpx.Response(200, json={"truncated": True, "tree": tree_items}),
    )

    files, total, truncated = get_file_tree("o", "r", "sha")
    assert files == [{"path": "src/app.py", "size": 500}]
    assert total == 1
    assert truncated is True


def test_path_quoting_token_scoping_and_get_file_text(monkeypatch):
    seen = []

    def handler(request):
        seen.append((str(request.url), request.headers.get("authorization")))
        path = request.url.raw_path.decode()
        if "huge" in path:
            return httpx.Response(200, content=b"a" * (100 * 1024 + 1))
        if "bin" in path:
            return httpx.Response(200, content=b"abc\x00def")
        if "badutf8" in path:
            return httpx.Response(200, content=b"\xff\xfe\xfd")
        return httpx.Response(200, content=b"print('ok')")

    monkeypatch.setenv("GITHUB_TOKEN", "secret-token")
    _swap_client(monkeypatch, handler)

    # API host receives Bearer token
    _swap_client(
        monkeypatch,
        lambda req: (
            seen.append((str(req.url), req.headers.get("authorization")))
            or httpx.Response(200, json={"default_branch": "main", "sha": "s"})
        ),
    )
    get_latest_commit_sha("o", "r")
    assert seen[0][1] == "Bearer secret-token"

    # Raw host must NOT receive Authorization header, and paths are quoted
    seen.clear()
    _swap_client(monkeypatch, handler)
    assert get_file_text("o", "r", "a#b.js", "sha") == "print('ok')"
    assert get_file_text("o", "r", "my file.py", "sha") == "print('ok')"
    assert "a%23b.js" in seen[0][0]
    assert "my%20file.py" in seen[1][0]
    assert seen[0][1] is None
    assert seen[1][1] is None

    assert get_file_text("o", "r", "huge.py", "sha") == ""
    assert get_file_text("o", "r", "bin.py", "sha") == ""
    assert get_file_text("o", "r", "badutf8.py", "sha") == ""
