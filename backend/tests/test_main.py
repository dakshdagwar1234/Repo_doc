from fastapi.testclient import TestClient

from app import main
from app.github import (
    AccessDeniedError,
    EmptyRepoError,
    GitHubError,
    GitHubTimeoutError,
    RateLimitError,
    RepoNotFoundError,
)

client = TestClient(main.app, raise_server_exceptions=False)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_debug_endpoints_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ENABLE_DEBUG_ENDPOINTS", raising=False)
    assert client.get("/api/repo-check", params={"url": "https://github.com/o/r"}).status_code == 404
    assert client.get("/api/scan-preview", params={"url": "https://github.com/o/r"}).status_code == 404


def test_status_code_mappings(monkeypatch):
    monkeypatch.setenv("ENABLE_DEBUG_ENDPOINTS", "1")
    # 400 bad URL
    resp = client.get("/api/scan-preview", params={"url": "not-a-url"})
    assert resp.status_code == 400

    # 400 invalid depth
    resp = client.get(
        "/api/scan-preview",
        params={"url": "https://github.com/pallets/click", "depth": "bogus"},
    )
    assert resp.status_code == 400

    def raise_exc(exc):
        def _fn(*args, **kwargs):
            raise exc

        return _fn

    for exc, expected_status in [
        (RepoNotFoundError("not found"), 404),
        (EmptyRepoError("empty"), 409),
        (AccessDeniedError("denied"), 403),
        (RateLimitError("rate limit"), 429),
        (GitHubTimeoutError("timeout"), 504),
        (GitHubError("bad gateway"), 502),
    ]:
        monkeypatch.setattr(main, "get_latest_commit_sha", raise_exc(exc))
        r = client.get("/api/scan-preview", params={"url": "https://github.com/pallets/click"})
        assert r.status_code == expected_status
        assert r.json() == {"detail": str(exc)}

    # Unexpected internal error must NOT leak raw exception text
    monkeypatch.setattr(
        main, "get_latest_commit_sha", raise_exc(RuntimeError("secret internal traceback"))
    )
    r = client.get("/api/scan-preview", params={"url": "https://github.com/pallets/click"})
    assert r.status_code == 500
    assert "secret internal traceback" not in r.text
    assert r.json() == {"detail": "An unexpected internal error occurred."}
