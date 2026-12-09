import time

import pytest

from app import ranker
from app.github import GitHubError, RateLimitError
from app.ranker import (
    DEPTH_LIMITS,
    fetch_and_scan,
    rank_files,
    read_snapshot_lines,
    score_files,
    select_files,
)


def test_config_yml_does_not_outrank_source_routes():
    files = [
        {"path": ".editorconfig", "size": 100},
        {"path": "config.yml", "size": 100},
        {"path": "src/auth/routes.py", "size": 500},
        {"path": "tests/test_utils.py", "size": 200},
    ]
    hits = [
        {
            "file": "src/auth/routes.py",
            "line": 10,
            "rule_id": "sql-string-formatting",
            "severity": "high",
            "title": "SQL built via string concatenation or f-string",
            "snippet": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
        }
    ]

    ranked = rank_files(files, hits, limit=10)
    assert ranked[0] == "src/auth/routes.py"
    assert ranked.index("src/auth/routes.py") < ranked.index("config.yml")
    assert ranked.index("config.yml") < ranked.index("tests/test_utils.py")


def test_security_non_source_files_get_bonus_and_test_names_penalized():
    files = [
        {"path": ".env.production", "size": 100},
        {"path": "Dockerfile", "size": 100},
        {"path": "src/app.test.ts", "size": 100},
        {"path": "src/auth_test.go", "size": 100},
        {"path": "conftest.py", "size": 100},
    ]
    scored = {entry["path"]: entry["score"] for entry in score_files(files, [], limit=10)}
    assert scored[".env.production"] == 3
    assert scored["Dockerfile"] == 3
    assert scored["src/app.test.ts"] < 0
    assert scored["src/auth_test.go"] < 0
    assert scored["conftest.py"] < 0


def test_low_severity_hits_and_test_path_hits_capped():
    files = [
        {"path": "src/noisy.py", "size": 100},
        {"path": "src/high.py", "size": 100},
        {"path": "tests/test_vuln.py", "size": 100},
    ]
    hits = [
        {
            "file": "src/noisy.py",
            "line": i,
            "rule_id": "missing-auth-hint",
            "severity": "low",
            "title": "Possible missing auth (needs review)",
            "snippet": "@app.get('/x')",
        }
        for i in range(1, 11)
    ] + [
        {
            "file": "src/high.py",
            "line": 1,
            "rule_id": "unsafe-eval-exec",
            "severity": "high",
            "title": "Dynamic eval/exec call",
            "snippet": "eval(x)",
        },
        {
            "file": "tests/test_vuln.py",
            "line": 1,
            "rule_id": "unsafe-eval-exec",
            "severity": "high",
            "title": "Dynamic eval/exec call",
            "snippet": "eval(x)",
        },
    ]

    scored = {entry["path"]: entry["score"] for entry in score_files(files, hits, limit=10)}
    assert scored["src/noisy.py"] == 4  # 3 (low cap) + 1 (source ext)
    assert scored["src/high.py"] == 6   # 5 (high) + 1 (source ext)
    assert scored["tests/test_vuln.py"] == -3  # 1 (test hit cap) + 1 (ext) - 5 (penalty)


def test_select_files_cap_and_tie_break():
    files = [
        {"path": "docs/guide.md", "size": 50},
        {"path": "src/z.py", "size": 50},
        {"path": "src/a.py", "size": 50},
        {"path": "src/routes.py", "size": 50},
    ]
    selected = select_files(files, limit=3)
    assert [f["path"] for f in selected] == ["src/routes.py", "src/a.py", "src/z.py"]


def test_rank_files_respects_depth_limits():
    files = [{"path": f"src/file_{i:02d}.py", "size": 100} for i in range(30)]
    assert len(rank_files(files, [], limit=DEPTH_LIMITS["quick"])) == 10
    assert len(rank_files(files, [], limit=DEPTH_LIMITS["standard"])) == 20


def test_read_snapshot_lines_ranges_and_crlf():
    snapshot = {
        "app.py": "\r\n".join(f"line_{i}" for i in range(1, 150))
    }

    assert read_snapshot_lines(snapshot, "app.py", start=5, end=7) == "5: line_5\n6: line_6\n7: line_7"
    assert len(read_snapshot_lines(snapshot, "app.py", start=1, end=200).splitlines()) == 100
    assert read_snapshot_lines(snapshot, "app.py", start=10, end=5) == ""
    assert "not found in snapshot" in read_snapshot_lines(snapshot, "nope.py", 1, 10).lower()


def test_fetch_and_scan_snapshot_cap_unreadable_and_deterministic_order(monkeypatch):
    def fake_get_file_text(owner, repo, path, sha):
        if path == "empty.bin":
            return ""
        if path == "b.py":
            return "@app.get('/x')\ndef x(): pass\n"
        if path == "a.py":
            return "eval(u)\napp.run(debug=True)\n"
        return "x = 1\n" * 10

    monkeypatch.setattr(ranker, "get_file_text", fake_get_file_text)
    files = [
        {"path": "empty.bin", "size": 10},
        {"path": "b.py", "size": 40},
        {"path": "a.py", "size": 40},
        {"path": "c.py", "size": 60},
    ]

    result = fetch_and_scan("o", "r", "sha", files, max_snapshot_bytes=70)
    assert result["scanned"] == 3
    assert result["unreadable"] == 1
    assert result["failed"] == 0
    assert result["timed_out"] is False
    assert result["snapshot_truncated"] is True

    # Hits sorted by severity (high, medium, low), then file, then line
    severities = [h["severity"] for h in result["hits"]]
    assert severities == ["high", "medium", "low"]


def test_fetch_and_scan_deadline_and_failure_ratio(monkeypatch):
    def slow_get(owner, repo, path, sha):
        time.sleep(5)
        return "x = 1"

    monkeypatch.setattr(ranker, "get_file_text", slow_get)
    files = [{"path": f"f{i}.py", "size": 10} for i in range(4)]

    t0 = time.monotonic()
    res = fetch_and_scan("o", "r", "sha", files, timeout_seconds=0.5)
    assert time.monotonic() - t0 < 1.5
    assert res["timed_out"] is True
    assert res["skipped_timeout"] == 4

    # Failure ratio > 50% raises GitHubError (or RateLimitError if seen)
    def mostly_fail(owner, repo, path, sha):
        if path == "ok.py":
            return "x = 1"
        raise RuntimeError("boom")

    monkeypatch.setattr(ranker, "get_file_text", mostly_fail)
    with pytest.raises(GitHubError, match="failed most file downloads"):
        fetch_and_scan(
            "o",
            "r",
            "sha",
            [{"path": "ok.py", "size": 5}, {"path": "f1.py", "size": 5}, {"path": "f2.py", "size": 5}],
        )

    def rate_fail(owner, repo, path, sha):
        raise RateLimitError("rate limited")

    monkeypatch.setattr(ranker, "get_file_text", rate_fail)
    with pytest.raises(RateLimitError):
        fetch_and_scan("o", "r", "sha", [{"path": "a.py", "size": 5}])


def test_fetch_and_scan_all_unreadable_returns_empty_without_raising(monkeypatch):
    monkeypatch.setattr(ranker, "get_file_text", lambda o, r, p, s: "")
    res = fetch_and_scan(
        "o", "r", "sha", [{"path": "a.bin", "size": 50}, {"path": "b.png", "size": 50}]
    )
    assert res["scanned"] == 0
    assert res["unreadable"] == 2
    assert res["failed"] == 0
    assert res["hits"] == []
