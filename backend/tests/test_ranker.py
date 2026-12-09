from app import ranker
from app.ranker import DEPTH_LIMITS, fetch_and_scan, rank_files, read_snapshot_lines, score_files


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


def test_low_severity_hits_capped_at_3_points():
    files = [
        {"path": "src/noisy.py", "size": 100},
        {"path": "src/high.py", "size": 100},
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
        }
    ]

    scored = {entry["path"]: entry["score"] for entry in score_files(files, hits, limit=10)}
    assert scored["src/noisy.py"] == 4  # 3 (low cap) + 1 (source ext)
    assert scored["src/high.py"] == 6   # 5 (high) + 1 (source ext)


def test_penalty_applies_to_fixtures_mocks_and_dunder_tests():
    files = [
        {"path": "src/fixtures/data.py", "size": 100},
        {"path": "src/mocks/server.js", "size": 100},
        {"path": "src/__tests__/app.test.ts", "size": 100},
    ]
    scored = {entry["path"]: entry["score"] for entry in score_files(files, [], limit=10)}
    assert scored["src/fixtures/data.py"] < 0
    assert scored["src/mocks/server.js"] < 0
    assert scored["src/__tests__/app.test.ts"] < 0


def test_rank_files_respects_depth_limits():
    files = [{"path": f"src/file_{i:02d}.py", "size": 100} for i in range(30)]

    quick_ranked = rank_files(files, [], limit=DEPTH_LIMITS["quick"])
    standard_ranked = rank_files(files, [], limit=DEPTH_LIMITS["standard"])

    assert len(quick_ranked) == 10
    assert len(standard_ranked) == 20


def test_read_snapshot_lines_and_missing_path():
    snapshot = {
        "app.py": "\n".join(f"line_{i}" for i in range(1, 150))
    }

    chunk = read_snapshot_lines(snapshot, "app.py", start=5, end=7)
    assert chunk == "5: line_5\n6: line_6\n7: line_7"

    capped = read_snapshot_lines(snapshot, "app.py", start=1, end=200)
    assert len(capped.splitlines()) == 100

    missing = read_snapshot_lines(snapshot, "nope.py", start=1, end=10)
    assert "not found in snapshot" in missing.lower()


def test_fetch_and_scan_snapshot_memory_cap(monkeypatch):
    def fake_get_file_text(owner, repo, path, sha):
        return "x = 1\n" * 10  # 60 bytes each

    monkeypatch.setattr(ranker, "get_file_text", fake_get_file_text)
    files = [
        {"path": "a.py", "size": 60},
        {"path": "b.py", "size": 60},
        {"path": "c.py", "size": 60},
    ]

    counts, _, snapshot, snapshot_truncated = fetch_and_scan(
        "o", "r", "sha", files, max_snapshot_bytes=120
    )
    assert counts["scanned"] == 3
    assert len(snapshot) == 2
    assert snapshot_truncated is True
