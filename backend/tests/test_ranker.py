from app.ranker import DEPTH_LIMITS, rank_files


def test_routes_auth_file_with_hits_outranks_test_file():
    files = [
        {"path": "tests/test_utils.py", "size": 200},
        {"path": "src/routes/auth.py", "size": 500},
    ]
    hits = [
        {
            "file": "src/routes/auth.py",
            "line": 10,
            "rule_id": "sql-string-formatting",
            "severity": "high",
            "title": "SQL built via string concatenation or f-string",
            "snippet": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
        }
    ]

    ranked = rank_files(files, hits, limit=10)
    assert ranked == ["src/routes/auth.py", "tests/test_utils.py"]


def test_rank_files_respects_depth_limits():
    files = [{"path": f"src/file_{i:02d}.py", "size": 100} for i in range(30)]

    quick_ranked = rank_files(files, [], limit=DEPTH_LIMITS["quick"])
    standard_ranked = rank_files(files, [], limit=DEPTH_LIMITS["standard"])

    assert len(quick_ranked) == 10
    assert len(standard_ranked) == 20
