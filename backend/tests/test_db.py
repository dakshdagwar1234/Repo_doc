import os

import pytest

from app import db


def test_missing_database_url_raises_at_call_not_import(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(db.DatabaseNotConfiguredError, match="DATABASE_URL is not set"):
        db.get_ip_count("127.0.0.1")


def test_postgres_roundtrip_if_test_db_configured(monkeypatch):
    test_url = os.getenv("DATABASE_URL_TEST", "").strip()
    if not test_url:
        pytest.skip("DATABASE_URL_TEST is not set; skipping Postgres DB tests.")

    # Never touch main DATABASE_URL in tests
    monkeypatch.setenv("DATABASE_URL", test_url)
    db.init_db()

    scan_id = db.create_scan(
        session_id="11111111-1111-1111-1111-111111111111",
        repo_url="https://github.com/o/r",
        owner="o",
        repo="r",
        branch="main",
        commit_sha="abcdef1234567",
        focus="all",
        depth="quick",
    )
    db.append_event(scan_id, {"type": "status", "message": "fetching tree"})
    db.save_report(
        scan_id,
        {
            "mode": "full",
            "files_scanned": 1,
            "files_total": 1,
            "findings": [],
        },
    )
    row = db.get_scan(scan_id)
    assert row is not None
    assert row["status"] == "done"
