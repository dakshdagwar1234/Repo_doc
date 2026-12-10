import logging

from app import main
from tests.test_scans_api import _setup


def test_limits_defaults_and_fallback_and_clamping(monkeypatch, caplog):
    monkeypatch.delenv("MAX_SCANS_PER_IP_PER_DAY", raising=False)
    monkeypatch.delenv("MAX_SCANS_PER_DAY", raising=False)
    assert main.get_limits() == (20, 50)

    # Invalid values fall back to defaults (20, 50)
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "not-an-int")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "-5")
    assert main.get_limits() == (20, 50)

    # Zero falls back to default
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "0")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "0")
    assert main.get_limits() == (20, 50)

    # per_ip > global clamps per_ip to global and logs warning
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "60")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "50")
    with caplog.at_level(logging.WARNING):
        per_ip, global_max = main.get_limits()
    assert (per_ip, global_max) == (50, 50)
    assert "60" in caplog.text and "50" in caplog.text


def test_api_limits_for_you_capped_by_global_and_429_enforced(monkeypatch):
    fake_db, client = _setup(monkeypatch)
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "20")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "5")

    # Simulate 4 fresh scans today from other IPs -> 1 global left, 20 IP left
    for i in range(4):
        sid = fake_db.create_scan(None, f"https://github.com/o/r{i}", "o", f"r{i}", "main", f"sha{i}", "all", "quick")
        fake_db.save_report(sid, {"mode": "full", "files_scanned": 1, "files_total": 1, "findings": [], "scanner_version": "3"})

    lim = client.get("/api/limits").json()
    assert lim["scans_left_today_global"] == 1
    assert lim["scans_left_today_for_you"] == 1

    # Add 1 more global scan -> 0 global left, 0 for_you
    sid = fake_db.create_scan(None, "https://github.com/o/r4", "o", "r4", "main", "sha4", "all", "quick")
    fake_db.save_report(sid, {"mode": "full", "files_scanned": 1, "files_total": 1, "findings": [], "scanner_version": "3"})

    lim2 = client.get("/api/limits").json()
    assert lim2["scans_left_today_global"] == 0
    assert lim2["scans_left_today_for_you"] == 0

    # POST returns 429 even though caller IP has 0 scans used and even with EVAL_KEY
    import uuid
    sess = str(uuid.uuid4())
    r_no_eval = client.post("/api/scans", headers={"X-Session-Id": sess}, json={"url": "https://github.com/o/new"})
    assert r_no_eval.status_code == 429

    monkeypatch.setenv("EVAL_KEY", "eval-key-123")
    r_eval = client.post(
        "/api/scans",
        headers={"X-Session-Id": sess, "X-Eval-Key": "eval-key-123"},
        json={"url": "https://github.com/o/new"},
    )
    assert r_eval.status_code == 429
