import time

import pytest

from app import ranker
from app.github import RateLimitError
from app.ranker import fetch_and_scan
from app.rules import scan_text


def test_repro_1_real_secret_names():
    hits1 = scan_text("settings.py", 'SECRET_KEY = "django-insecure-abc123def456"')
    hits2 = scan_text("settings.py", 'DB_PASSWORD = "hunter2hunter2"')
    assert len(hits1) == 1
    assert len(hits2) == 1


def test_repro_2_mask_secrets_in_non_secret_hits_and_multiple_secrets():
    line = 'requests.get(u, headers={"Authorization": "Bearer ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"}, verify=False)'
    hits = scan_text("client.py", line)
    assert len(hits) >= 1
    for hit in hits:
        assert "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000" not in hit["snippet"]

    two_secrets = 'A = "AKIAFAKEFAKEFAKE0001"; B = "AKIAFAKEFAKEFAKE0002"'
    two_hits = scan_text("cfg.py", two_secrets)
    assert len(two_hits) >= 1
    for hit in two_hits:
        assert "AKIAFAKEFAKEFAKE0001" not in hit["snippet"]
        assert "AKIAFAKEFAKEFAKE0002" not in hit["snippet"]


def test_repro_3_form_feed_does_not_shift_line_numbers():
    text = "a = 1\n\x0c\nsubprocess.run(c, shell=True)\n"
    hits = scan_text("run.py", text)
    assert len(hits) == 1
    assert hits[0]["line"] == 3


def test_repro_5_fetch_and_scan_enforces_deadline_quickly(monkeypatch):
    def slow_get(owner, repo, path, sha):
        time.sleep(60)
        return "x = 1"

    monkeypatch.setattr(ranker, "get_file_text", slow_get)
    files = [{"path": f"f{i}.py", "size": 10} for i in range(4)]

    start = time.monotonic()
    result = fetch_and_scan("o", "r", "sha", files, timeout_seconds=2.0)
    elapsed = time.monotonic() - start
    assert elapsed < 3.5
    assert result["timed_out"] is True


def test_repro_6_all_failed_raises_and_empty_not_counted_as_scanned(monkeypatch):
    def fail_rate_limit(owner, repo, path, sha):
        raise RateLimitError("GitHub API rate limit exceeded.")

    monkeypatch.setattr(ranker, "get_file_text", fail_rate_limit)
    files = [{"path": "a.py", "size": 10}, {"path": "b.py", "size": 10}]
    with pytest.raises(RateLimitError):
        fetch_and_scan("o", "r", "sha", files)
