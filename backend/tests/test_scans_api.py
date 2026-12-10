from datetime import datetime, timezone
import threading
import time
import uuid

from fastapi.testclient import TestClient

from app import main
from app.github import GitHubError
from app.pipeline import SCANNER_VERSION


class FakeDB:
    def __init__(self):
        self.scans = {}
        self.rate_limits = {}
        self.lock = threading.Lock()

    def init_db(self):
        pass

    def mark_stale_scans_failed(self):
        return 0

    def create_scan(
        self,
        session_id,
        repo_url,
        owner,
        repo,
        branch,
        commit_sha,
        focus,
        depth,
        is_example=False,
    ):
        scan_id = str(uuid.uuid4())
        with self.lock:
            self.scans[scan_id] = {
                "id": scan_id,
                "session_id": session_id,
                "repo_url": repo_url,
                "owner": owner,
                "repo": repo,
                "branch": branch,
                "commit_sha": commit_sha,
                "focus": focus,
                "depth": depth,
                "status": "queued",
                "mode": None,
                "files_scanned": 0,
                "files_total": 0,
                "report": None,
                "events": [],
                "error": None,
                "cached": False,
                "is_example": is_example,
                "created_at": datetime.now(timezone.utc),
            }
        return scan_id

    def set_status(self, scan_id, status):
        with self.lock:
            self.scans[scan_id]["status"] = status

    def append_event(self, scan_id, event):
        with self.lock:
            if len(self.scans[scan_id]["events"]) < 200:
                self.scans[scan_id]["events"].append(event)

    def save_report(self, scan_id, report):
        with self.lock:
            s = self.scans[scan_id]
            s["status"] = "done"
            s["mode"] = report["mode"]
            s["files_scanned"] = report["files_scanned"]
            s["files_total"] = report["files_total"]
            s["report"] = report
            s["error"] = None

    def fail_scan(self, scan_id, message):
        with self.lock:
            s = self.scans[scan_id]
            s["status"] = "failed"
            s["error"] = message

    def get_scan(self, scan_id):
        with self.lock:
            row = self.scans.get(scan_id)
            if not row:
                return None
            return {k: v for k, v in row.items() if k != "session_id"}

    def list_scans_for_session(self, session_id, limit=50):
        with self.lock:
            rows = [
                {
                    "id": s["id"],
                    "repo": f"{s['owner']}/{s['repo']}",
                    "branch": s["branch"],
                    "sha": s["commit_sha"][:7],
                    "status": s["status"],
                    "mode": s["mode"],
                    "verified_count": len((s["report"] or {}).get("findings", [])),
                    "created_at": s["created_at"],
                }
                for s in self.scans.values()
                if s["session_id"] == session_id
            ]
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return rows[:limit]

    def list_examples(self):
        with self.lock:
            return [
                {
                    "id": s["id"],
                    "repo": f"{s['owner']}/{s['repo']}",
                    "branch": s["branch"],
                    "sha": s["commit_sha"][:7],
                    "status": s["status"],
                    "mode": s["mode"],
                    "verified_count": len((s["report"] or {}).get("findings", [])),
                    "created_at": s["created_at"],
                }
                for s in self.scans.values()
                if s["is_example"] and s["status"] == "done"
            ]

    def find_cached(self, owner, repo, sha, focus, depth, scanner_version=SCANNER_VERSION):
        with self.lock:
            for s in reversed(list(self.scans.values())):
                report = s.get("report") or {}
                if (
                    s["owner"].lower() == owner.lower()
                    and s["repo"].lower() == repo.lower()
                    and s["commit_sha"] == sha
                    and s["focus"] == focus
                    and s["depth"] == depth
                    and s["status"] == "done"
                    and s["mode"] == "full"
                    and not report.get("message")
                    and not report.get("timed_out")
                    and report.get("scanner_version", "") == scanner_version
                ):
                    return s
        return None

    def copy_cached_scan(self, cached_id, session_id, repo_url):
        with self.lock:
            src = self.scans[cached_id]
            new_id = str(uuid.uuid4())
            self.scans[new_id] = {
                **src,
                "id": new_id,
                "session_id": session_id,
                "repo_url": repo_url,
                "cached": True,
                "is_example": False,
                "events": [],
                "created_at": datetime.now(timezone.utc),
            }
            return {"id": new_id, "status": "done", "cached": True}

    def count_fresh_scans_today(self):
        with self.lock:
            return sum(
                1
                for s in self.scans.values()
                if not s["cached"] and not s["is_example"]
            )

    def get_ip_count(self, ip):
        with self.lock:
            return self.rate_limits.get(ip, 0)

    def bump_ip_count(self, ip):
        with self.lock:
            self.rate_limits[ip] = self.rate_limits.get(ip, 0) + 1
            return self.rate_limits[ip]


def _setup(monkeypatch):
    fake_db = FakeDB()
    monkeypatch.setattr(main, "db", fake_db)
    monkeypatch.setattr(main, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(main, "LLMClient", lambda: object())
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "10")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "20")
    monkeypatch.delenv("EVAL_KEY", raising=False)
    monkeypatch.setattr(
        main,
        "run_scan",
        lambda url, focus="all", depth="quick", llm=None, on_event=None: {
            "scanner_version": SCANNER_VERSION,
            "repo": "o/r",
            "branch": "main",
            "sha": "abc1234",
            "files_total": 1,
            "files_scanned": 1,
            "files_unreadable": 0,
            "files_failed": 0,
            "timed_out": False,
            "mode": "full",
            "findings": [],
            "counts": {"candidates": 0, "rejected_by_checks": 0, "rejected_by_verifier": 0, "verified": 0, "not_checked": 0},
            "llm_calls": 1,
            "agent_tool_calls": 0,
            "dropped_findings": [],
            "rule_matches": [],
            "debug": [],
            "limitations": "test",
            "note": None,
            "message": None,
        },
    )
    return fake_db, TestClient(main.app)


def test_session_id_and_url_and_unknown_fields_and_body_size(monkeypatch):
    _, client = _setup(monkeypatch)
    sid = str(uuid.uuid4())

    assert client.post("/api/scans", json={"url": "https://github.com/o/r"}).status_code == 400
    assert client.post(
        "/api/scans", headers={"X-Session-Id": "not-uuid"}, json={"url": "https://github.com/o/r"}
    ).status_code == 400
    assert client.get("/api/scans", headers={"X-Session-Id": "bad"}).status_code == 400

    assert client.post(
        "/api/scans", headers={"X-Session-Id": sid}, json={"url": "not-a-url"}
    ).status_code == 400

    assert client.post(
        "/api/scans",
        headers={"X-Session-Id": sid},
        json={"url": "https://github.com/o/r", "extra": 123},
    ).status_code == 422

    oversized = '{"url": "https://github.com/o/r", "pad": "' + ("a" * 2500) + '"}'
    assert client.post(
        "/api/scans",
        headers={"X-Session-Id": sid, "Content-Type": "application/json"},
        content=oversized,
    ).status_code == 413


def test_post_poll_cache_history_examples_and_session_isolation(monkeypatch):
    fake_db, client = _setup(monkeypatch)
    sid1 = str(uuid.uuid4())
    sid2 = str(uuid.uuid4())

    # POST creates queued scan -> 202
    r1 = client.post(
        "/api/scans", headers={"X-Session-Id": sid1}, json={"url": "https://github.com/o/r"}
    )
    assert r1.status_code == 202
    body1 = r1.json()
    assert body1["cached"] is False
    scan_id = body1["id"]

    # Wait briefly for background thread to complete
    for _ in range(30):
        poll = client.get(f"/api/scans/{scan_id}").json()
        if poll["status"] == "done":
            break
        time.sleep(0.02)
    assert poll["status"] == "done"
    assert "session_id" not in poll
    assert "session_id" not in str(poll["report"])

    # Invalid UUID on GET -> 404
    assert client.get("/api/scans/not-a-uuid").status_code == 404

    # Second POST for same repo/sha/focus/depth -> cache hit (200, cached=True, limits not bumped)
    ip_before = fake_db.get_ip_count("testclient")
    r2 = client.post(
        "/api/scans", headers={"X-Session-Id": sid2}, json={"url": "https://github.com/o/r"}
    )
    assert r2.status_code == 200
    assert r2.json()["cached"] is True
    assert fake_db.get_ip_count("testclient") == ip_before

    # History returns only caller's scans, no full report
    h1 = client.get("/api/scans", headers={"X-Session-Id": sid1}).json()
    h2 = client.get("/api/scans", headers={"X-Session-Id": sid2}).json()
    assert len(h1) == 1
    assert len(h2) == 1
    assert h1[0]["id"] != h2[0]["id"]
    assert "report" not in h1[0]

    # Examples
    ex_id = fake_db.create_scan(None, "https://github.com/e/x", "e", "x", "main", "1234567", "all", "quick", is_example=True)
    fake_db.save_report(ex_id, {"mode": "full", "files_scanned": 1, "files_total": 1, "findings": []})
    examples = client.get("/api/examples").json()
    assert len(examples) == 1
    assert examples[0]["repo"] == "e/x"


def test_rate_limits_eval_key_and_spoofed_xff(monkeypatch):
    fake_db, client = _setup(monkeypatch)
    sid = str(uuid.uuid4())
    monkeypatch.setenv("MAX_SCANS_PER_IP_PER_DAY", "1")
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "5")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")

    # First scan from XFF right-most IP "9.9.9.9" (spoofed left-most "1.1.1.1" ignored)
    r1 = client.post(
        "/api/scans",
        headers={"X-Session-Id": sid, "X-Forwarded-For": "1.1.1.1, 9.9.9.9"},
        json={"url": "https://github.com/o/r1"},
    )
    assert r1.status_code == 202
    assert fake_db.get_ip_count("9.9.9.9") == 1
    assert fake_db.get_ip_count("1.1.1.1") == 0

    # Second scan with different spoofed left IP still hits 429 for 9.9.9.9
    monkeypatch.setattr(main, "get_latest_commit_sha", lambda o, r: ("diffsha", "main"))
    r2 = client.post(
        "/api/scans",
        headers={"X-Session-Id": sid, "X-Forwarded-For": "2.2.2.2, 9.9.9.9"},
        json={"url": "https://github.com/o/r2"},
    )
    assert r2.status_code == 429
    assert "resets_at" in r2.json()
    assert r2.json()["examples"] is True

    # EVAL_KEY bypasses per-IP limit
    monkeypatch.setenv("EVAL_KEY", "eval-secret")
    r3 = client.post(
        "/api/scans",
        headers={"X-Session-Id": sid, "X-Forwarded-For": "9.9.9.9", "X-Eval-Key": "eval-secret"},
        json={"url": "https://github.com/o/r3"},
    )
    assert r3.status_code == 202

    # Global limit -> 429
    monkeypatch.setenv("MAX_SCANS_PER_DAY", "2")
    r4 = client.post(
        "/api/scans",
        headers={"X-Session-Id": sid, "X-Eval-Key": "eval-secret"},
        json={"url": "https://github.com/o/r4"},
    )
    assert r4.status_code == 429

    # GET /api/limits
    lim = client.get("/api/limits", headers={"X-Forwarded-For": "9.9.9.9"}).json()
    assert lim["scans_left_today_for_you"] == 0
    assert lim["scans_left_today_global"] == 0
    assert "resets_at" in lim


def test_background_runner_failure_and_semaphore_concurrency(monkeypatch):
    fake_db, _ = _setup(monkeypatch)

    # Unexpected RuntimeError gives safe message (does not leak raw exception)
    s1 = fake_db.create_scan(None, "https://github.com/o/r", "o", "r", "main", "sha1", "all", "quick")
    monkeypatch.setattr(main, "run_scan", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("secret db password")))
    main._run_scan_background(s1, "https://github.com/o/r", "all", "quick")
    row1 = fake_db.get_scan(s1)
    assert row1["status"] == "failed"
    assert "secret db password" not in row1["error"]

    # Known GitHubError keeps safe message
    s2 = fake_db.create_scan(None, "https://github.com/o/r", "o", "r", "main", "sha2", "all", "quick")
    monkeypatch.setattr(main, "run_scan", lambda *a, **kw: (_ for _ in ()).throw(GitHubError("GitHub rate limited.")))
    main._run_scan_background(s2, "https://github.com/o/r", "all", "quick")
    assert fake_db.get_scan(s2)["error"] == "GitHub rate limited."

    # Semaphore limits concurrency to 2
    active = {"now": 0, "max": 0}
    lock = threading.Lock()

    def slow_scan(*a, **kw):
        with lock:
            active["now"] += 1
            active["max"] = max(active["max"], active["now"])
        time.sleep(0.1)
        with lock:
            active["now"] -= 1
        return {
            "mode": "full",
            "files_scanned": 1,
            "files_total": 1,
            "findings": [],
        }

    monkeypatch.setattr(main, "run_scan", slow_scan)
    threads = []
    for i in range(4):
        sid = fake_db.create_scan(None, "https://github.com/o/r", "o", "r", "main", f"s{i}", "all", "quick")
        t = threading.Thread(target=main._run_scan_background, args=(sid, "https://github.com/o/r", "all", "quick"))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    assert active["max"] == 2
