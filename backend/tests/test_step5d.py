import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
import httpx

from app import llm as llm_mod
from app import main, pipeline
from app.llm import LLMClient, LLMError
from app.rules import mask_literals


def _fake_request(xff="", client_host="127.0.0.1"):
    headers = {"x-forwarded-for": xff} if xff else {}
    return SimpleNamespace(headers=headers, client=SimpleNamespace(host=client_host))


def test_repro_client_ip_behind_render_proxies(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    assert main._get_client_ip(_fake_request("203.0.113.7, 10.24.225.13")) == "203.0.113.7"
    assert main._get_client_ip(_fake_request("1.1.1.1, 203.0.113.7, 10.29.62.5")) == "203.0.113.7"
    assert main._get_client_ip(_fake_request("10.1.1.1, 10.2.2.2", "198.51.100.4")) == "198.51.100.4"
    assert main._get_client_ip(_fake_request(" , unknown, 2001:db8::1, garbage, ::1")) == "2001:db8::1"

    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "2")
    assert main._get_client_ip(_fake_request("1.1.1.1, 203.0.113.7, 9.9.9.9, 10.0.0.1")) == "203.0.113.7"


def test_repro_debug_ip_endpoint(monkeypatch):
    client = TestClient(main.app)
    monkeypatch.delenv("ENABLE_DEBUG_ENDPOINTS", raising=False)
    assert client.get("/api/debug/ip").status_code == 404

    monkeypatch.setenv("ENABLE_DEBUG_ENDPOINTS", "1")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    resp = client.get(
        "/api/debug/ip",
        headers={"X-Forwarded-For": "203.0.113.7, 10.24.225.13"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["xff"] == "203.0.113.7, 10.24.225.13"
    assert body["chosen"] == "203.0.113.7"
    assert body["hops"] == 1
    assert "client_host" in body


def test_repro_llm_empty_reply_retry_fallback_and_token_floor(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_key")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("GROQ_FALLBACK_MODEL", "openai/gpt-oss-20b")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.setattr(llm_mod, "_sleep", lambda s: None)

    # 1) Empty then ok on same model succeeds with 1 retry and 1 logical call
    seen_payloads = []
    replies = ["   ", "ok"]

    def transport_empty_then_ok(request):
        payload = json.loads(request.content.decode("utf-8"))
        seen_payloads.append(payload)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": replies.pop(0)}}]},
        )

    c1 = LLMClient(transport=httpx.MockTransport(transport_empty_then_ok))
    assert c1.complete("sys", [{"role": "user", "content": "hi"}], max_tokens=1500) == "ok"
    assert len(seen_payloads) == 2
    assert seen_payloads[0]["model"] == "openai/gpt-oss-120b"
    assert seen_payloads[1]["model"] == "openai/gpt-oss-120b"
    assert seen_payloads[0]["max_tokens"] == 2500
    assert c1.calls_used == 1

    # 2) Verifier call at 800 keeps 800 floor; empty twice moves to fallback model
    seen_models = []

    def transport_empty_twice_then_fallback(request):
        payload = json.loads(request.content.decode("utf-8"))
        seen_models.append((payload["model"], payload["max_tokens"]))
        if payload["model"] == "openai/gpt-oss-120b":
            return httpx.Response(200, json={"choices": [{"message": {"content": ""}}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": "fallback ok"}}]})

    c2 = LLMClient(transport=httpx.MockTransport(transport_empty_twice_then_fallback))
    assert c2.complete("sys", [{"role": "user", "content": "hi"}], max_tokens=800) == "fallback ok"
    assert seen_models == [
        ("openai/gpt-oss-120b", 800),
        ("openai/gpt-oss-120b", 800),
        ("openai/gpt-oss-20b", 800),
    ]
    assert c2.calls_used == 1


def test_repro_mask_literals_keeps_key_names():
    assert (
        mask_literals("app.config['SECRET_KEY_HMAC'] = 'secret'")
        == "app.config['SECRET_KEY_HMAC'] = '****(6 chars)'"
    )
    assert mask_literals("user.password = 'admin123'") == "user.password = '****(8 chars)'"
    assert mask_literals("{'password': 'abcdefgh'}") == "{'password': '****(8 chars)'}"


def test_repro_pipeline_merge_identical_findings_and_ai_reviewed_count(monkeypatch):
    class FakeLLM:
        def __init__(self, replies):
            self.replies = list(replies)
            self.calls_used = 0
            self.calls_left = 25

        def complete(self, system, messages, max_tokens=800, temperature=0.0):
            self.calls_used += 1
            self.calls_left -= 1
            return self.replies.pop(0)

    snap = {
        "a.py": "eval(user_input)\n",
        "b.py": "eval(user_input)\n",
        "c.py": "print('ok')\n",
    }
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(
        pipeline,
        "get_file_tree",
        lambda o, r, sha: (
            [{"path": p, "size": 20} for p in snap],
            len(snap),
            False,
        ),
    )
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [
                {
                    "file": "a.py",
                    "line": 1,
                    "rule_id": "unsafe-eval-exec",
                    "severity": "high",
                    "title": "Dynamic eval",
                    "snippet": "eval(user_input)",
                    "in_comment": False,
                }
            ],
            "snapshot": snap,
            "snapshot_truncated": False,
            "scanned": 3,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )

    llm = FakeLLM(
        [
            '{"action": "read_file", "path": "c.py", "start": 1, "end": 5}',
            json.dumps(
                {
                    "action": "report",
                    "findings": [
                        {
                            "file": "a.py",
                            "line": 1,
                            "severity": "high",
                            "category": "vulnerability",
                            "title": "Dynamic eval",
                            "reason": "Evaluates user input.",
                            "fix": "Avoid eval.",
                            "evidence": "eval(user_input)",
                        },
                        {
                            "file": "b.py",
                            "line": 1,
                            "severity": "high",
                            "category": "vulnerability",
                            "title": "Dynamic eval",
                            "reason": "Evaluates user input.",
                            "fix": "Avoid eval.",
                            "evidence": "eval(user_input)",
                        },
                    ],
                }
            ),
            '{"verdict": "confirmed", "why": "Direct eval"}',
        ]
    )

    report = pipeline.run_scan("https://github.com/o/r", llm=llm)
    assert pipeline.SCANNER_VERSION == "3"
    assert report["scanner_version"] == "3"
    assert report["files_reviewed_by_ai"] == 2
    assert len(report["findings"]) == 1
    assert report["findings"][0]["reason"].endswith("also in: b.py")

    # rules_only sets files_reviewed_by_ai to 0
    class FailingLLM:
        calls_used = 0
        calls_left = 25

        def complete(self, *a, **kw):
            raise LLMError("down")

    ro = pipeline.run_scan("https://github.com/o/r", llm=FailingLLM())
    assert ro["mode"] == "rules_only"
    assert ro["files_reviewed_by_ai"] == 0
