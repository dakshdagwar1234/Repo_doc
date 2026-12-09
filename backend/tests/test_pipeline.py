from app import pipeline
from app.llm import LLMNotConfigured


class FakePipelineLLM:
    def __init__(self, replies, max_calls=25):
        self.replies = list(replies)
        self.max_calls = max_calls
        self.calls_used = 0

    @property
    def calls_left(self):
        return max(0, self.max_calls - self.calls_used)

    def complete(self, system, messages, max_tokens=800, temperature=0.0):
        self.calls_used += 1
        return self.replies.pop(0)


def _patch_github(monkeypatch):
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(
        pipeline,
        "get_file_tree",
        lambda o, r, sha: ([{"path": "app.py", "size": 50}], 1, False),
    )
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [
                {
                    "file": "app.py",
                    "line": 1,
                    "rule_id": "unsafe-eval-exec",
                    "severity": "high",
                    "title": "Dynamic eval/exec call",
                    "snippet": "eval(user_input)",
                }
            ],
            "snapshot": {"app.py": "eval(user_input)\n"},
            "snapshot_truncated": False,
            "scanned": 1,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )


def test_pipeline_full_run_and_counts(monkeypatch):
    _patch_github(monkeypatch)
    llm = FakePipelineLLM(
        [
            '{"action": "report", "findings": ['
            '{"file": "app.py", "line": 1, "severity": "high", "title": "Eval", "reason": "Uses eval", "fix": "Avoid eval", "evidence": "eval(user_input)"},'
            '{"file": "missing.py", "line": 1, "severity": "high", "title": "Bad", "reason": "Bad", "fix": "Fix", "evidence": "x"}'
            "]}",
            '{"verdict": "confirmed", "why": "Confirmed eval"}',
        ]
    )
    events = []
    report = pipeline.run_scan(
        "https://github.com/o/r", focus="all", depth="quick", llm=llm, on_event=events.append
    )

    assert report["mode"] == "full"
    assert report["llm_calls"] == 2
    assert len(report["findings"]) == 1
    c = report["counts"]
    assert c == {
        "candidates": 2,
        "rejected_by_checks": 1,
        "rejected_by_verifier": 0,
        "verified": 1,
        "not_checked": 0,
    }
    assert (
        c["candidates"]
        == c["rejected_by_checks"] + c["rejected_by_verifier"] + c["verified"] + c["not_checked"]
    )
    assert any(e.get("message") == "fetching tree" for e in events)


def test_pipeline_llm_unavailable_falls_back_to_rules_only(monkeypatch):
    _patch_github(monkeypatch)

    class BrokenLLM:
        calls_used = 0
        calls_left = 25

        def complete(self, *args, **kwargs):
            raise LLMNotConfigured("Groq API key is not configured.")

    report = pipeline.run_scan("https://github.com/o/r", llm=BrokenLLM())
    assert report["mode"] == "rules_only"
    assert "not configured" in report["message"]
    assert report["findings"] == []
    assert len(report["rule_matches"]) == 1
    assert report["rule_matches"][0]["label"] == "not LLM-verified"
