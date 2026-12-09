from app import pipeline
from app.llm import LLMError, LLMNotConfigured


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


def _patch_github(monkeypatch, hits=None):
    default_hits = [
        {
            "file": "app.py",
            "line": 1,
            "rule_id": "unsafe-eval-exec",
            "severity": "high",
            "title": "Dynamic eval/exec call",
            "snippet": "eval(user_input)",
            "in_comment": False,
        }
    ]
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
            "hits": default_hits if hits is None else hits,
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


def test_pipeline_rules_only_hides_low_labels_comments_and_caps_at_15(monkeypatch):
    many_hits = [
        {
            "file": f"f{i:02d}.py",
            "line": 1,
            "rule_id": "missing-auth-hint",
            "severity": "low",
            "title": "Possible missing auth (needs review)",
            "snippet": "@app.get('/x')",
            "in_comment": False,
        }
        for i in range(4)
    ] + [
        {
            "file": "secrets.js",
            "line": 2,
            "rule_id": "hardcoded-secret",
            "severity": "high",
            "title": "Hardcoded secret or credential",
            "snippet": '// password = "****(16 chars)"',
            "in_comment": True,
        }
    ] + [
        {
            "file": f"src_{i:02d}.py",
            "line": i + 1,
            "rule_id": "debug-mode-enabled",
            "severity": "medium",
            "title": "Debug mode enabled",
            "snippet": "DEBUG = True",
            "in_comment": False,
        }
        for i in range(18)
    ]
    _patch_github(monkeypatch, hits=many_hits)

    class BrokenLLM:
        calls_used = 0
        calls_left = 25

        def complete(self, *args, **kwargs):
            raise LLMNotConfigured("groq/openai/gpt-oss-120b: key missing")

    report = pipeline.run_scan("https://github.com/o/r", llm=BrokenLLM())
    assert report["mode"] == "rules_only"
    assert "Stage 'agent' failed:" in report["message"]
    assert report["hidden_low_note"] == "4 low-severity hints hidden"
    assert len(report["rule_matches"]) == 15
    assert all(m["severity"] != "low" for m in report["rule_matches"])
    assert report["rule_matches"][0]["title"] == "Hardcoded secret or credential (in a comment)"


def test_pipeline_records_masked_debug_sample_on_bad_reply_and_verifier_stage_error(monkeypatch):
    _patch_github(monkeypatch)

    class BadThenErrorLLM:
        calls_used = 0
        calls_left = 25

        def complete(self, *args, **kwargs):
            self.calls_used += 1
            if self.calls_used == 1:
                return 'garbage AKIAFAKEFAKEFAKE0000 ' + ("x" * 400)
            if self.calls_used == 2:
                return (
                    '{"action": "report", "findings": ['
                    '{"file": "app.py", "line": 1, "severity": "high", "title": "Eval", '
                    '"reason": "Uses eval", "fix": "Avoid", "evidence": "eval(user_input)"}'
                    "]}"
                )
            raise LLMError("groq/openai/gpt-oss-120b: rate limited (429)")

    report = pipeline.run_scan("https://github.com/o/r", llm=BadThenErrorLLM())
    assert report["mode"] == "rules_only"
    assert "Stage 'verifier' failed:" in report["message"]
    assert len(report["debug"]) == 1
    assert report["debug"][0]["stage"] == "agent"
    assert "AKIAFAKEFAKEFAKE0000" not in report["debug"][0]["sample"]
    assert "AKIA****" in report["debug"][0]["sample"]
    assert len(report["debug"][0]["sample"]) <= 300


def test_pipeline_reports_agent_tool_calls_and_dropped_findings(monkeypatch):
    _patch_github(monkeypatch)
    llm = FakePipelineLLM(
        [
            '{"action": "read_file", "path": "app.py", "start": 1, "end": 5}',
            '{"action": "report", "findings": ['
            '{"file": "app.py", "line": 1, "severity": "high", "title": "Eval", "reason": "Uses eval", "fix": "Avoid", "evidence": "eval(user_input)"},'
            '{"file": "app.py", "line": 1, "severity": "high", "title": "Dup", "reason": "Dup", "fix": "Avoid", "evidence": "eval(user_input)"},'
            '{"file": "missing.py", "line": 1, "severity": "high", "title": "Bad", "reason": "Bad", "fix": "Fix", "evidence": "x"},'
            '{"file": "app.py", "line": 99, "severity": "high", "title": "Bad", "reason": "Bad", "fix": "Fix", "evidence": "x"},'
            '{"file": "app.py", "line": 1, "severity": "high", "title": "Bad", "reason": "Bad", "fix": "Fix", "evidence": "wrong"},'
            '{"file": "app.py", "line": 1, "severity": "critical", "title": "Bad", "reason": "Bad", "fix": "Fix", "evidence": "eval(user_input)"}'
            "]}",
            '{"verdict": "confirmed", "why": "ok"}',
        ]
    )
    report = pipeline.run_scan("https://github.com/o/r", llm=llm)
    assert report["mode"] == "full"
    assert report["agent_tool_calls"] == 1
    assert report["dropped_findings"] == [
        {"file": "missing.py", "line": 1, "reason": "file missing"},
        {"file": "app.py", "line": 99, "reason": "line out of range"},
        {"file": "app.py", "line": 1, "reason": "evidence mismatch"},
        {"file": "app.py", "line": 1, "reason": "bad severity"},
        {"file": "app.py", "line": 1, "reason": "duplicate"},
    ]


def test_pipeline_report_never_contains_raw_secret(monkeypatch):
    import json

    raw_secret = "FAKEFAKEFAKEFAKEFAKEFAKEFAKE12"
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(
        pipeline,
        "get_file_tree",
        lambda o, r, sha: ([{"path": "config/env/all.js", "size": 50}], 1, False),
    )
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [],
            "snapshot": {"config/env/all.js": f'cookieSecret: "{raw_secret}"\n'},
            "snapshot_truncated": False,
            "scanned": 1,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )
    llm = FakePipelineLLM(
        [
            '{"action": "report", "findings": ['
            '{"file": "config/env/all.js", "line": 1, "severity": "high", "title": "Hardcoded secret", '
            '"reason": "Secret in config", "fix": "Use env", "evidence": "cookieSecret: \\"****(30 chars)\\""}'
            "]}",
            '{"verdict": "confirmed", "why": "Hardcoded cookieSecret"}',
        ]
    )
    report = pipeline.run_scan("https://github.com/o/r", llm=llm)
    assert len(report["findings"]) == 1
    assert raw_secret not in json.dumps(report)
    assert "****(30 chars)" in report["findings"][0]["evidence"]
