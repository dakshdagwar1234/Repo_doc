import json

from app import pipeline
from app.agent import _build_seed_message
from app.rules import scan_text


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls_used = 0
        self.calls_left = 25

    def complete(self, system, messages, max_tokens=800, temperature=0.0):
        self.calls_used += 1
        self.calls_left -= 1
        return self.replies.pop(0)


def test_repro_seed_prefers_config_paths_over_html_tutorial():
    snapshot = {
        "a.html": 'secret: "htmlsecret"\n',
        "app/views/tutorial/a2.html": 'secret: "tutorialsec"\n',
        "config/env/all.js": 'cookieSecret: "FAKECOOKIE123"\n',
    }
    hits = [
        {"file": "a.html", "line": 1, "rule_id": "hardcoded-secret", "severity": "high", "in_comment": False},
        {"file": "app/views/tutorial/a2.html", "line": 1, "rule_id": "hardcoded-secret", "severity": "high", "in_comment": False},
        {"file": "config/env/all.js", "line": 1, "rule_id": "hardcoded-secret", "severity": "high", "in_comment": False},
    ]
    seed = _build_seed_message(snapshot, ["config/env/all.js", "a.html"], hits, focus="all")
    pos_config = seed.index("hardcoded-secret at config/env/all.js:1")
    pos_html = seed.index("hardcoded-secret at a.html:1")
    assert pos_config < pos_html


def test_repro_merge_keeps_highest_priority_path_representative(monkeypatch):
    snap = {
        "app/views/a2.html": 'secret: "supersecret"\n',
        "config/env/all.js": 'secret: "supersecret"\n',
    }
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(
        pipeline,
        "get_file_tree",
        lambda o, r, sha: ([{"path": p, "size": 30} for p in snap], len(snap), False),
    )
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [],
            "snapshot": snap,
            "snapshot_truncated": False,
            "scanned": 2,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )

    llm = FakeLLM(
        [
            json.dumps(
                {
                    "action": "report",
                    "findings": [
                        {
                            "file": "app/views/a2.html",
                            "line": 1,
                            "severity": "high",
                            "category": "secret",
                            "title": "Hardcoded secret",
                            "reason": "Secret literal hardcoded.",
                            "fix": "Use env var.",
                            "evidence": 'secret: "****(11 chars)"',
                        },
                        {
                            "file": "config/env/all.js",
                            "line": 1,
                            "severity": "high",
                            "category": "secret",
                            "title": "Hardcoded secret",
                            "reason": "Secret literal hardcoded.",
                            "fix": "Use env var.",
                            "evidence": 'secret: "****(11 chars)"',
                        },
                    ],
                }
            ),
            '{"verdict": "confirmed", "why": "Hardcoded secret in config"}',
        ]
    )

    report = pipeline.run_scan("https://github.com/o/r", llm=llm)
    assert len(report["findings"]) == 1
    assert report["findings"][0]["file"] == "config/env/all.js"
    assert report["findings"][0]["reason"].endswith("also in: app/views/a2.html")


def test_repro_unsafe_html_ignores_static_document_write():
    assert scan_text("page.html", 'document.write("<script src=\\"/app.js\\"></script>");') == []
    assert scan_text("page.js", "document.write('<p>Static text</p>');") == []

    # Dynamic concatenation or variables still fire
    assert len(scan_text("page.js", 'document.write("<p>" + userInput + "</p>");')) == 1
    assert len(scan_text("page.js", "document.write(userHtml);")) == 1
    assert len(scan_text("page.js", "document.write(`<div>${name}</div>`);")) == 1
