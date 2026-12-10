import json

from app import pipeline
from app.agent import _build_seed_message
from app.rules import mask_literals, mask_secrets, scan_text
from app.verifier import check_finding, verify_with_llm
from tests.test_scans_api import FakeDB


class ScriptedLLM:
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


def test_repro_1_hardcoded_secret_forms_and_negatives():
    positives = [
        ("app.py", "app.config['SECRET_KEY_HMAC'] = 'secret'"),
        ("app.py", "app.config['SECRET_KEY_HMAC_2'] = 'am0r3C0mpl3xK3y'"),
        ("app.py", r"app.secret_key = 'F12Zr47j\3yX R~X@H!jmM]Lwf/,?KT'"),
        ("models.py", "user.password = 'admin123'"),
    ]
    for path, line in positives:
        hits = scan_text(path, line)
        assert any(h["rule_id"] == "hardcoded-secret" for h in hits), f"Expected hit for: {line}"

    # Negatives must stay clean
    assert scan_text("cfg.py", 'password = os.getenv("PW")') == []
    assert scan_text("cfg.py", 'api_key = "${KEY}"') == []
    assert scan_text("cfg.py", 'secret = "{{vault}}"') == []
    assert scan_text("form.js", 'password_field = "Password"') == []
    assert scan_text("form.html", 'password_field = "Password"') == []
    assert scan_text("cfg.py", 'secret = "short"') == []
    assert scan_text("cfg.py.example", "app.config['SECRET_KEY_HMAC'] = 'secret'") == []


def test_repro_2_mask_secrets_masks_all_four_secret_lines():
    cases = [
        ("app.config['SECRET_KEY_HMAC'] = 'secret'", "secret"),
        ("app.config['SECRET_KEY_HMAC_2'] = 'am0r3C0mpl3xK3y'", "am0r3C0mpl3xK3y"),
        (r"app.secret_key = 'F12Zr47j\3yX R~X@H!jmM]Lwf/,?KT'", r"F12Zr47j\3yX R~X@H!jmM]Lwf/,?KT"),
        ("user.password = 'admin123'", "admin123"),
    ]
    for line, raw in cases:
        masked = mask_secrets(line)
        assert raw not in masked, f"Raw secret remained in: {masked}"
        assert "****(" in masked


def test_repro_3_jwt_signature_rule_separate_from_tls():
    jwt_hits = scan_text("auth.py", "decoded = jwt.decode(token, verify = False)")
    assert [h["rule_id"] for h in jwt_hits] == ["jwt-signature-not-verified"]
    assert jwt_hits[0]["severity"] == "high"

    tls_hits = scan_text("client.py", "requests.get(u, verify=False)")
    assert [h["rule_id"] for h in tls_hits] == ["tls-verification-disabled"]

    assert [
        h["rule_id"]
        for h in scan_text("auth.py", 'jwt.decode(t, k, options={"verify_signature": False})')
    ] == ["jwt-signature-not-verified"]
    assert [
        h["rule_id"]
        for h in scan_text("auth.py", 'jwt.decode(t, algorithms=["none"])')
    ] == ["jwt-signature-not-verified"]


def test_repro_4_sql_string_formatting_assignment_and_negatives():
    hits = scan_text(
        "views.py",
        "str_query = \"SELECT first_name FROM customer WHERE username = '%s';\" % search_term",
    )
    assert any(h["rule_id"] == "sql-string-formatting" for h in hits)
    assert any(
        h["rule_id"] == "sql-string-formatting"
        for h in scan_text("views.py", 'q = "UPDATE u SET name = \'{}\'".format(name)')
    )
    assert any(
        h["rule_id"] == "sql-string-formatting"
        for h in scan_text("views.py", 'q = "DELETE FROM u WHERE id = " + uid')
    )
    assert any(
        h["rule_id"] == "sql-string-formatting"
        for h in scan_text("views.py", 'q = f"SELECT * FROM u WHERE id = {uid}"')
    )

    assert scan_text("views.py", 'cursor.execute("SELECT * FROM t WHERE id=%s", (uid,))') == []
    assert scan_text("views.py", 'q = "SELECT 1"') == []


def test_repro_5_render_template_string_rule():
    hits = scan_text("views.py", "return render_template_string(template, dir=dir)")
    assert len(hits) == 1
    assert hits[0]["rule_id"] == "render-template-string"
    assert hits[0]["severity"] == "medium"
    assert hits[0]["title"] == "Possible template injection (needs review)"

    assert scan_text("views.py", "return render_template('index.html')") == []


def test_repro_6_seed_excludes_low_severity_hits():
    snap = {"routes.py": "@app.get('/items')\ndef items():\n    return []\n"}
    hits = [
        {
            "file": "routes.py",
            "line": 1,
            "rule_id": "missing-auth-hint",
            "severity": "low",
            "title": "Possible missing auth (needs review)",
            "in_comment": False,
        }
    ]
    seed = _build_seed_message(snap, ["routes.py"], hits, focus="all")
    assert "missing-auth-hint" not in seed


def test_repro_7_check_finding_rejects_non_secret_in_test_paths_allows_secrets():
    test_paths = [
        "tests/test_app.py",
        "test_auth.py",
        "auth_test.py",
        "conftest.py",
        "app.test.js",
    ]
    for path in test_paths:
        snap = {path: 'eval(user_input)\nsecret_key = "my_test_secret_value"\n'}
        vuln = {
            "file": path,
            "line": 1,
            "severity": "high",
            "category": "vulnerability",
            "title": "Dynamic eval",
            "reason": "Evaluates input",
            "fix": "Avoid eval",
            "evidence": "eval(user_input)",
        }
        assert check_finding(snap, vuln) == (False, "test file")

        sec = {
            "file": path,
            "line": 2,
            "severity": "high",
            "category": "secret",
            "title": "Hardcoded secret",
            "reason": "Secret in file",
            "fix": "Use env",
            "evidence": 'secret_key = "****(20 chars)"',
        }
        assert check_finding(snap, sec) == (True, "ok")


def test_repro_8_pipeline_focus_filters_by_category(monkeypatch):
    snap = {
        "app.py": "eval(user_input)\nSECRET_KEY = 'supersecretval'\n"
    }
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(pipeline, "get_file_tree", lambda o, r, sha: ([{"path": "app.py", "size": 50}], 1, False))
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [],
            "snapshot": snap,
            "snapshot_truncated": False,
            "scanned": 1,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )

    agent_reply = json.dumps(
        {
            "action": "report",
            "findings": [
                {
                    "file": "app.py",
                    "line": 1,
                    "severity": "high",
                    "category": "vulnerability",
                    "title": "Dynamic eval",
                    "reason": "Uses eval",
                    "fix": "Avoid eval",
                    "evidence": "eval(user_input)",
                },
                {
                    "file": "app.py",
                    "line": 2,
                    "severity": "high",
                    "category": "secret",
                    "title": "Hardcoded SECRET_KEY",
                    "reason": "Secret in code",
                    "fix": "Use env",
                    "evidence": "SECRET_KEY = '****(14 chars)'",
                },
            ],
        }
    )

    rep_secrets = pipeline.run_scan(
        "https://github.com/o/r",
        focus="secrets",
        llm=ScriptedLLM([agent_reply, '{"verdict": "confirmed", "why": "secret"}']),
    )
    assert len(rep_secrets["findings"]) == 1
    assert rep_secrets["findings"][0]["category"] == "secret"
    assert any(d["reason"] == "out of focus" for d in rep_secrets["dropped_findings"])

    rep_security = pipeline.run_scan(
        "https://github.com/o/r",
        focus="security",
        llm=ScriptedLLM([agent_reply, '{"verdict": "confirmed", "why": "eval"}']),
    )
    assert len(rep_security["findings"]) == 1
    assert rep_security["findings"][0]["category"] == "vulnerability"
    assert any(d["reason"] == "out of focus" for d in rep_security["dropped_findings"])

    rep_all = pipeline.run_scan(
        "https://github.com/o/r",
        focus="all",
        llm=ScriptedLLM(
            [
                agent_reply,
                '{"verdict": "confirmed", "why": "eval"}',
                '{"verdict": "confirmed", "why": "secret"}',
            ]
        ),
    )
    assert len(rep_all["findings"]) == 2


def test_repro_9_verifier_applies_corrected_title():
    snap = {"auth.py": "decoded = jwt.decode(token, verify = False)\n"}
    finding = {
        "file": "auth.py",
        "line": 1,
        "severity": "medium",
        "title": "TLS verification disabled",
        "reason": "Disables verification",
        "fix": "Verify signature",
        "evidence": "decoded = jwt.decode(token, verify = False)",
    }
    llm = ScriptedLLM(
        [
            json.dumps(
                {
                    "verdict": "confirmed",
                    "why": "JWT decode disables signature check",
                    "corrected_title": "JWT signature verification disabled",
                    "corrected_severity": "high",
                }
            )
        ]
    )
    verdict, _ = verify_with_llm(llm, snap, finding)
    assert verdict == "confirmed"
    assert finding["title"] == "JWT signature verification disabled"
    assert finding["severity"] == "high"

    # Invalid corrected values are ignored and >80 char titles are truncated
    f2 = {**finding, "title": "Orig title", "severity": "medium"}
    llm_bad = ScriptedLLM(
        [
            json.dumps(
                {
                    "verdict": "confirmed",
                    "why": "ok",
                    "corrected_title": 123,
                    "corrected_severity": "critical",
                }
            ),
            json.dumps(
                {
                    "verdict": "confirmed",
                    "why": "ok",
                    "corrected_title": "X" * 100,
                }
            ),
        ]
    )
    verify_with_llm(llm_bad, snap, f2)
    assert f2["title"] == "Orig title"
    assert f2["severity"] == "medium"
    verify_with_llm(llm_bad, snap, f2)
    assert len(f2["title"]) == 80


def test_repro_10_cache_requires_current_scanner_version():
    assert pipeline.SCANNER_VERSION == "3"
    fdb = FakeDB()
    old_id = fdb.create_scan(None, "https://github.com/o/r", "o", "r", "main", "sha1", "all", "quick")
    fdb.save_report(old_id, {"mode": "full", "files_scanned": 1, "files_total": 1, "findings": []})
    assert fdb.find_cached("o", "r", "sha1", "all", "quick", pipeline.SCANNER_VERSION) is None

    new_id = fdb.create_scan(None, "https://github.com/o/r", "o", "r", "main", "sha2", "all", "quick")
    fdb.save_report(
        new_id,
        {
            "mode": "full",
            "files_scanned": 1,
            "files_total": 1,
            "findings": [],
            "scanner_version": pipeline.SCANNER_VERSION,
        },
    )
    assert fdb.find_cached("o", "r", "sha2", "all", "quick", pipeline.SCANNER_VERSION) is not None


def test_repro_11_report_masks_quoted_literals_in_secret_evidence(monkeypatch):
    raw_val = "weirdToken9988"
    snap = {"app.py": f'CUSTOM_AUTH = "{raw_val}"\n'}
    monkeypatch.setattr(pipeline, "get_latest_commit_sha", lambda o, r: ("abc1234def", "main"))
    monkeypatch.setattr(pipeline, "get_file_tree", lambda o, r, sha: ([{"path": "app.py", "size": 50}], 1, False))
    monkeypatch.setattr(
        pipeline,
        "fetch_and_scan",
        lambda o, r, sha, cands: {
            "hits": [],
            "snapshot": snap,
            "snapshot_truncated": False,
            "scanned": 1,
            "unreadable": 0,
            "failed": 0,
            "skipped_timeout": 0,
            "timed_out": False,
        },
    )
    llm = ScriptedLLM(
        [
            json.dumps(
                {
                    "action": "report",
                    "findings": [
                        {
                            "file": "app.py",
                            "line": 1,
                            "severity": "high",
                            "category": "secret",
                            "title": "Hardcoded auth credential",
                            "reason": "Credential in source",
                            "fix": "Use env",
                            "evidence": f'CUSTOM_AUTH = "{raw_val}"',
                        }
                    ],
                }
            ),
            '{"verdict": "confirmed", "why": "Hardcoded credential"}',
        ]
    )
    report = pipeline.run_scan("https://github.com/o/r", focus="all", llm=llm)
    assert len(report["findings"]) == 1
    assert raw_val not in json.dumps(report)
    assert report["scanner_version"] == "3"


def test_mask_literals_behavior():
    assert mask_literals('x = "a" + some_var + "bcdefg"') == 'x = "a" + some_var + "****(6 chars)"'
    assert mask_literals('k = "****(12 chars)"') == 'k = "****(12 chars)"'
