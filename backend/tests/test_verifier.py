from app.llm import LLMError
from app.verifier import check_finding, deduplicate_findings, verify_with_llm

SNAPSHOT = {
    "app.py": "\n".join(
        [
            "line 1",
            "line 2",
            "line 3",
            "line 4",
            'API_KEY = "FAKEFAKEFAKEFAKE1234"',
            "eval(user_input)",
            "line 7",
            "line 8",
            "line 9",
            "line 10",
            "OUTSIDE_WINDOW_MARKER",
        ]
    )
}


def test_check_finding_validations_and_dedup():
    valid = {
        "file": "app.py",
        "line": 6,
        "severity": "HIGH",
        "title": "Dynamic eval",
        "reason": "Evaluates user input",
        "fix": "Use literal_eval",
        "evidence": "eval(user_input)",
    }
    ok, _ = check_finding(SNAPSHOT, valid)
    assert ok is True
    assert valid["severity"] == "high"

    # Hallucinated line number
    bad_line = {**valid, "line": 999}
    assert check_finding(SNAPSHOT, bad_line)[0] is False

    # Evidence mismatch
    bad_ev = {**valid, "evidence": "exec(other)"}
    assert check_finding(SNAPSHOT, bad_ev)[0] is False

    # Unknown file
    bad_file = {**valid, "file": "ghost.py"}
    assert check_finding(SNAPSHOT, bad_file)[0] is False

    # Invalid severity
    bad_sev = {**valid, "severity": "critical"}
    assert check_finding(SNAPSHOT, bad_sev)[0] is False

    # Deduplication by (file, line)
    deduped = deduplicate_findings([valid, {**valid, "title": "Duplicate"}])
    assert len(deduped) == 1


class ScriptedVerifierLLM:
    def __init__(self, reply=None, exc=None):
        self.reply = reply
        self.exc = exc
        self.last_prompt = None

    def complete(self, system, messages, max_tokens=200, temperature=0.0):
        self.last_prompt = messages[0]["content"]
        if self.exc is not None:
            raise self.exc
        return self.reply


def test_verify_with_llm_outcomes_and_window_masking():
    finding = {
        "file": "app.py",
        "line": 6,
        "severity": "high",
        "title": "Dynamic eval",
        "reason": "Evaluates user input",
        "fix": "Avoid eval",
        "evidence": "eval(user_input)",
    }

    llm_ok = ScriptedVerifierLLM('{"verdict": "confirmed", "why": "Direct eval call"}')
    verdict, why = verify_with_llm(llm_ok, SNAPSHOT, finding)
    assert verdict == "confirmed"
    assert why == "Direct eval call"
    # Secret on line 5 is masked and line 11 is outside the +-4 line window
    assert "FAKEFAKEFAKEFAKE1234" not in llm_ok.last_prompt
    assert "****(20 chars)" in llm_ok.last_prompt
    assert "OUTSIDE_WINDOW_MARKER" not in llm_ok.last_prompt

    llm_rej = ScriptedVerifierLLM('{"verdict": "rejected", "why": "False positive"}')
    assert verify_with_llm(llm_rej, SNAPSHOT, finding) == ("rejected", "False positive")

    llm_garbage = ScriptedVerifierLLM("not json at all")
    assert verify_with_llm(llm_garbage, SNAPSHOT, finding)[0] == "rejected"

    llm_err = ScriptedVerifierLLM(exc=LLMError("network fail"))
    assert verify_with_llm(llm_err, SNAPSHOT, finding)[0] == "rejected"


def test_verifier_warns_about_comment_lines():
    snap = {"db.js": '// "password": "Admin_123"\n'}
    f = {
        "file": "db.js",
        "line": 1,
        "severity": "high",
        "title": "Hardcoded password",
        "reason": "Password in file",
        "fix": "Remove",
        "evidence": '"password": "Admin_123"',
    }
    llm = ScriptedVerifierLLM('{"verdict": "rejected", "why": "comment"}')
    verify_with_llm(llm, snap, f)
    assert "This line is inside a comment." in llm.last_prompt

    # Non-comment line must NOT include the comment warning
    snap_code = {"app.js": 'const x = eval(req.body.x);\n'}
    f_code = {**f, "file": "app.js", "evidence": "eval(req.body.x)"}
    verify_with_llm(llm, snap_code, f_code)
    assert "This line is inside a comment." not in llm.last_prompt


def test_check_finding_accepts_masked_evidence_for_secret():
    lines = ["// header"] * 7 + ['    cookieSecret: "FAKEFAKEFAKEFAKEFAKEFAKEFAKE12",']
    snap = {"config/env/all.js": "\n".join(lines)}
    finding = {
        "file": "config/env/all.js",
        "line": 8,
        "severity": "high",
        "title": "Hardcoded cookieSecret",
        "reason": "Cookie secret is hardcoded.",
        "fix": "Use an environment variable.",
        "evidence": 'cookieSecret: "****(30 chars)"',
    }
    ok, reason = check_finding(snap, finding)
    assert ok is True, reason
    assert "FAKEFAKE" not in finding["evidence"]

    # Wrong key name in masked evidence is rejected
    wrong_key = {**finding, "evidence": 'otherKey: "****(30 chars)"'}
    assert check_finding(snap, wrong_key) == (False, "evidence mismatch")

    # Line with no secret rejects **** evidence
    snap_no_secret = {"app.js": "const x = 1;\n"}
    no_secret_finding = {**finding, "file": "app.js", "line": 1, "evidence": 'const x = "****(10 chars)"'}
    assert check_finding(snap_no_secret, no_secret_finding) == (False, "evidence mismatch")

    # Unmasked evidence on non-secret line still matches raw line
    snap_eval = {"app.js": "eval(userInput);\n"}
    eval_finding = {**finding, "file": "app.js", "line": 1, "evidence": "eval(userInput);"}
    assert check_finding(snap_eval, eval_finding) == (True, "ok")


def test_check_finding_rejects_comment_only_lines():
    snap = {
        "db.js": '// "password": "FAKEFAKEFAKEFAKEFAKEFAKEFAKE12"\n',
        "app.py": '# api_key = "FAKEFAKEFAKEFAKE1234"\n',
        "inline.js": "eval(req.body.x); // dangerous\n",
    }
    f_js = {
        "file": "db.js",
        "line": 1,
        "severity": "high",
        "title": "Hardcoded password",
        "reason": "Password in comment",
        "fix": "Remove",
        "evidence": '"password": "****(30 chars)"',
    }
    assert check_finding(snap, f_js) == (False, "commented line")

    f_py = {
        **f_js,
        "file": "app.py",
        "evidence": 'api_key = "****(20 chars)"',
    }
    assert check_finding(snap, f_py) == (False, "commented line")

    # Inline trailing comment on real code line is NOT dropped
    f_inline = {
        **f_js,
        "file": "inline.js",
        "title": "Eval",
        "reason": "Uses eval",
        "evidence": "eval(req.body.x);",
    }
    assert check_finding(snap, f_inline) == (True, "ok")
