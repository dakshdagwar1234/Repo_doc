from app.rules import scan_text


def test_secret_rules_and_masking():
    # Positive: AWS key and generic secret should match and be masked
    aws_hits = scan_text("config.py", 'AWS_KEY = "AKIAFAKEFAKEFAKE0000"')
    assert any(h["rule_id"] == "hardcoded-aws-key" for h in aws_hits)
    assert "AKIAFAKEFAKEFAKE0000" not in aws_hits[0]["snippet"]
    assert "AKIA****" in aws_hits[0]["snippet"]

    secret_hits = scan_text("settings.py", 'api_key = "not-a-real-secret"')
    assert any(h["rule_id"] == "hardcoded-secret" for h in secret_hits)
    assert "not-a-real-secret" not in secret_hits[0]["snippet"]
    assert "not-****" in secret_hits[0]["snippet"]

    # Negative: reading from env is safe
    assert scan_text("settings.py", 'api_key = os.getenv("API_KEY")') == []


def test_eval_exec_rule():
    assert len(scan_text("app.py", "eval(user_input)")) == 1
    assert scan_text("app.py", 'eval("1 + 1")') == []


def test_shell_exec_rule():
    assert len(scan_text("run.py", "subprocess.run(cmd, shell=True)")) == 1
    assert scan_text("run.py", "subprocess.run(['ls', '-la'], shell=False)") == []


def test_sql_string_formatting_rule():
    assert len(scan_text("db.py", 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")')) == 1
    assert scan_text("db.py", 'cursor.execute("SELECT * FROM users WHERE id=%s", (uid,))') == []


def test_debug_mode_rule():
    assert len(scan_text("app.py", "app.run(debug=True)")) == 1
    assert scan_text("app.py", "app.run(debug=False)") == []


def test_cors_allow_all_rule():
    assert len(scan_text("main.py", 'allow_origins = ["*"]')) == 1
    assert scan_text("main.py", 'allow_origins = ["http://localhost:5173"]') == []


def test_jwt_localstorage_rule():
    assert len(scan_text("auth.ts", 'localStorage.setItem("auth_token", jwt)')) == 1
    assert scan_text("auth.ts", 'localStorage.setItem("theme", "dark")') == []


def test_weak_crypto_rule():
    assert len(scan_text("hash.py", "digest = hashlib.md5(pw.encode()).hexdigest()")) == 1
    assert scan_text("hash.py", "digest = hashlib.sha256(pw.encode()).hexdigest()") == []


def test_unsafe_deserialization_rule():
    assert len(scan_text("loader.py", "data = yaml.load(raw)")) == 1
    assert scan_text("loader.py", "data = yaml.load(raw, Loader=SafeLoader)") == []


def test_missing_auth_hint_rule():
    no_auth = "@app.get('/admin')\ndef admin_panel():\n    return {'ok': True}\n"
    hits = scan_text("routes.py", no_auth)
    assert len(hits) == 1
    assert hits[0]["severity"] == "low"
    assert hits[0]["title"] == "Possible missing auth (needs review)"

    with_auth = "@app.get('/admin')\ndef admin_panel(user=Depends(get_current_user)):\n    return {'ok': True}\n"
    assert scan_text("routes.py", with_auth) == []


def test_comment_lines_skipped_except_secrets():
    assert scan_text("app.py", "# subprocess.run(cmd, shell=True)") == []
    assert len(scan_text("app.py", '# AWS_KEY = "AKIAFAKEFAKEFAKE0000"')) == 1
