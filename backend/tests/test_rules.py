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
    assert "****(17 chars)" in secret_hits[0]["snippet"]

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


def test_missing_auth_hint_expanded_keywords():
    route = 'app.get("/profile", isLoggedIn, profileHandler.displayProfile);'
    assert scan_text("routes/index.js", route) == []


def test_nosql_where_injection_rule():
    assert len(scan_text("dao.js", 'db.users.find({ $where: "this.a == 1" })')) == 1
    assert scan_text("dao.js", 'db.users.find({ role: "admin" })') == []


def test_unsafe_html_rule():
    assert len(scan_text("view.js", "el.innerHTML = userInput;")) == 1
    assert len(scan_text("view.tsx", "<div dangerouslySetInnerHTML={{ __html: html }} />")) == 1
    assert scan_text("view.js", "el.textContent = userInput;") == []


def test_tls_verification_disabled_rule():
    assert len(scan_text("client.py", "requests.get(url, verify=False)")) == 1
    assert len(scan_text("client.js", "https.request({ rejectUnauthorized: false })")) == 1
    assert scan_text("client.py", "requests.get(url, verify=True)") == []


def test_open_redirect_rule():
    assert len(scan_text("auth.js", "res.redirect(req.query.next);")) == 1
    assert len(scan_text("auth.py", "return redirect(request.args.get('next'))")) == 1
    assert scan_text("auth.js", 'res.redirect("/dashboard");') == []


def test_path_from_request_rule():
    assert len(scan_text("files.js", "fs.readFile(req.query.file, cb);")) == 1
    assert len(scan_text("files.py", "open(request.args['path'])")) == 1
    assert scan_text("files.js", 'fs.readFile("config.json", cb);') == []


def test_node_exec_variable_rule():
    assert len(scan_text("run.js", "child_process.exec(`ls ${dir}`);")) == 1
    assert len(scan_text("run.js", 'exec("ls " + dir);')) == 1
    assert scan_text("run.js", 'exec("ls -la");') == []
