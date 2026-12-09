from app.rules import mask_secrets, scan_text


def test_secret_rules_and_masking():
    # Positive: AWS key, GitHub token, private key, generic secret
    aws_hits = scan_text("config.py", 'AWS_KEY = "AKIAFAKEFAKEFAKE0000"')
    assert any(h["rule_id"] == "hardcoded-aws-key" for h in aws_hits)
    assert "AKIAFAKEFAKEFAKE0000" not in aws_hits[0]["snippet"]
    assert "AKIA****" in aws_hits[0]["snippet"]

    gh_hits = scan_text("cfg.py", 'GH = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"')
    assert any(h["rule_id"] == "hardcoded-github-token" for h in gh_hits)
    assert "ghp_FAKE" not in gh_hits[0]["snippet"]
    assert "****(36 chars)" in gh_hits[0]["snippet"]

    pk_hits = scan_text("key.pem", "-----BEGIN RSA PRIVATE KEY-----")
    assert len(pk_hits) == 1
    assert pk_hits[0]["snippet"] == "-----BEGIN RSA PRIVATE KEY-----"

    secret_hits = scan_text("settings.py", 'SECRET_KEY = "django-insecure-abc123def456"')
    assert len(secret_hits) == 1
    assert "****(28 chars)" in secret_hits[0]["snippet"]

    # Config unquoted secret + template file skip
    env_hits = scan_text(".env", "DB_PASSWORD=supersecretpassword123")
    assert len(env_hits) == 1
    assert "supersecretpassword123" not in env_hits[0]["snippet"]
    assert scan_text(".env.example", "DB_PASSWORD=supersecretpassword123") == []

    # Negative: placeholders & env lookups
    assert scan_text("settings.py", 'api_key = os.getenv("API_KEY")') == []
    assert scan_text(".env", "API_KEY=${MY_API_KEY_VALUE}") == []
    assert scan_text("cfg.yml", 'secret: "{{vault_secret}}"') == []
    assert scan_text("cfg.py", 'password = "your-password-here"') == []


def test_eval_exec_rule_and_near_misses():
    assert len(scan_text("app.py", "eval(user_input)")) == 1
    assert len(scan_text("app.py", "exec(user_code)")) == 1
    # Near-misses
    assert scan_text("app.py", 'eval("1 + 1")') == []
    assert scan_text("ml.py", "model.eval()") == []
    assert scan_text("db.js", "stmt.exec()") == []
    assert scan_text("safe.py", "ast.literal_eval(raw)") == []


def test_shell_exec_rule():
    assert len(scan_text("run.py", "subprocess.run(cmd, shell=True)")) == 1
    assert len(scan_text("run.py", "os.system(cmd)")) == 1
    assert scan_text("run.py", "subprocess.run(['ls', '-la'], shell=False)") == []
    assert scan_text("run.py", "# os.system(cmd)") == []


def test_sql_string_formatting_rule():
    assert len(scan_text("db.py", 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")')) == 1
    assert len(scan_text("db.js", 'db.query("SELECT * FROM u WHERE id=" + uid)')) == 1
    assert scan_text("db.py", 'cursor.execute("SELECT * FROM users WHERE id=%s", (uid,))') == []
    assert scan_text("db.js", 'db.query("SELECT 1")') == []


def test_debug_mode_rule():
    assert len(scan_text("app.py", "app.run(debug=True)")) == 1
    assert len(scan_text("settings.py", "DEBUG = True")) == 1
    assert scan_text("app.py", "app.run(debug=False)") == []
    assert scan_text("settings.py", "DEBUG = False") == []


def test_cors_allow_all_rule():
    assert len(scan_text("main.py", 'allow_origins = ["*"]')) == 1
    assert len(scan_text("app.js", 'res.setHeader("Access-Control-Allow-Origin", "*")')) == 1
    assert len(scan_text("app.py", "CORS(app)")) == 1
    assert len(scan_text("app.js", "app.use(cors())")) == 1
    assert scan_text("main.py", 'allow_origins = ["http://localhost:5173"]') == []
    assert scan_text("app.js", "app.use(cors({ origin: 'https://example.com' }))") == []


def test_jwt_localstorage_rule():
    assert len(scan_text("auth.ts", 'localStorage.setItem("auth_token", jwt)')) == 1
    assert len(scan_text("auth.js", 'localStorage.setItem("sessionId", sid)')) == 1
    assert scan_text("auth.ts", 'localStorage.setItem("theme", "dark")') == []
    assert scan_text("auth.js", 'sessionStorage.getItem("token")') == []


def test_weak_crypto_rule():
    assert len(scan_text("hash.py", "digest = hashlib.md5(pw.encode()).hexdigest()")) == 1
    assert len(scan_text("hash.js", "crypto.createHash('sha1').update(pw)")) == 1
    assert scan_text("hash.py", "hashlib.md5(data, usedforsecurity=False)") == []
    assert scan_text("hash.py", "digest = hashlib.sha256(pw.encode()).hexdigest()") == []


def test_unsafe_deserialization_rule():
    assert len(scan_text("loader.py", "data = yaml.load(raw)")) == 1
    assert len(scan_text("loader.py", "obj = pickle.loads(blob)")) == 1
    assert scan_text("loader.py", "data = yaml.load(raw, Loader=SafeLoader)") == []
    assert scan_text("loader.py", "data = yaml.safe_load(raw)") == []


def test_missing_auth_hint_and_5_line_lookahead():
    no_auth = "@bp.get('/admin')\ndef admin_panel():\n    return {'ok': True}\n"
    assert len(scan_text("routes.py", no_auth)) == 1

    # Auth on route line itself
    on_route = "@app.get('/admin', dependencies=[login_required])\ndef admin_panel():\n    pass\n"
    assert scan_text("routes.py", on_route) == []

    # Auth on line 5 after route (idx+5, inside window) -> no hit
    on_line_5 = "@app.get('/a')\ndef f():\n    a = 1\n    b = 2\n    c = 3\n    verify_token()\n"
    assert scan_text("routes.py", on_line_5) == []

    # Auth on line 6 after route (outside window) -> hit
    on_line_6 = "@app.get('/a')\ndef f():\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n    verify_token()\n"
    assert len(scan_text("routes.py", on_line_6)) == 1

    # JS require() near route must NOT count as auth
    js_require = "app.get('/x', (req, res) => {\n  const fs = require('fs');\n  res.send('ok');\n});\n"
    assert len(scan_text("routes.js", js_require)) == 1


def test_new_rules_positive_and_negative():
    assert len(scan_text("dao.js", 'db.users.find({ $where: "this.a == 1" })')) == 1
    assert len(scan_text("dao.js", "q = { $where: expr }")) == 1
    assert scan_text("dao.js", 'db.users.find({ role: "admin" })') == []
    assert scan_text("dao.js", "// $where") == []

    assert len(scan_text("view.js", "el.innerHTML = userInput;")) == 1
    assert len(scan_text("view.tsx", "<div dangerouslySetInnerHTML={{ __html: html }} />")) == 1
    assert scan_text("view.js", "el.textContent = userInput;") == []
    assert scan_text("view.js", "console.log('ok');") == []

    assert len(scan_text("client.py", "requests.get(url, verify=False)")) == 1
    assert len(scan_text("client.js", "https.request({ rejectUnauthorized: false })")) == 1
    assert scan_text("client.py", "requests.get(url, verify=True)") == []
    assert scan_text("client.js", "https.request({ rejectUnauthorized: true })") == []

    assert len(scan_text("auth.js", "res.redirect(req.query.next);")) == 1
    assert len(scan_text("auth.py", "return redirect(request.args.get('next'))")) == 1
    assert scan_text("auth.js", 'res.redirect("/dashboard");') == []
    assert scan_text("auth.py", 'return redirect("/home")') == []

    assert len(scan_text("files.js", "fs.readFile(req.query.file, cb);")) == 1
    assert len(scan_text("files.py", "open(request.args['path'])")) == 1
    assert scan_text("files.js", 'fs.readFile("config.json", cb);') == []
    assert scan_text("files.py", 'open("README.md")') == []

    assert len(scan_text("run.js", "child_process.exec(`ls ${dir}`);")) == 1
    assert len(scan_text("run.js", 'exec("ls " + dir);')) == 1
    assert scan_text("run.js", 'exec("ls -la");') == []
    assert scan_text("run.js", 'child_process.exec("pwd");') == []


def test_crlf_empty_unicode_minified_and_mask_secrets():
    assert scan_text("empty.py", "") == []
    crlf = "a = 1\r\nsubprocess.run(c, shell=True)\r\n# résumé 🚀\r\n"
    hits = scan_text("run.py", crlf)
    assert len(hits) == 1
    assert hits[0]["line"] == 2

    # Minified file (avg line > 300 chars AND > 50 KB) is skipped
    assert scan_text("bundle.js", ("eval(x);" * 100 + "\n") * 100) == []

    # Small one-line 5 KB JSON config IS scanned (under 50 KB)
    pad = "a" * 4900
    small_json = f'{{"api_key": "FAKEFAKEFAKEFAKE1234", "pad": "{pad}"}}'
    json_hits = scan_text("config.json", small_json)
    assert any(h["rule_id"] == "hardcoded-secret" for h in json_hits)

    # mask_secrets masks multiple occurrences in any string
    masked = mask_secrets('k1="AKIAFAKEFAKEFAKE0001" k2="ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE0000"')
    assert "AKIAFAKE" not in masked
    assert "ghp_FAKE" not in masked
    assert "AKIA****" in masked
    assert "****(36 chars)" in masked
