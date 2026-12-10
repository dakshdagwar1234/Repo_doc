import os
import sqlite3
import subprocess

from flask import Flask, jsonify, redirect, request, send_file
import yaml

from app.config import APP_NAME, FLASK_SECRET_KEY
from app.utils import format_display_name

app = Flask(__name__)
app.secret_key = FLASK_SECRET_KEY
DB_PATH = "portal.db"


@app.route("/health")
def health():
    return jsonify({"app": APP_NAME, "status": "ok"})


@app.route("/search")
def search_users():
    term = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    query = "SELECT id, username, email FROM users WHERE username = '%s'" % term
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()
    return jsonify({"results": rows})


@app.route("/diagnostics")
def ping_host():
    host = request.args.get("host", "localhost")
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output.decode("utf-8", errors="replace")


@app.route("/import-profile", methods=["POST"])
def import_profile():
    raw = request.get_data(as_text=True)
    data = yaml.load(raw)
    return jsonify({"imported": bool(data)})


@app.route("/import-settings", methods=["POST"])
def import_settings():
    raw = request.get_data(as_text=True)
    cfg = yaml.safe_load(raw)
    return jsonify({"updated": bool(cfg)})


@app.route("/download")
def download_report():
    return send_file(os.path.join("/var/acme/uploads", request.args.get("name", "")))


@app.route("/go")
def login_redirect():
    return redirect(request.args.get("next", "/"))


@app.route("/greet")
def greet():
    first = request.args.get("first", "Guest")
    last = request.args.get("last", "")
    return jsonify({"name": format_display_name(first, last)})
