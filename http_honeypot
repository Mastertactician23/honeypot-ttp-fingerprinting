#!/usr/bin/env python3
"""
HTTP Honeypot — Deception & TTP Capture
Author: Kofi Asibey-Kitiabi
Description: A Flask-based HTTP honeypot presenting bait endpoints commonly
             targeted by automated scanning bots and opportunistic attackers
             — fake admin panels, exposed .git/.env files, WordPress login,
             phpMyAdmin — logging every request (method, path, headers,
             body, source IP) for later TTP analysis.
GitHub: https://github.com/Mastertactician23/honeypot-ttp-fingerprinting
WARNING: For isolated lab use only.
"""

from flask import Flask, request, jsonify, Response
import json
import os
from datetime import datetime

app = Flask(__name__)

CONFIG = {
    "log_path": "/opt/honeypot/logs/http_requests.json",
    "port": 8090,
}


def log_request_event(extra=None):
    os.makedirs(os.path.dirname(CONFIG["log_path"]), exist_ok=True)
    entries = []
    if os.path.exists(CONFIG["log_path"]):
        try:
            with open(CONFIG["log_path"]) as f:
                entries = json.load(f)
        except Exception:
            entries = []

    event = {
        "timestamp": datetime.now().isoformat(),
        "source_ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "query_string": request.query_string.decode(errors="ignore"),
        "user_agent": request.headers.get("User-Agent", ""),
        "headers": dict(request.headers),
        "body": request.get_data(as_text=True)[:500],
    }
    if extra:
        event.update(extra)

    entries.append(event)
    with open(CONFIG["log_path"], "w") as f:
        json.dump(entries, f, indent=2)

    print(f"  [HIT] {request.remote_addr} → {request.method} {request.path}")


# ──────────────────────────────────────────────
# BAIT ENDPOINTS — commonly scanned by bots
# ──────────────────────────────────────────────

@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    log_request_event({"bait_type": "wordpress_login"})
    if request.method == "POST":
        user = request.form.get("log", "")
        pw = request.form.get("pwd", "")
        log_request_event({"bait_type": "wordpress_credential_harvest",
                          "username": user, "password": pw})
        return "<p>Error: The password you entered is incorrect.</p>", 200
    return """<!DOCTYPE html><html><body>
    <form method="post"><h2>WordPress Login</h2>
    Username: <input name="log"><br>
    Password: <input name="pwd" type="password"><br>
    <input type="submit" value="Log In"></form></body></html>""", 200


@app.route("/.env")
def dotenv():
    log_request_event({"bait_type": "env_file_probe", "severity": "high"})
    return Response(
        "DB_HOST=127.0.0.1\nDB_USER=admin\nDB_PASS=REDACTED\n"
        "APP_KEY=base64:REDACTED\nMAIL_HOST=smtp.mailtrap.io\n",
        mimetype="text/plain"
    )


@app.route("/.git/HEAD")
def git_head():
    log_request_event({"bait_type": "git_exposure_probe", "severity": "high"})
    return Response("ref: refs/heads/main\n", mimetype="text/plain")


@app.route("/phpmyadmin/")
@app.route("/phpmyadmin")
def phpmyadmin():
    log_request_event({"bait_type": "phpmyadmin_probe"})
    return """<!DOCTYPE html><html><body>
    <h2>phpMyAdmin</h2>
    <form method="post"><input name="pma_username">
    <input name="pma_password" type="password">
    <input type="submit"></form></body></html>""", 200


@app.route("/admin", methods=["GET", "POST"])
@app.route("/admin/", methods=["GET", "POST"])
def admin_panel():
    log_request_event({"bait_type": "admin_panel_probe"})
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        log_request_event({"bait_type": "admin_credential_harvest",
                          "username": user, "password": pw})
    return """<!DOCTYPE html><html><body>
    <h2>Admin Login</h2>
    <form method="post"><input name="username">
    <input name="password" type="password">
    <input type="submit"></form></body></html>""", 200


@app.route("/api/v1/users")
@app.route("/api/config")
@app.route("/config.php")
@app.route("/backup.sql")
@app.route("/swagger.json")
def generic_bait():
    log_request_event({"bait_type": "generic_sensitive_path_probe"})
    return jsonify({"error": "Access denied"}), 403


@app.route("/login", methods=["GET", "POST"])
def generic_login():
    log_request_event({"bait_type": "generic_login_probe"})
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form
        user = data.get("username", data.get("user", ""))
        pw = data.get("password", data.get("pass", ""))
        # Detect SQLi/XSS payloads in submitted fields
        payload_indicators = ["' OR", "UNION SELECT", "<script>", "--", "/*"]
        is_injection = any(ind.lower() in str(user).lower() or
                          ind.lower() in str(pw).lower()
                          for ind in payload_indicators)
        log_request_event({
            "bait_type": "login_credential_harvest",
            "username": user, "password": pw,
            "possible_injection_attempt": is_injection
        })
        return jsonify({"error": "Invalid credentials"}), 401
    return jsonify({"message": "Login required"}), 200


@app.route("/<path:catchall>", methods=["GET", "POST", "PUT", "DELETE"])
def catchall(catchall):
    """Catch every other request — logs generic scanning/probing activity."""
    log_request_event({"bait_type": "catchall_probe"})
    return jsonify({"error": "Not found"}), 404


@app.route("/")
def index():
    log_request_event({"bait_type": "index_hit"})
    return "<h1>It works!</h1>", 200


if __name__ == "__main__":
    print("")
    print("  HTTP HONEYPOT — TTP CAPTURE")
    print("  by Kofi Asibey-Kitiabi")
    print(f"  Listening : 0.0.0.0:{CONFIG['port']}")
    print("  Bait routes: /wp-login.php /.env /.git/HEAD /phpmyadmin "
         "/admin /login + catch-all")
    print("")
    app.run(host="0.0.0.0", port=CONFIG["port"], debug=False)
