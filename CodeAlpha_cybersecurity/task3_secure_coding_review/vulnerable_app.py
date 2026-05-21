"""
DELIBERATELY VULNERABLE FLASK APPLICATION
==========================================
This file was created for the CodeAlpha Secure Coding Review (Task 3).
It intentionally contains common security vulnerabilities for audit purposes.
DO NOT deploy this in production.
"""

import os
import sqlite3
import hashlib
import pickle
import subprocess
from flask import Flask, request, render_template_string, redirect, session

app = Flask(__name__)
# VULN-001: Hardcoded secret key — predictable and version-controlled
app.secret_key = "supersecretkey123"

DB_PATH = "users.db"

# ── Database helpers ──────────────────────────────────────────────────────────

def get_db():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users "
        "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    # VULN-002: Hardcoded admin credentials stored in source code
    conn.execute(
        "INSERT OR IGNORE INTO users VALUES (1, 'admin', 'admin123', 'admin')"
    )
    conn.commit()
    conn.close()


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # VULN-003: SQL Injection — user input concatenated directly into query
        conn = get_db()
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            session["user"] = username
            session["role"] = user[3]
            return redirect("/dashboard")
        error = "Invalid credentials"

    # VULN-004: Reflected XSS — error message rendered without escaping
    return render_template_string(
        f"<form method='POST'>"
        f"<input name='username'><input name='password' type='password'>"
        f"<button>Login</button></form><p style='color:red'>{error}</p>"
    )


@app.route("/dashboard")
def dashboard():
    # VULN-005: Missing authentication check — any user can reach /dashboard directly
    return f"<h1>Welcome {session.get('user', 'guest')}</h1>"


@app.route("/search")
def search():
    query = request.args.get("q", "")
    # VULN-006: Stored/Reflected XSS — query parameter echoed without sanitisation
    return render_template_string(f"<p>Results for: {query}</p>")


@app.route("/file")
def read_file():
    filename = request.args.get("name", "")
    # VULN-007: Path Traversal — no restriction on directory or file type
    path = os.path.join("uploads", filename)
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return "File not found", 404


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    # VULN-008: Command Injection — shell=True with unsanitised user input
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return f"<pre>{result}</pre>"


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    # VULN-009: Weak hashing — MD5 is cryptographically broken for passwords
    hashed = hashlib.md5(password.encode()).hexdigest()
    conn = get_db()
    conn.execute(
        f"INSERT INTO users (username, password, role) VALUES ('{username}', '{hashed}', 'user')"
    )
    conn.commit()
    conn.close()
    return "Registered!"


@app.route("/load", methods=["POST"])
def load_object():
    data = request.get_data()
    # VULN-010: Insecure Deserialization — pickle.loads on untrusted user data
    obj = pickle.loads(data)
    return str(obj)


@app.route("/admin/users")
def list_users():
    # VULN-011: Broken Access Control — no role check; any authenticated (or not) user can list all users
    conn = get_db()
    rows = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()
    # VULN-012: Sensitive Data Exposure — leaking internal user list to the client
    return str(rows)


@app.route("/reset", methods=["POST"])
def reset_password():
    # VULN-013: No CSRF protection on state-changing endpoint
    username = request.form["username"]
    new_password = request.form["new_password"]
    conn = get_db()
    conn.execute(
        f"UPDATE users SET password='{new_password}' WHERE username='{username}'"
    )
    conn.commit()
    conn.close()
    return "Password reset!"


if __name__ == "__main__":
    init_db()
    # VULN-014: Debug mode enabled in production — exposes interactive debugger
    app.run(debug=True, host="0.0.0.0", port=5001)
