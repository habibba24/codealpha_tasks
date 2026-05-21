#!/usr/bin/env python3
"""
CodeAlpha Cybersecurity Internship — Task 3: Secure Coding Review
Static analysis tool that scans Python source files for common security
vulnerabilities and generates a severity-ranked findings report.
"""

import ast
import re
import sys
import os
import textwrap
import datetime
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Optional


# ── Severity levels ───────────────────────────────────────────────────────────

CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
SEVERITY_COLOR = {
    CRITICAL: "\033[91m",   # bright red
    HIGH:     "\033[31m",   # red
    MEDIUM:   "\033[33m",   # yellow
    LOW:      "\033[36m",   # cyan
    INFO:     "\033[37m",   # white
}
RESET = "\033[0m"


# ── Finding dataclass ─────────────────────────────────────────────────────────

@dataclass
class Finding:
    vuln_id: str
    severity: str
    category: str
    title: str
    description: str
    file: str
    line: int
    code_snippet: str
    remediation: str
    cwe: str = ""
    owasp: str = ""


# ── Pattern-based checks ──────────────────────────────────────────────────────

PATTERN_RULES = [
    {
        "id": "SCR-001",
        "severity": CRITICAL,
        "category": "Injection",
        "title": "SQL Injection — String Concatenation in Query",
        "pattern": re.compile(
            r'(execute|executemany)\s*\(\s*[f"\'].*?(WHERE|INSERT|SELECT|UPDATE|DELETE)',
            re.IGNORECASE,
        ),
        "description": (
            "User-controlled input is concatenated directly into a SQL query string. "
            "An attacker can manipulate the query to bypass authentication, exfiltrate data, "
            "or modify the database."
        ),
        "remediation": (
            "Use parameterised queries / prepared statements:\n"
            "  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
        ),
        "cwe": "CWE-89",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SCR-002",
        "severity": CRITICAL,
        "category": "Injection",
        "title": "Command Injection — shell=True with User Input",
        "pattern": re.compile(r"shell\s*=\s*True", re.IGNORECASE),
        "description": (
            "Using shell=True with subprocess functions passes the command through the OS shell. "
            "If any part of the command comes from user input, an attacker can inject arbitrary "
            "OS commands (e.g. ; rm -rf /)."
        ),
        "remediation": (
            "Pass commands as a list and avoid shell=True:\n"
            "  subprocess.check_output(['ping', '-c', '1', host])\n"
            "Validate and whitelist host values before use."
        ),
        "cwe": "CWE-78",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SCR-003",
        "severity": CRITICAL,
        "category": "Insecure Deserialization",
        "title": "Insecure Deserialization — pickle.loads on Untrusted Data",
        "pattern": re.compile(r"pickle\.loads?\s*\("),
        "description": (
            "pickle.loads() can execute arbitrary Python code during deserialization. "
            "Deserializing attacker-controlled data allows Remote Code Execution (RCE)."
        ),
        "remediation": (
            "Never deserialize untrusted data with pickle. Use safe alternatives:\n"
            "  - json.loads() for data exchange\n"
            "  - cryptographically signed tokens (e.g. itsdangerous) if object state must be serialized"
        ),
        "cwe": "CWE-502",
        "owasp": "A08:2021 – Software and Data Integrity Failures",
    },
    {
        "id": "SCR-004",
        "severity": HIGH,
        "category": "XSS",
        "title": "Reflected XSS — Unsanitised Input in render_template_string",
        "pattern": re.compile(r"render_template_string\s*\(\s*f['\"]"),
        "description": (
            "Using an f-string inside render_template_string bypasses Jinja2's auto-escaping. "
            "Any user-supplied value injected this way is rendered as raw HTML, enabling XSS."
        ),
        "remediation": (
            "Use render_template() with a separate .html template file. Jinja2's auto-escaping "
            "handles output encoding automatically. If render_template_string is necessary, "
            "pass variables as keyword arguments — never via f-strings:\n"
            "  render_template_string('<p>{{ msg }}</p>', msg=user_input)"
        ),
        "cwe": "CWE-79",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SCR-005",
        "severity": HIGH,
        "category": "Cryptography",
        "title": "Weak Password Hashing — MD5",
        "pattern": re.compile(r"hashlib\.md5\s*\("),
        "description": (
            "MD5 is a fast, cryptographically broken hash algorithm. It is vulnerable to "
            "collision attacks and GPU-accelerated brute-force / rainbow-table lookups. "
            "Passwords hashed with MD5 can be cracked within seconds."
        ),
        "remediation": (
            "Use a purpose-built, slow password hashing algorithm with a salt:\n"
            "  from werkzeug.security import generate_password_hash, check_password_hash\n"
            "  hashed = generate_password_hash(password)  # bcrypt/PBKDF2 under the hood"
        ),
        "cwe": "CWE-916",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SCR-006",
        "severity": HIGH,
        "category": "Path Traversal",
        "title": "Path Traversal — Unsanitised File Path from User Input",
        "pattern": re.compile(r"os\.path\.join\s*\(.*request\.(args|form|json|data|values)"),
        "description": (
            "Combining a base directory with a user-supplied filename using os.path.join "
            "does not prevent directory traversal. An attacker can supply '../../etc/passwd' "
            "to read arbitrary files on the server."
        ),
        "remediation": (
            "After joining paths, verify the result is within the intended directory:\n"
            "  safe_root = os.path.realpath('uploads')\n"
            "  target    = os.path.realpath(os.path.join(safe_root, filename))\n"
            "  if not target.startswith(safe_root):\n"
            "      abort(403)"
        ),
        "cwe": "CWE-22",
        "owasp": "A01:2021 – Broken Access Control",
    },
    {
        "id": "SCR-007",
        "severity": HIGH,
        "category": "Security Misconfiguration",
        "title": "Debug Mode Enabled — Flask debug=True",
        "pattern": re.compile(r"app\.run\s*\(.*debug\s*=\s*True"),
        "description": (
            "Running Flask with debug=True in production exposes an interactive Werkzeug debugger "
            "accessible from the browser. It allows arbitrary Python code execution with no "
            "authentication."
        ),
        "remediation": (
            "Disable debug mode in production. Load configuration from environment variables:\n"
            "  app.run(debug=os.getenv('FLASK_DEBUG', 'false').lower() == 'true')\n"
            "Or use a production WSGI server (gunicorn, uWSGI) which ignores debug mode."
        ),
        "cwe": "CWE-94",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    {
        "id": "SCR-008",
        "severity": HIGH,
        "category": "Secrets Management",
        "title": "Hardcoded Secret Key",
        "pattern": re.compile(r"secret_key\s*=\s*['\"][^'\"]{4,}['\"]", re.IGNORECASE),
        "description": (
            "A hardcoded secret key committed to version control is effectively public. "
            "It can be used to forge Flask session cookies, granting arbitrary user/role access."
        ),
        "remediation": (
            "Load the secret key from an environment variable or secrets manager:\n"
            "  app.secret_key = os.environ['SECRET_KEY']\n"
            "Generate a strong key:  python -c \"import secrets; print(secrets.token_hex(32))\""
        ),
        "cwe": "CWE-798",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SCR-009",
        "severity": MEDIUM,
        "category": "Security Misconfiguration",
        "title": "Server Binding to 0.0.0.0",
        "pattern": re.compile(r"host\s*=\s*['\"]0\.0\.0\.0['\"]"),
        "description": (
            "Binding to 0.0.0.0 exposes the server on all network interfaces, including "
            "public-facing ones. This is rarely intended for development servers."
        ),
        "remediation": (
            "Bind to 127.0.0.1 during development:\n"
            "  app.run(host='127.0.0.1')\n"
            "In production use a reverse proxy (nginx/caddy) in front of the WSGI server."
        ),
        "cwe": "CWE-605",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    {
        "id": "SCR-010",
        "severity": MEDIUM,
        "category": "Cryptography",
        "title": "Weak Hashing Algorithm — MD5/SHA1 Usage",
        "pattern": re.compile(r"hashlib\.(md5|sha1)\s*\("),
        "description": (
            "MD5 and SHA-1 are broken cryptographic hash functions. They should not be used "
            "for integrity verification, digital signatures, or any security-sensitive purpose."
        ),
        "remediation": (
            "Use SHA-256 or stronger for general integrity checks:\n"
            "  hashlib.sha256(data).hexdigest()\n"
            "For passwords, use bcrypt/Argon2 (see SCR-005)."
        ),
        "cwe": "CWE-328",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SCR-011",
        "severity": LOW,
        "category": "Error Handling",
        "title": "Broad Exception Clause",
        "pattern": re.compile(r"except\s*Exception\s*:"),
        "description": (
            "Catching all exceptions silently hides unexpected errors including security-relevant "
            "ones (e.g. PermissionError, ValueError during input validation)."
        ),
        "remediation": (
            "Catch specific exception types and log unexpected ones:\n"
            "  except sqlite3.OperationalError as e:\n"
            "      logger.error('DB error: %s', e)\n"
            "      return 'Database error', 500"
        ),
        "cwe": "CWE-390",
        "owasp": "",
    },
]


# ── AST-based checks ──────────────────────────────────────────────────────────

def ast_checks(source: str, filename: str) -> List[Finding]:
    findings = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    lines = source.splitlines()

    for node in ast.walk(tree):
        # Hardcoded credentials: assignment where value is a string literal
        # and the variable name looks credential-like
        if isinstance(node, ast.Assign):
            cred_names = re.compile(
                r"(password|passwd|pwd|secret|api_key|token|credential)", re.IGNORECASE
            )
            for target in node.targets:
                if isinstance(target, ast.Name) and cred_names.search(target.id):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
                        findings.append(Finding(
                            vuln_id="SCR-012",
                            severity=HIGH,
                            category="Secrets Management",
                            title="Hardcoded Credential in Variable Assignment",
                            description=(
                                f"Variable '{target.id}' is assigned a hardcoded string literal. "
                                "Committing credentials to source control exposes them to anyone "
                                "with repository access."
                            ),
                            file=filename,
                            line=node.lineno,
                            code_snippet=snippet,
                            remediation=(
                                "Store credentials in environment variables or a secrets manager:\n"
                                f"  {target.id} = os.environ['{target.id.upper()}']\n"
                                "Add .env to .gitignore and use python-dotenv for local development."
                            ),
                            cwe="CWE-798",
                            owasp="A02:2021 – Cryptographic Failures",
                        ))

        # eval() / exec() with non-constant argument
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in ("eval", "exec") and node.args:
                arg = node.args[0]
                if not isinstance(arg, ast.Constant):
                    snippet = lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""
                    findings.append(Finding(
                        vuln_id="SCR-013",
                        severity=CRITICAL,
                        category="Injection",
                        title=f"Code Injection — Dynamic {func_name}() Call",
                        description=(
                            f"{func_name}() executes arbitrary Python code. When its argument "
                            "is derived from user input, this is equivalent to Remote Code Execution."
                        ),
                        file=filename,
                        line=node.lineno,
                        code_snippet=snippet,
                        remediation=(
                            f"Never pass user-controlled data to {func_name}(). "
                            "Refactor to use a lookup table or safe parsing instead."
                        ),
                        cwe="CWE-95",
                        owasp="A03:2021 – Injection",
                    ))

    return findings


# ── Scanner ───────────────────────────────────────────────────────────────────

def scan_file(filepath: str) -> List[Finding]:
    findings = []
    try:
        source = Path(filepath).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"[WARN] Cannot read {filepath}: {e}")
        return findings

    lines = source.splitlines()

    for rule in PATTERN_RULES:
        for match in rule["pattern"].finditer(source):
            line_no = source[: match.start()].count("\n") + 1
            snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""
            findings.append(Finding(
                vuln_id=rule["id"],
                severity=rule["severity"],
                category=rule["category"],
                title=rule["title"],
                description=rule["description"],
                file=filepath,
                line=line_no,
                code_snippet=snippet,
                remediation=rule["remediation"],
                cwe=rule.get("cwe", ""),
                owasp=rule.get("owasp", ""),
            ))

    findings.extend(ast_checks(source, filepath))
    return findings


def scan_directory(root: str, extensions=(".py",)) -> List[Finding]:
    all_findings = []
    for path in Path(root).rglob("*"):
        if path.suffix in extensions and path.is_file():
            all_findings.extend(scan_file(str(path)))
    return all_findings


# ── Reporter ──────────────────────────────────────────────────────────────────

def print_report(findings: List[Finding], target: str):
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))

    print("\n" + "═" * 78)
    print("  CodeAlpha Cybersecurity — Task 3: Secure Coding Review")
    print(f"  Target  : {target}")
    print(f"  Date    : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Findings: {len(findings)}")
    print("═" * 78)

    counts = {s: 0 for s in [CRITICAL, HIGH, MEDIUM, LOW, INFO]}
    for f in findings:
        counts[f.severity] += 1

    print("\n  Severity Breakdown:")
    for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]:
        bar = "■" * counts[sev]
        col = SEVERITY_COLOR[sev]
        print(f"    {col}{sev:<10}{RESET}  {counts[sev]:>3}  {col}{bar}{RESET}")

    print("\n" + "─" * 78)

    for i, f in enumerate(findings, 1):
        col = SEVERITY_COLOR[f.severity]
        print(f"\n  [{i}] {col}[{f.severity}]{RESET}  {f.vuln_id}  —  {f.title}")
        print(f"       File    : {f.file}  (line {f.line})")
        print(f"       Category: {f.category}")
        if f.cwe:
            print(f"       CWE     : {f.cwe}")
        if f.owasp:
            print(f"       OWASP   : {f.owasp}")
        print(f"       Snippet : {f.code_snippet}")
        print()
        for line in textwrap.wrap(f.description, width=72, initial_indent="       "):
            print(line)
        print()
        print("       Remediation:")
        for line in f.remediation.splitlines():
            print(f"         {line}")
        print("  " + "─" * 76)

    print("\n  Scan complete.\n")


def save_markdown_report(findings: List[Finding], target: str, out_path: str):
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    counts = {s: 0 for s in [CRITICAL, HIGH, MEDIUM, LOW, INFO]}
    for f in findings:
        counts[f.severity] += 1

    lines = [
        "# Secure Coding Review — Findings Report",
        "",
        f"**Target:** `{target}`  ",
        f"**Date:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Total Findings:** {len(findings)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]:
        lines.append(f"| {sev} | {counts[sev]} |")

    lines += ["", "---", "", "## Findings", ""]

    for i, f in enumerate(findings, 1):
        lines += [
            f"### [{i}] {f.vuln_id} — {f.title}",
            "",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Severity** | {f.severity} |",
            f"| **Category** | {f.category} |",
            f"| **File** | `{f.file}` |",
            f"| **Line** | {f.line} |",
            f"| **CWE** | {f.cwe} |",
            f"| **OWASP** | {f.owasp} |",
            "",
            f"**Code Snippet:**",
            f"```python",
            f"{f.code_snippet}",
            f"```",
            "",
            f"**Description:**  ",
            f"{f.description}",
            "",
            f"**Remediation:**",
            f"```",
            f"{f.remediation}",
            f"```",
            "",
            "---",
            "",
        ]

    Path(out_path).write_text("\n".join(lines), encoding="utf-8")
    print(f"  Markdown report saved to: {out_path}")


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="CodeAlpha – Secure Coding Review Static Analyser (Task 3)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 security_review.py vulnerable_app.py
  python3 security_review.py .
  python3 security_review.py vulnerable_app.py -o report.md
        """,
    )
    parser.add_argument("target", help="Python file or directory to scan")
    parser.add_argument("-o", "--output", default=None,
                        help="Save findings as a Markdown report to this path")
    args = parser.parse_args()

    target = os.path.abspath(args.target)

    if os.path.isdir(target):
        findings = scan_directory(target)
    elif os.path.isfile(target):
        findings = scan_file(target)
    else:
        print(f"[ERROR] Target not found: {target}")
        sys.exit(1)

    print_report(findings, target)

    if args.output:
        save_markdown_report(findings, target, args.output)


if __name__ == "__main__":
    main()
