# Secure Coding Review — Findings Report

**Target:** `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py`  
**Date:** 2026-05-13 01:10:36  
**Total Findings:** 14

## Severity Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 7 |
| HIGH | 5 |
| MEDIUM | 2 |
| LOW | 0 |
| INFO | 0 |

---

## Findings

### [1] SCR-001 — SQL Injection — String Concatenation in Query

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 35 |
| **CWE** | CWE-89 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
conn.execute(
```

**Description:**  
User-controlled input is concatenated directly into a SQL query string. An attacker can manipulate the query to bypass authentication, exfiltrate data, or modify the database.

**Remediation:**
```
Use parameterised queries / prepared statements:
  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
```

---

### [2] SCR-002 — Command Injection — shell=True with User Input

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 99 |
| **CWE** | CWE-78 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
# VULN-008: Command Injection — shell=True with unsanitised user input
```

**Description:**  
Using shell=True with subprocess functions passes the command through the OS shell. If any part of the command comes from user input, an attacker can inject arbitrary OS commands (e.g. ; rm -rf /).

**Remediation:**
```
Pass commands as a list and avoid shell=True:
  subprocess.check_output(['ping', '-c', '1', host])
Validate and whitelist host values before use.
```

---

### [3] SCR-002 — Command Injection — shell=True with User Input

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 100 |
| **CWE** | CWE-78 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
result = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
```

**Description:**  
Using shell=True with subprocess functions passes the command through the OS shell. If any part of the command comes from user input, an attacker can inject arbitrary OS commands (e.g. ; rm -rf /).

**Remediation:**
```
Pass commands as a list and avoid shell=True:
  subprocess.check_output(['ping', '-c', '1', host])
Validate and whitelist host values before use.
```

---

### [4] SCR-001 — SQL Injection — String Concatenation in Query

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 111 |
| **CWE** | CWE-89 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
conn.execute(
```

**Description:**  
User-controlled input is concatenated directly into a SQL query string. An attacker can manipulate the query to bypass authentication, exfiltrate data, or modify the database.

**Remediation:**
```
Use parameterised queries / prepared statements:
  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
```

---

### [5] SCR-003 — Insecure Deserialization — pickle.loads on Untrusted Data

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Insecure Deserialization |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 123 |
| **CWE** | CWE-502 |
| **OWASP** | A08:2021 – Software and Data Integrity Failures |

**Code Snippet:**
```python
obj = pickle.loads(data)
```

**Description:**  
pickle.loads() can execute arbitrary Python code during deserialization. Deserializing attacker-controlled data allows Remote Code Execution (RCE).

**Remediation:**
```
Never deserialize untrusted data with pickle. Use safe alternatives:
  - json.loads() for data exchange
  - cryptographically signed tokens (e.g. itsdangerous) if object state must be serialized
```

---

### [6] SCR-001 — SQL Injection — String Concatenation in Query

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 131 |
| **CWE** | CWE-89 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
rows = conn.execute("SELECT id, username, role FROM users").fetchall()
```

**Description:**  
User-controlled input is concatenated directly into a SQL query string. An attacker can manipulate the query to bypass authentication, exfiltrate data, or modify the database.

**Remediation:**
```
Use parameterised queries / prepared statements:
  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
```

---

### [7] SCR-001 — SQL Injection — String Concatenation in Query

| Field | Value |
|-------|-------|
| **Severity** | CRITICAL |
| **Category** | Injection |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 143 |
| **CWE** | CWE-89 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
conn.execute(
```

**Description:**  
User-controlled input is concatenated directly into a SQL query string. An attacker can manipulate the query to bypass authentication, exfiltrate data, or modify the database.

**Remediation:**
```
Use parameterised queries / prepared statements:
  cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
```

---

### [8] SCR-008 — Hardcoded Secret Key

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Secrets Management |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 18 |
| **CWE** | CWE-798 |
| **OWASP** | A02:2021 – Cryptographic Failures |

**Code Snippet:**
```python
app.secret_key = "supersecretkey123"
```

**Description:**  
A hardcoded secret key committed to version control is effectively public. It can be used to forge Flask session cookies, granting arbitrary user/role access.

**Remediation:**
```
Load the secret key from an environment variable or secrets manager:
  app.secret_key = os.environ['SECRET_KEY']
Generate a strong key:  python -c "import secrets; print(secrets.token_hex(32))"
```

---

### [9] SCR-004 — Reflected XSS — Unsanitised Input in render_template_string

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | XSS |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 64 |
| **CWE** | CWE-79 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
return render_template_string(
```

**Description:**  
Using an f-string inside render_template_string bypasses Jinja2's auto-escaping. Any user-supplied value injected this way is rendered as raw HTML, enabling XSS.

**Remediation:**
```
Use render_template() with a separate .html template file. Jinja2's auto-escaping handles output encoding automatically. If render_template_string is necessary, pass variables as keyword arguments — never via f-strings:
  render_template_string('<p>{{ msg }}</p>', msg=user_input)
```

---

### [10] SCR-004 — Reflected XSS — Unsanitised Input in render_template_string

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | XSS |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 81 |
| **CWE** | CWE-79 |
| **OWASP** | A03:2021 – Injection |

**Code Snippet:**
```python
return render_template_string(f"<p>Results for: {query}</p>")
```

**Description:**  
Using an f-string inside render_template_string bypasses Jinja2's auto-escaping. Any user-supplied value injected this way is rendered as raw HTML, enabling XSS.

**Remediation:**
```
Use render_template() with a separate .html template file. Jinja2's auto-escaping handles output encoding automatically. If render_template_string is necessary, pass variables as keyword arguments — never via f-strings:
  render_template_string('<p>{{ msg }}</p>', msg=user_input)
```

---

### [11] SCR-005 — Weak Password Hashing — MD5

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Cryptography |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 109 |
| **CWE** | CWE-916 |
| **OWASP** | A02:2021 – Cryptographic Failures |

**Code Snippet:**
```python
hashed = hashlib.md5(password.encode()).hexdigest()
```

**Description:**  
MD5 is a fast, cryptographically broken hash algorithm. It is vulnerable to collision attacks and GPU-accelerated brute-force / rainbow-table lookups. Passwords hashed with MD5 can be cracked within seconds.

**Remediation:**
```
Use a purpose-built, slow password hashing algorithm with a salt:
  from werkzeug.security import generate_password_hash, check_password_hash
  hashed = generate_password_hash(password)  # bcrypt/PBKDF2 under the hood
```

---

### [12] SCR-007 — Debug Mode Enabled — Flask debug=True

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Security Misconfiguration |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 154 |
| **CWE** | CWE-94 |
| **OWASP** | A05:2021 – Security Misconfiguration |

**Code Snippet:**
```python
app.run(debug=True, host="0.0.0.0", port=5000)
```

**Description:**  
Running Flask with debug=True in production exposes an interactive Werkzeug debugger accessible from the browser. It allows arbitrary Python code execution with no authentication.

**Remediation:**
```
Disable debug mode in production. Load configuration from environment variables:
  app.run(debug=os.getenv('FLASK_DEBUG', 'false').lower() == 'true')
Or use a production WSGI server (gunicorn, uWSGI) which ignores debug mode.
```

---

### [13] SCR-010 — Weak Hashing Algorithm — MD5/SHA1 Usage

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Cryptography |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 109 |
| **CWE** | CWE-328 |
| **OWASP** | A02:2021 – Cryptographic Failures |

**Code Snippet:**
```python
hashed = hashlib.md5(password.encode()).hexdigest()
```

**Description:**  
MD5 and SHA-1 are broken cryptographic hash functions. They should not be used for integrity verification, digital signatures, or any security-sensitive purpose.

**Remediation:**
```
Use SHA-256 or stronger for general integrity checks:
  hashlib.sha256(data).hexdigest()
For passwords, use bcrypt/Argon2 (see SCR-005).
```

---

### [14] SCR-009 — Server Binding to 0.0.0.0

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Security Misconfiguration |
| **File** | `/Users/hapipaweal/Desktop/CodeAlpha_cybersecurity/task3_secure_coding_review/vulnerable_app.py` |
| **Line** | 154 |
| **CWE** | CWE-605 |
| **OWASP** | A05:2021 – Security Misconfiguration |

**Code Snippet:**
```python
app.run(debug=True, host="0.0.0.0", port=5000)
```

**Description:**  
Binding to 0.0.0.0 exposes the server on all network interfaces, including public-facing ones. This is rarely intended for development servers.

**Remediation:**
```
Bind to 127.0.0.1 during development:
  app.run(host='127.0.0.1')
In production use a reverse proxy (nginx/caddy) in front of the WSGI server.
```

---
