# CodeAlpha Cybersecurity Internship

**Intern:** Habiba Wael  
**Program:** CodeAlpha Cybersecurity Internship

---

## Task 1 — Basic Network Sniffer

**Location:** [`task1_network_sniffer/`](task1_network_sniffer/)

A Python-based network packet sniffer using **Scapy** that captures live traffic and displays:

- Source & destination IP addresses and MAC addresses
- Protocol identification (TCP, UDP, ICMP, ARP)
- Port numbers with well-known service names
- TCP flag decoding (SYN, ACK, FIN, RST …)
- HTTP request/response details (method, host, path, status code)
- DNS query and response analysis
- Raw payload preview (optional, with `-v`)
- Live packet count and protocol breakdown summary

### Setup & Usage

```bash
cd task1_network_sniffer
pip install -r requirements.txt

# Basic usage (requires root)
sudo python3 sniffer.py

# Specific interface
sudo python3 sniffer.py -i en0

# HTTP traffic only, save to log
sudo python3 sniffer.py -f "tcp port 80" -o http_capture.log

# Capture 50 ICMP packets with payload display
sudo python3 sniffer.py -f "icmp" -c 50 -v
```

| Flag | Description |
|------|-------------|
| `-i` | Network interface (default: auto-detect) |
| `-f` | BPF filter string |
| `-c` | Packet count limit (0 = unlimited) |
| `-o` | Output log file |
| `-v` | Verbose: show payloads and full DNS records |

---

## Task 3 — Secure Coding Review

**Location:** [`task3_secure_coding_review/`](task3_secure_coding_review/)

A static analysis tool that audits Python source code for **OWASP Top 10** security vulnerabilities using pattern matching and AST analysis.

### What it detects

| ID | Severity | Vulnerability |
|----|----------|---------------|
| SCR-001 | CRITICAL | SQL Injection (string concatenation in queries) |
| SCR-002 | CRITICAL | Command Injection (`shell=True` with user input) |
| SCR-003 | CRITICAL | Insecure Deserialization (`pickle.loads`) |
| SCR-004 | HIGH | Reflected XSS (`render_template_string` + f-strings) |
| SCR-005 | HIGH | Weak Password Hashing (MD5) |
| SCR-006 | HIGH | Path Traversal (unsanitised file path) |
| SCR-007 | HIGH | Debug Mode in Production |
| SCR-008 | HIGH | Hardcoded Secret Key |
| SCR-009 | MEDIUM | Server Binding to 0.0.0.0 |
| SCR-010 | MEDIUM | Weak Hash Algorithm (MD5/SHA-1) |
| SCR-011 | LOW | Broad Exception Handling |
| SCR-012 | HIGH | Hardcoded Credentials (AST-based) |
| SCR-013 | CRITICAL | Code Injection via `eval()`/`exec()` |

### Setup & Usage

```bash
cd task3_secure_coding_review
pip install -r requirements.txt

# Scan the included vulnerable demo app
python3 security_review.py vulnerable_app.py

# Scan and save a Markdown report
python3 security_review.py vulnerable_app.py -o SECURITY_REVIEW_REPORT.md

# Scan an entire directory
python3 security_review.py /path/to/project -o report.md
```

The included `vulnerable_app.py` is a **deliberately insecure Flask application** created for demonstration. It contains 14 intentional vulnerabilities and should never be deployed.

---

## Tools & Libraries

| Tool | Purpose |
|------|---------|
| Scapy | Packet capture and protocol dissection (Task 1) |
| Python `ast` module | Abstract Syntax Tree analysis (Task 3) |
| Python `re` module | Pattern-based vulnerability detection (Task 3) |
| Flask | Target application for security audit (Task 3) |
