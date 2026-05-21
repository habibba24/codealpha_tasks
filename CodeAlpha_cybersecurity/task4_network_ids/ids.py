#!/usr/bin/env python3
"""
CodeAlpha Cybersecurity Internship — Task 4: Network Intrusion Detection System
Python-based IDS using Scapy. Detects 14 attack types with configurable rules,
real-time alerts, and automated response mechanisms.
Requires root/sudo privileges.
"""

import sys
import os
import re
import json
import time
import datetime
import argparse
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, Raw, conf
    from scapy.layers.dns import DNS
    from scapy.layers.http import HTTPRequest
except ImportError:
    print("[ERROR] Scapy not installed. Run:  pip install scapy")
    sys.exit(1)


# ── Severity constants ────────────────────────────────────────────────────────

CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"

SEV_COLOR = {
    CRITICAL: "\033[91m",
    HIGH:     "\033[31m",
    MEDIUM:   "\033[33m",
    LOW:      "\033[36m",
    INFO:     "\033[37m",
}
RESET  = "\033[0m"
BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"


# ── Alert dataclass ───────────────────────────────────────────────────────────

@dataclass
class Alert:
    rule_id:     str
    rule_name:   str
    severity:    str
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    protocol:    str
    description: str
    detail:      str
    timestamp:   str = field(default_factory=lambda: datetime.datetime.now().isoformat())


# ── Time-window counter ───────────────────────────────────────────────────────

class WindowCounter:
    """Tracks event timestamps for a sliding time window per key."""

    def __init__(self):
        self._windows: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def add(self, key: str, window_seconds: int) -> int:
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._windows[key]
            dq.append(now)
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def count(self, key: str, window_seconds: int) -> int:
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._windows[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def unique_values(self, key: str, window_seconds: int, value: str) -> int:
        """Track unique destination ports per source IP."""
        full_key = f"{key}:{value}"
        return self.add(full_key, window_seconds)


# ── ARP Spoof Tracker ─────────────────────────────────────────────────────────

class ARPTracker:
    """Remembers IP→MAC mappings and alerts when they change."""

    def __init__(self):
        self._table: Dict[str, str] = {}
        self._lock = threading.Lock()

    def check(self, ip: str, mac: str) -> Optional[str]:
        with self._lock:
            known = self._table.get(ip)
            if known is None:
                self._table[ip] = mac
                return None
            if known != mac:
                old = known
                self._table[ip] = mac
                return old
        return None


# ── Port-scan unique-port tracker ─────────────────────────────────────────────

class PortScanTracker:
    """Tracks how many distinct destination ports a source has hit in a window."""

    def __init__(self):
        self._data: Dict[str, Dict[str, deque]] = defaultdict(lambda: defaultdict(deque))
        self._lock = threading.Lock()

    def add(self, src_ip: str, dst_port: int, window_seconds: int) -> int:
        now = time.time()
        cutoff = now - window_seconds
        port_key = str(dst_port)
        with self._lock:
            bucket = self._data[src_ip]
            bucket[port_key].append(now)
            # prune expired entries per port
            for pk in list(bucket.keys()):
                dq = bucket[pk]
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if not dq:
                    del bucket[pk]
            return len(bucket)


# ── Alert rate limiter ────────────────────────────────────────────────────────

class AlertRateLimiter:
    """Prevents alert flooding: max N alerts per (rule_id, src_ip) per minute."""

    def __init__(self, max_per_minute: int = 5):
        self._max = max_per_minute
        self._counts: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, rule_id: str, src_ip: str) -> bool:
        key = f"{rule_id}:{src_ip}"
        now = time.time()
        cutoff = now - 60
        with self._lock:
            dq = self._counts[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                return False
            dq.append(now)
            return True


# ── Alert Manager ─────────────────────────────────────────────────────────────

class AlertManager:
    def __init__(self, log_file: Optional[str] = None, json_log: Optional[str] = None):
        self.log_file  = log_file
        self.json_log  = json_log
        self._lock     = threading.Lock()
        self.total     = 0
        self.by_sev: Dict[str, int] = defaultdict(int)
        self.by_rule: Dict[str, int] = defaultdict(int)

    def fire(self, alert: Alert):
        with self._lock:
            self.total += 1
            self.by_sev[alert.severity] += 1
            self.by_rule[alert.rule_id] += 1
            self._print_alert(alert)
            if self.log_file:
                self._write_text(alert)
            if self.json_log:
                self._write_json(alert)

    def _print_alert(self, a: Alert):
        col = SEV_COLOR.get(a.severity, "")
        ts  = datetime.datetime.now().strftime("%H:%M:%S")
        print(
            f"\n{col}{BOLD}[{a.severity}]{RESET} {col}{a.rule_id} — {a.rule_name}{RESET}"
            f"\n  Time    : {ts}"
            f"\n  Traffic : {a.src_ip}:{a.src_port}  →  {a.dst_ip}:{a.dst_port}  ({a.protocol})"
            f"\n  Detail  : {a.detail}"
            f"\n  {'─' * 66}"
        )

    def _write_text(self, a: Alert):
        line = (
            f"[{a.timestamp}] [{a.severity}] {a.rule_id} — {a.rule_name} | "
            f"{a.src_ip}:{a.src_port} → {a.dst_ip}:{a.dst_port} ({a.protocol}) | {a.detail}\n"
        )
        try:
            with open(self.log_file, "a") as fh:
                fh.write(line)
        except OSError:
            pass

    def _write_json(self, a: Alert):
        try:
            with open(self.json_log, "a") as fh:
                fh.write(json.dumps(a.__dict__) + "\n")
        except OSError:
            pass

    def print_summary(self):
        sev_order = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
        print("\n" + "═" * 70)
        print(f"  {BOLD}IDS SESSION SUMMARY{RESET}")
        print("═" * 70)
        print(f"  Total alerts fired: {self.total}")
        print()
        print("  By Severity:")
        for sev in sev_order:
            count = self.by_sev.get(sev, 0)
            bar = SEV_COLOR[sev] + "█" * min(count, 40) + RESET
            print(f"    {SEV_COLOR[sev]}{sev:<10}{RESET}  {count:>4}  {bar}")
        if self.by_rule:
            print()
            print("  Top triggered rules:")
            for rule_id, count in sorted(self.by_rule.items(), key=lambda x: -x[1])[:5]:
                print(f"    {rule_id:<10}  {count:>4} alerts")
        print("═" * 70)


# ── Response Engine ───────────────────────────────────────────────────────────

class ResponseEngine:
    """Manages blocked IPs and optionally generates a firewall block script."""

    def __init__(self, config: dict, script_path: Optional[str] = None):
        self._blocked: Dict[str, float] = {}
        self._duration   = config.get("block_duration_seconds", 300)
        self._write_script = config.get("write_block_script", True)
        self._script_path  = script_path or config.get("block_script_path", "blocked_ips.sh")
        self._auto_block   = config.get("auto_block", False)
        self._lock = threading.Lock()

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            exp = self._blocked.get(ip)
            if exp is None:
                return False
            if time.time() > exp:
                del self._blocked[ip]
                return False
            return True

    def block(self, ip: str, reason: str):
        with self._lock:
            if ip in self._blocked:
                return
            expiry = time.time() + self._duration
            self._blocked[ip] = expiry
            exp_str = datetime.datetime.fromtimestamp(expiry).strftime("%H:%M:%S")
            print(
                f"\n  {YELLOW}[RESPONSE]{RESET} Blocking {BOLD}{ip}{RESET} "
                f"for {self._duration}s (until {exp_str})"
                f"\n  Reason: {reason}"
            )
            if self._write_script:
                self._append_script(ip, reason)
            if self._auto_block:
                self._apply_firewall(ip)

    def _append_script(self, ip: str, reason: str):
        try:
            with open(self._script_path, "a") as fh:
                fh.write(f"# {reason}\n")
                fh.write(f"# Blocked at {datetime.datetime.now().isoformat()}\n")
                fh.write(f"# macOS:  sudo pfctl -t blocklist -T add {ip}\n")
                fh.write(f"# Linux:  sudo iptables -A INPUT -s {ip} -j DROP\n\n")
        except OSError:
            pass

    def _apply_firewall(self, ip: str):
        import subprocess
        import platform
        try:
            if platform.system() == "Darwin":
                subprocess.run(
                    ["sudo", "pfctl", "-t", "blocklist", "-T", "add", ip],
                    check=True, capture_output=True
                )
                print(f"  {GREEN}[FIREWALL]{RESET} pfctl rule added for {ip}")
            else:
                subprocess.run(
                    ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                    check=True, capture_output=True
                )
                print(f"  {GREEN}[FIREWALL]{RESET} iptables rule added for {ip}")
        except Exception as e:
            print(f"  [WARN] Auto-block failed: {e}")

    def blocked_count(self) -> int:
        now = time.time()
        with self._lock:
            return sum(1 for exp in self._blocked.values() if exp > now)


# ── Statistics tracker ────────────────────────────────────────────────────────

class Stats:
    def __init__(self):
        self.total    = 0
        self.by_proto: Dict[str, int] = defaultdict(int)
        self._lock    = threading.Lock()
        self._start   = time.time()

    def update(self, packet):
        with self._lock:
            self.total += 1
            if packet.haslayer(TCP):   self.by_proto["TCP"]  += 1
            elif packet.haslayer(UDP): self.by_proto["UDP"]  += 1
            elif packet.haslayer(ICMP):self.by_proto["ICMP"] += 1
            elif packet.haslayer(ARP): self.by_proto["ARP"]  += 1
            else:                      self.by_proto["OTHER"]+= 1

    def print_summary(self):
        elapsed = time.time() - self._start
        pps = self.total / elapsed if elapsed > 0 else 0
        print(f"\n  Packets processed : {self.total}  ({pps:.1f} pkt/s)")
        for proto, count in sorted(self.by_proto.items(), key=lambda x: -x[1]):
            print(f"    {proto:<8} {count:>6}")


# ── Rule Engine ───────────────────────────────────────────────────────────────

class RuleEngine:
    def __init__(self, rules_path: str, alert_mgr: AlertManager,
                 response: ResponseEngine, rate_limiter: AlertRateLimiter):
        self.alert_mgr    = alert_mgr
        self.response     = response
        self.rate_limiter = rate_limiter

        with open(rules_path) as fh:
            cfg = json.load(fh)

        self.rules = {r["id"]: r for r in cfg["rules"] if r.get("enabled", True)}

        # Shared trackers
        self._syn_counter   = WindowCounter()
        self._icmp_counter  = WindowCounter()
        self._ssh_counter   = WindowCounter()
        self._ftp_counter   = WindowCounter()
        self._port_scanner  = PortScanTracker()
        self._arp_tracker   = ARPTracker()

        # Compile regex patterns for string-match rules
        self._sqli_pats  = self._compile(self.rules.get("IDS-006", {}).get("patterns", []))
        self._xss_pats   = self._compile(self.rules.get("IDS-007", {}).get("patterns", []))
        self._trav_pats  = self._compile(self.rules.get("IDS-008", {}).get("patterns", []))
        self._pay_pats   = self._compile(self.rules.get("IDS-012", {}).get("patterns", []))

    @staticmethod
    def _compile(patterns: List[str]):
        return [re.compile(re.escape(p), re.IGNORECASE) for p in patterns]

    # ── Main dispatch ─────────────────────────────────────────────────────────

    def process(self, packet):
        if packet.haslayer(ARP):
            self._check_arp_spoof(packet)
            return

        if not packet.haslayer(IP):
            return

        src_ip  = packet[IP].src
        dst_ip  = packet[IP].dst

        if self.response.is_blocked(src_ip):
            return

        if packet.haslayer(TCP):
            self._check_tcp(packet, src_ip, dst_ip)
        elif packet.haslayer(UDP):
            self._check_udp(packet, src_ip, dst_ip)
        elif packet.haslayer(ICMP):
            self._check_icmp(packet, src_ip, dst_ip)

        if packet.haslayer(Raw):
            self._check_payload(packet, src_ip, dst_ip)

    # ── TCP checks ────────────────────────────────────────────────────────────

    def _check_tcp(self, packet, src_ip, dst_ip):
        tcp      = packet[TCP]
        src_port = tcp.sport
        dst_port = tcp.dport
        flags    = str(tcp.flags)

        # IDS-001: Port scan
        rule = self.rules.get("IDS-001")
        if rule:
            unique = self._port_scanner.add(src_ip, dst_port, rule["window_seconds"])
            if unique >= rule["threshold"]:
                self._fire("IDS-001", src_ip, dst_ip, src_port, dst_port, "TCP",
                           f"{unique} distinct ports scanned in {rule['window_seconds']}s",
                           block=True)

        # IDS-002: SYN flood
        rule = self.rules.get("IDS-002")
        if rule and "S" in flags and "A" not in flags:
            count = self._syn_counter.add(src_ip, rule["window_seconds"])
            if count >= rule["threshold"]:
                self._fire("IDS-002", src_ip, dst_ip, src_port, dst_port, "TCP",
                           f"{count} SYN packets in {rule['window_seconds']}s",
                           block=True)

        # IDS-004: SSH brute force
        rule = self.rules.get("IDS-004")
        if rule and dst_port == 22 and "S" in flags:
            count = self._ssh_counter.add(src_ip, rule["window_seconds"])
            if count >= rule["threshold"]:
                self._fire("IDS-004", src_ip, dst_ip, src_port, dst_port, "TCP",
                           f"{count} SYN→22 in {rule['window_seconds']}s",
                           block=True)

        # IDS-005: FTP brute force
        rule = self.rules.get("IDS-005")
        if rule and dst_port == 21 and "S" in flags:
            count = self._ftp_counter.add(src_ip, rule["window_seconds"])
            if count >= rule["threshold"]:
                self._fire("IDS-005", src_ip, dst_ip, src_port, dst_port, "TCP",
                           f"{count} SYN→21 in {rule['window_seconds']}s")

        # IDS-010: Telnet
        if self.rules.get("IDS-010") and dst_port == 23:
            self._fire("IDS-010", src_ip, dst_ip, src_port, dst_port, "TCP",
                       "Connection to Telnet port 23 (plaintext protocol)")

        # IDS-013: TCP Null scan (no flags)
        if self.rules.get("IDS-013") and flags == "":
            self._fire("IDS-013", src_ip, dst_ip, src_port, dst_port, "TCP",
                       "TCP packet with zero flags — stealthy Null scan")

        # IDS-014: XMAS scan (FIN + PSH + URG)
        if self.rules.get("IDS-014") and all(f in flags for f in ("F", "P", "U")):
            self._fire("IDS-014", src_ip, dst_ip, src_port, dst_port, "TCP",
                       "TCP FIN+PSH+URG flags set — XMAS scan detected")

        # IDS-006/007/008: HTTP attack patterns
        if packet.haslayer(HTTPRequest):
            self._check_http(packet, src_ip, dst_ip, src_port, dst_port)

    # ── HTTP checks ───────────────────────────────────────────────────────────

    def _check_http(self, packet, src_ip, dst_ip, src_port, dst_port):
        req  = packet[HTTPRequest]
        path = (req.Path or b"").decode("utf-8", errors="replace").lower()
        host = (req.Host or b"").decode("utf-8", errors="replace")
        uri  = f"{host}{path}"

        # IDS-006: SQLi
        if self.rules.get("IDS-006"):
            for pat in self._sqli_pats:
                if pat.search(uri):
                    self._fire("IDS-006", src_ip, dst_ip, src_port, dst_port, "HTTP",
                               f"SQL injection pattern '{pat.pattern}' in URI: {uri[:80]}",
                               block=True)
                    break

        # IDS-007: XSS
        if self.rules.get("IDS-007"):
            for pat in self._xss_pats:
                if pat.search(uri):
                    self._fire("IDS-007", src_ip, dst_ip, src_port, dst_port, "HTTP",
                               f"XSS pattern '{pat.pattern}' in URI: {uri[:80]}",
                               block=True)
                    break

        # IDS-008: Path traversal
        if self.rules.get("IDS-008"):
            for pat in self._trav_pats:
                if pat.search(uri):
                    self._fire("IDS-008", src_ip, dst_ip, src_port, dst_port, "HTTP",
                               f"Path traversal pattern '{pat.pattern}' in URI: {uri[:80]}",
                               block=True)
                    break

    # ── UDP checks ────────────────────────────────────────────────────────────

    def _check_udp(self, packet, src_ip, dst_ip):
        udp      = packet[UDP]
        src_port = udp.sport
        dst_port = udp.dport

        # IDS-011: DNS amplification
        rule = self.rules.get("IDS-011")
        if rule and packet.haslayer(DNS):
            size = len(packet)
            if size >= rule["min_size_bytes"] and packet[DNS].qr == 1:
                self._fire("IDS-011", src_ip, dst_ip, src_port, dst_port, "DNS",
                           f"Large DNS response: {size} bytes (threshold: {rule['min_size_bytes']})")

    # ── ICMP checks ───────────────────────────────────────────────────────────

    def _check_icmp(self, packet, src_ip, dst_ip):
        icmp = packet[ICMP]

        # IDS-003: ICMP flood
        rule = self.rules.get("IDS-003")
        if rule and icmp.type == 8:
            count = self._icmp_counter.add(src_ip, rule["window_seconds"])
            if count >= rule["threshold"]:
                self._fire("IDS-003", src_ip, dst_ip, 0, 0, "ICMP",
                           f"{count} ICMP Echo Requests in {rule['window_seconds']}s",
                           block=True)

    # ── ARP checks ────────────────────────────────────────────────────────────

    def _check_arp_spoof(self, packet):
        if not self.rules.get("IDS-009"):
            return
        arp = packet[ARP]
        if arp.op != 2:
            return
        old_mac = self._arp_tracker.check(arp.psrc, arp.hwsrc)
        if old_mac:
            self._fire("IDS-009", arp.psrc, arp.pdst, 0, 0, "ARP",
                       f"IP {arp.psrc} changed from MAC {old_mac} → {arp.hwsrc}  "
                       f"(possible MITM/ARP poisoning)",
                       block=True)

    # ── Payload checks ────────────────────────────────────────────────────────

    def _check_payload(self, packet, src_ip, dst_ip):
        if not self.rules.get("IDS-012") or not self._pay_pats:
            return
        try:
            payload = packet[Raw].load.decode("utf-8", errors="replace").lower()
        except Exception:
            return

        tcp = packet[TCP] if packet.haslayer(TCP) else None
        udp = packet[UDP] if packet.haslayer(UDP) else None
        src_port = (tcp or udp).sport if (tcp or udp) else 0
        dst_port = (tcp or udp).dport if (tcp or udp) else 0
        proto    = "TCP" if tcp else ("UDP" if udp else "IP")

        for pat in self._pay_pats:
            if pat.search(payload):
                self._fire("IDS-012", src_ip, dst_ip, src_port, dst_port, proto,
                           f"Suspicious string '{pat.pattern}' in payload",
                           block=True)
                break

    # ── Fire helper ───────────────────────────────────────────────────────────

    def _fire(self, rule_id: str, src_ip: str, dst_ip: str,
              src_port: int, dst_port: int, proto: str,
              detail: str, block: bool = False):
        if not self.rate_limiter.allow(rule_id, src_ip):
            return

        rule = self.rules[rule_id]
        alert = Alert(
            rule_id=rule_id,
            rule_name=rule["name"],
            severity=rule["severity"],
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            description=rule["description"],
            detail=detail,
        )
        self.alert_mgr.fire(alert)

        if block:
            self.response.block(src_ip, f"{rule_id}: {rule['name']}")


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha – Network IDS (Task 4)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 ids.py                            # monitor all interfaces
  sudo python3 ids.py -i en0                     # specific interface
  sudo python3 ids.py -f "not port 22"           # exclude SSH traffic
  sudo python3 ids.py -o alerts.log              # log to file
  sudo python3 ids.py -j alerts.json             # JSON log
  sudo python3 ids.py --auto-block               # enable auto-block (pfctl/iptables)
        """,
    )
    parser.add_argument("-i", "--interface",  default=None,  help="Network interface")
    parser.add_argument("-f", "--filter",     default=None,  help="BPF filter string")
    parser.add_argument("-r", "--rules",      default=os.path.join(os.path.dirname(__file__), "rules.json"),
                        help="Path to rules.json (default: rules.json next to ids.py)")
    parser.add_argument("-o", "--output",     default=None,  help="Plain-text alert log file")
    parser.add_argument("-j", "--json-log",   default=None,  help="JSON alert log file (one record per line)")
    parser.add_argument("--auto-block",       action="store_true",
                        help="Automatically apply firewall block rules for flagged IPs")
    args = parser.parse_args()

    # Load rule config for response settings
    with open(args.rules) as fh:
        full_cfg = json.load(fh)
    resp_cfg = full_cfg.get("response", {})
    if args.auto_block:
        resp_cfg["auto_block"] = True

    alert_mgr    = AlertManager(log_file=args.output, json_log=args.json_log)
    response     = ResponseEngine(resp_cfg)
    rate_limiter = AlertRateLimiter(resp_cfg.get("max_alerts_per_ip_per_minute", 5))
    engine       = RuleEngine(args.rules, alert_mgr, response, rate_limiter)
    stats        = Stats()

    enabled_ids = list(engine.rules.keys())

    print("═" * 70)
    print(f"  {BOLD}CodeAlpha Cybersecurity — Task 4: Network IDS{RESET}")
    print("═" * 70)
    print(f"  Interface  : {args.interface or 'auto-detect'}")
    print(f"  BPF Filter : {args.filter or 'none'}")
    print(f"  Rules      : {len(enabled_ids)} active  ({', '.join(enabled_ids)})")
    print(f"  Alert log  : {args.output or 'none'}")
    print(f"  JSON log   : {args.json_log or 'none'}")
    print(f"  Auto-block : {'ENABLED ⚠' if resp_cfg.get('auto_block') else 'disabled (block script only)'}")
    print("═" * 70)
    print(f"  {GREEN}[*] IDS running… Press Ctrl+C to stop.{RESET}\n")

    def callback(pkt):
        stats.update(pkt)
        engine.process(pkt)

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=callback,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        msg = str(exc).lower()
        if "permission" in msg or "bpf" in msg or "root" in msg:
            print(
                "\n[ERROR] Insufficient privileges.\n"
                "        macOS / Linux:  sudo python3 ids.py\n"
                "        Windows:        run terminal as Administrator"
            )
        else:
            print(f"\n[ERROR] {exc}")
        sys.exit(1)
    finally:
        print(f"\n  {BOLD}[*] IDS stopped.{RESET}")
        stats.print_summary()
        alert_mgr.print_summary()
        if response.blocked_count():
            print(f"\n  Currently blocked IPs: {response.blocked_count()}")
        print()


if __name__ == "__main__":
    main()
