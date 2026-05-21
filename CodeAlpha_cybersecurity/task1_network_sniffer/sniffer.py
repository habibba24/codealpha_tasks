#!/usr/bin/env python3
"""
CodeAlpha Cybersecurity Internship — Task 1: Basic Network Sniffer
Captures and analyzes live network packets using Scapy.
Requires root/sudo privileges to run.
"""

import sys
import argparse
import datetime

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Ether, Raw
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    print("[ERROR] Scapy is not installed. Run:  pip install scapy")
    sys.exit(1)


# ── Helpers ──────────────────────────────────────────────────────────────────

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}

TCP_FLAGS = {
    "F": "FIN", "S": "SYN", "R": "RST",
    "P": "PSH", "A": "ACK", "U": "URG",
}

WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    27017: "MongoDB", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}


def resolve_port(port):
    service = WELL_KNOWN_PORTS.get(port, "")
    return f"{port}/{service}" if service else str(port)


def decode_payload(raw_bytes, limit=120):
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
        text = text.replace("\r", "").replace("\n", "\\n")
        return text[:limit] + ("…" if len(text) > limit else "")
    except Exception:
        return repr(raw_bytes[:60])


def flag_string(flags):
    active = [name for char, name in TCP_FLAGS.items() if char in str(flags)]
    return ",".join(active) if active else str(flags)


# ── Packet handler ────────────────────────────────────────────────────────────

def handle_packet(packet, log_file=None, verbose=False):
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    lines = []

    # ── ARP ──────────────────────────────────────────────────────────────────
    if packet.haslayer(ARP):
        arp = packet[ARP]
        op = "REQUEST" if arp.op == 1 else "REPLY"
        lines.append(f"[{ts}] ARP {op}")
        lines.append(f"  {arp.psrc} ({arp.hwsrc})  →  {arp.pdst} ({arp.hwdst})")

    # ── IP ────────────────────────────────────────────────────────────────────
    elif packet.haslayer(IP):
        ip = packet[IP]
        proto_label = "?"

        # TCP ─────────────────────────────────────────────────────────────────
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            proto_label = "TCP"
            sport_s = resolve_port(tcp.sport)
            dport_s = resolve_port(tcp.dport)
            flags_s = flag_string(tcp.flags)
            lines.append(
                f"[{ts}] {proto_label}  {ip.src}:{sport_s}  →  {ip.dst}:{dport_s}"
                f"  flags=[{flags_s}]  TTL={ip.ttl}  len={ip.len}"
            )

            # HTTP ────────────────────────────────────────────────────────────
            if packet.haslayer(HTTPRequest):
                req = packet[HTTPRequest]
                method = req.Method.decode(errors="replace")
                host   = req.Host.decode(errors="replace") if req.Host else ip.dst
                path   = req.Path.decode(errors="replace") if req.Path else "/"
                lines.append(f"  ► HTTP REQUEST  {method} {host}{path}")
                if verbose and req.fields.get("User_Agent"):
                    lines.append(f"    User-Agent: {req.User_Agent.decode(errors='replace')}")

            elif packet.haslayer(HTTPResponse):
                resp = packet[HTTPResponse]
                status = resp.Status_Code.decode(errors="replace") if resp.Status_Code else "?"
                reason = resp.Reason_Phrase.decode(errors="replace") if resp.Reason_Phrase else ""
                lines.append(f"  ◄ HTTP RESPONSE  {status} {reason}")

        # UDP ─────────────────────────────────────────────────────────────────
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            proto_label = "UDP"
            sport_s = resolve_port(udp.sport)
            dport_s = resolve_port(udp.dport)
            lines.append(
                f"[{ts}] {proto_label}  {ip.src}:{sport_s}  →  {ip.dst}:{dport_s}"
                f"  TTL={ip.ttl}  len={ip.len}"
            )

            # DNS ─────────────────────────────────────────────────────────────
            if packet.haslayer(DNS):
                dns = packet[DNS]
                if dns.qr == 0 and dns.qd:            # query
                    qname = dns.qd.qname.decode(errors="replace").rstrip(".")
                    qtype = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT"}.get(
                        dns.qd.qtype, str(dns.qd.qtype)
                    )
                    lines.append(f"  ► DNS QUERY  {qname}  ({qtype})")
                elif dns.qr == 1:                       # response
                    lines.append(f"  ◄ DNS RESPONSE  {dns.ancount} record(s)")
                    if verbose and dns.an:
                        rr = dns.an
                        while rr:
                            try:
                                lines.append(f"    {rr.rrname.decode().rstrip('.')}  →  {rr.rdata}")
                            except Exception:
                                pass
                            rr = rr.payload if rr.payload and rr.payload.name != "NoPayload" else None

        # ICMP ────────────────────────────────────────────────────────────────
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            proto_label = "ICMP"
            type_name = ICMP_TYPES.get(icmp.type, f"type={icmp.type}")
            lines.append(
                f"[{ts}] {proto_label}  {ip.src}  →  {ip.dst}"
                f"  [{type_name}]  code={icmp.code}  TTL={ip.ttl}"
            )

        # Other IP ────────────────────────────────────────────────────────────
        else:
            proto_num = ip.proto
            lines.append(
                f"[{ts}] IP(proto={proto_num})  {ip.src}  →  {ip.dst}"
                f"  TTL={ip.ttl}  len={ip.len}"
            )

        # Payload ─────────────────────────────────────────────────────────────
        if verbose and packet.haslayer(Raw):
            payload_str = decode_payload(packet[Raw].load)
            if payload_str.strip():
                lines.append(f"  PAYLOAD: {payload_str}")

    # Nothing interesting
    if not lines:
        return

    output = "\n".join(lines) + "\n" + "─" * 70

    print(output)
    if log_file:
        try:
            with open(log_file, "a") as fh:
                fh.write(output + "\n")
        except OSError as e:
            print(f"[WARN] Cannot write to log: {e}")


# ── Stats tracker ─────────────────────────────────────────────────────────────

class Stats:
    def __init__(self):
        self.total = 0
        self.by_proto = {}

    def update(self, packet):
        self.total += 1
        for proto in ("TCP", "UDP", "ICMP", "ARP", "DNS"):
            if packet.haslayer(eval(proto) if proto != "DNS" else DNS):
                self.by_proto[proto] = self.by_proto.get(proto, 0) + 1
                return
        self.by_proto["OTHER"] = self.by_proto.get("OTHER", 0) + 1

    def print_summary(self):
        print("\n" + "═" * 70)
        print("  CAPTURE SUMMARY")
        print("═" * 70)
        print(f"  Total packets captured: {self.total}")
        for proto, count in sorted(self.by_proto.items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 40)
            print(f"  {proto:<8} {count:>5}  {bar}")
        print("═" * 70)


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha – Basic Network Sniffer (Task 1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 sniffer.py                        # all traffic, all interfaces
  sudo python3 sniffer.py -i en0                 # specific interface
  sudo python3 sniffer.py -f "tcp port 443"      # HTTPS only
  sudo python3 sniffer.py -f "icmp" -c 10        # 10 ICMP packets
  sudo python3 sniffer.py -c 100 -o capture.log  # save 100 packets
  sudo python3 sniffer.py -v                      # show payloads & DNS records
        """,
    )
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface (e.g. eth0, en0). Default: auto-detect")
    parser.add_argument("-f", "--filter", default=None,
                        help="BPF filter string (e.g. 'tcp port 80', 'udp', 'icmp')")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Packets to capture; 0 = unlimited (default: 0)")
    parser.add_argument("-o", "--output", default=None,
                        help="Save captured output to this log file")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show payloads and full DNS records")
    args = parser.parse_args()

    print("═" * 70)
    print("        CodeAlpha Cybersecurity — Task 1: Network Sniffer")
    print("═" * 70)
    print(f"  Interface : {args.interface or 'auto-detect'}")
    print(f"  BPF Filter: {args.filter or 'none  (capturing all traffic)'}")
    print(f"  Packet Cap: {args.count if args.count else 'unlimited'}")
    print(f"  Log File  : {args.output or 'none'}")
    print(f"  Verbose   : {'yes' if args.verbose else 'no'}")
    print("═" * 70)
    print("  [*] Sniffing… Press Ctrl+C to stop.\n")

    stats = Stats()

    def callback(pkt):
        stats.update(pkt)
        handle_packet(pkt, log_file=args.output, verbose=args.verbose)

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            count=args.count,
            prn=callback,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        msg = str(exc).lower()
        if "permission" in msg or "bpf" in msg or "root" in msg or "winpcap" in msg or "npcap" in msg:
            print(
                "\n[ERROR] Insufficient privileges to open a raw socket.\n"
                "        macOS / Linux:  sudo python3 sniffer.py\n"
                "        Windows:        run the terminal as Administrator"
            )
        else:
            print(f"\n[ERROR] {exc}")
        sys.exit(1)
    finally:
        stats.print_summary()


if __name__ == "__main__":
    main()
