#!/usr/bin/env python3
"""
CodeAlpha Task 1 — Basic Network Sniffer
Capture/analyze packets on networks you own or are authorized to monitor.
"""
import argparse
import csv
import json
import sys
import webbrowser
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

try:
    from scapy.all import sniff, rdpcap, wrpcap, get_if_list, Ether, DNSQR, DNSRR
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP
    from scapy.layers.dns import DNS
except ImportError:
    print("Scapy is not installed. Install dependencies: python -m pip install -r requirements.txt")
    sys.exit(1)

FIELDS = [
    "timestamp", "src_ip", "dst_ip", "protocol", "src_port",
    "dst_port", "tcp_flags", "length", "payload_hex_preview",
]

# IP protocol numbers / IPv6 next-header values -> readable names
PROTO_NAMES = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6",
    47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}


def packet_info(pkt, show_payload=False, payload_limit=96):
    timestamp = float(getattr(pkt, "time", 0) or 0)
    try:
        stamp = datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
    except (ValueError, OSError, OverflowError):
        stamp = "unknown"

    src, dst, proto = "-", "-", "OTHER"
    sport, dport, flags = "-", "-", "-"
    layer = None
    proto_number = None

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
        layer = pkt[IP]
        proto_number = int(layer.proto)
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
        layer = pkt[IPv6]
        proto_number = int(layer.nh)
    elif ARP in pkt:
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst
        proto = "ARP"

    l4 = None
    if TCP in pkt:
        proto = "TCP"
        l4 = pkt[TCP]
        sport, dport = int(l4.sport), int(l4.dport)
        flags = str(l4.flags)
    elif UDP in pkt:
        proto = "UDP"
        l4 = pkt[UDP]
        sport, dport = int(l4.sport), int(l4.dport)
    elif ICMP in pkt:
        proto = "ICMP"
    elif layer is not None:
        proto = PROTO_NAMES.get(proto_number, f"IP-{proto_number}")

    if DNS in pkt and proto in ("UDP", "TCP"):
        proto = "DNS"

    payload_preview = ""
    if show_payload and l4 is not None:
        # Preview only the first bytes of the TCP/UDP payload, capped. This is not
        # decoded or interpreted; use only on traffic you are authorized to inspect.
        payload_preview = bytes(l4.payload)[:payload_limit].hex(" ")

    return {
        "timestamp": stamp,
        "src_ip": src,
        "dst_ip": dst,
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "tcp_flags": flags,
        "length": len(pkt),
        "payload_hex_preview": payload_preview,
    }


def print_packet(row, index):
    ports = ""
    if row["src_port"] != "-":
        ports = f'  {row["src_port"]} -> {row["dst_port"]}'
    flag_text = f'  flags={row["tcp_flags"]}' if row["tcp_flags"] != "-" else ""
    print(f'{index:04d} {row["timestamp"]}  {row["protocol"]:<6} '
          f'{row["src_ip"]} -> {row["dst_ip"]}{ports}  len={row["length"]}{flag_text}')
    if row["payload_hex_preview"]:
        print(f'      payload(hex preview): {row["payload_hex_preview"]}')


def save_csv(rows, filename):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def save_json(rows, filename):
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)


def show_summary(rows):
    counts = Counter(row["protocol"] for row in rows)
    print("\n=== Capture Summary ===")
    print(f"Packets analyzed: {len(rows)}")
    print("Protocol distribution:")
    for proto, count in counts.most_common():
        print(f"  {proto:<8} {count}")
    conversations = Counter((r["src_ip"], r["dst_ip"]) for r in rows if r["src_ip"] != "-")
    if conversations:
        print("Top source -> destination pairs:")
        for (src, dst), count in conversations.most_common(5):
            print(f"  {src} -> {dst}: {count} packet(s)")


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Sniffer Report</title>
<style>
:root {
  --bg: #eef2f6; --panel: #ffffff; --head: #dfe6ee; --ink: #1b2733; --muted: #5d6b7a; --line: #cfd8e2;
  --tcp: #1f5fbf; --udp: #0b7a8a; --dns: #7a3fb8; --icmp: #b36a00; --arp: #b83a5e; --other: #5d6b7a;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1822; --panel: #16222f; --head: #1d2d3d; --ink: #dbe5ef; --muted: #8fa1b3; --line: #2a3b4d;
    --tcp: #6fa8ff; --udp: #5fd0e0; --dns: #c39bff; --icmp: #f0b25a; --arp: #ff8fae; --other: #8fa1b3;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 28px 16px 48px; }
h1 { font-size: 1.4rem; margin: 0 0 4px; }
h2 { font-size: 1.05rem; margin: 28px 0 10px; }
.meta, .muted { color: var(--muted); }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; }
.scroll { overflow-x: auto; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; }
table { border-collapse: collapse; width: 100%; font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
th, td { padding: 8px 12px; text-align: left; white-space: nowrap; border-bottom: 1px solid var(--line); }
th { background: var(--head); color: var(--muted); font-weight: 600; }
tr:last-child td { border-bottom: 0; }
.p-tcp { --c: var(--tcp); } .p-udp { --c: var(--udp); } .p-dns { --c: var(--dns); }
.p-icmp { --c: var(--icmp); } .p-arp { --c: var(--arp); }
.name { color: var(--c, var(--ink)); font-weight: 600; }
.bar { display: grid; grid-template-columns: 90px 1fr 40px; gap: 10px; align-items: center; margin: 6px 0; font: 13px ui-monospace, Menlo, Consolas, monospace; }
.track { height: 12px; background: var(--head); border-radius: 6px; overflow: hidden; }
.fill { display: block; height: 100%; background: var(--c, var(--other)); }
.num { text-align: right; }
ul { margin: 0; padding-left: 18px; font: 13px ui-monospace, Menlo, Consolas, monospace; }
li { margin: 4px 0; }
</style>
</head>
<body>
<main>
<h1>Network Sniffer Report</h1>
<p class="meta">__META__</p>
<h2>Protocol distribution</h2>
<div class="panel">__BARS__</div>
<h2>Top source to destination pairs</h2>
<div class="panel">__PAIRS__</div>
<h2>Packet details</h2>
<div class="scroll">__TABLE__</div>
</main>
</body>
</html>
"""


def proto_class(proto):
    return "p-" + "".join(ch for ch in str(proto).lower() if ch.isalnum())


def generate_html(rows, filename, source_label):
    """Write a self-contained HTML report (no external files or network needed)."""
    counts = Counter(r["protocol"] for r in rows)
    top = max(counts.values()) if counts else 1
    bars = "".join(
        f'<div class="bar {proto_class(p)}"><span class="name">{escape(str(p))}</span>'
        f'<span class="track"><span class="fill" style="width:{c / top * 100:.0f}%"></span></span>'
        f'<span class="num">{c}</span></div>'
        for p, c in counts.most_common()
    ) or '<span class="muted">No packets.</span>'

    pairs = Counter((r["src_ip"], r["dst_ip"]) for r in rows if r["src_ip"] != "-")
    pair_items = "".join(
        f"<li>{escape(str(src))} -&gt; {escape(str(dst))}: {c} packet(s)</li>"
        for (src, dst), c in pairs.most_common(5)
    )
    pair_html = f"<ul>{pair_items}</ul>" if pair_items else '<span class="muted">No IP conversations.</span>'

    has_payload = any(r["payload_hex_preview"] for r in rows)
    head = ["#", "Time", "Protocol", "Source", "Destination", "Src port", "Dst port", "Flags", "Length"]
    if has_payload:
        head.append("Payload (hex preview)")
    body = []
    for i, r in enumerate(rows, start=1):
        cells = [
            str(i), r["timestamp"], None, r["src_ip"], r["dst_ip"],
            r["src_port"], r["dst_port"], r["tcp_flags"], r["length"],
        ]
        if has_payload:
            cells.append(r["payload_hex_preview"])
        tds = []
        for cell in cells:
            if cell is None:
                tds.append(f'<td class="{proto_class(r["protocol"])}"><span class="name">{escape(str(r["protocol"]))}</span></td>')
            else:
                tds.append(f"<td>{escape(str(cell))}</td>")
        body.append("<tr>" + "".join(tds) + "</tr>")
    if body:
        table = ("<table><thead><tr>" + "".join(f"<th>{escape(h)}</th>" for h in head)
                 + "</tr></thead><tbody>" + "".join(body) + "</tbody></table>")
    else:
        table = '<p class="muted" style="padding:14px 16px;margin:0">No packets captured/read.</p>'

    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    meta = f"{escape(source_label)} | {len(rows)} packet(s) | generated {generated}"
    page = (HTML_TEMPLATE.replace("__META__", meta).replace("__BARS__", bars)
            .replace("__PAIRS__", pair_html).replace("__TABLE__", table))
    with open(filename, "w", encoding="utf-8") as f:
        f.write(page)


def build_demo_packets():
    """Harmless synthetic packets (RFC 5737 example IPs) so the project shows output without a network."""
    packets = [
        Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=51515, dport=443, flags="S"),
        Ether()/IP(src="192.0.2.10", dst="192.0.2.1")/UDP(sport=53000, dport=53)/DNS(id=1, rd=1, qd=DNSQR(qname="example.test")),
        Ether()/IP(src="192.0.2.1", dst="192.0.2.10")/UDP(sport=53, dport=53000)/DNS(
            id=1, qr=1, rd=1, ra=1,
            qd=DNSQR(qname="example.test"),
            an=DNSRR(rrname="example.test", rdata="198.51.100.20"),
        ),
        Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/ICMP(),
        Ether()/ARP(op=1, hwsrc="02:00:00:00:00:10", psrc="192.0.2.10", pdst="192.0.2.1"),
    ]
    # Fixed timestamps so the demo output is reproducible.
    for i, pkt in enumerate(packets):
        pkt.time = 1700000000.0 + i
    return packets


def build_parser():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (authorized networks only)")
    source = parser.add_mutually_exclusive_group(required=False)
    source.add_argument("-i", "--interface", help="Interface for live capture (e.g. eth0)")
    source.add_argument("-r", "--read", help="Read packets from a PCAP/PCAPNG file")
    source.add_argument("--demo", action="store_true", help="Run the offline demo with synthetic packets (default when no -i/-r is given)")
    parser.add_argument("-c", "--count", type=int, default=25, help="Maximum packets to capture live (default: 25; 0 means unlimited)")
    parser.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp', 'udp port 53', 'host 192.168.1.10'")
    parser.add_argument("--payload", action="store_true", help="Show a short TCP/UDP payload hex preview (privacy-sensitive)")
    parser.add_argument("--payload-limit", type=int, default=96, help="Maximum payload preview bytes (default: 96)")
    parser.add_argument("--csv", help="Export results to CSV")
    parser.add_argument("--json", help="Export results to JSON")
    parser.add_argument("--pcap-out", help="Save captured/demo packets to a PCAP file (not used with -r)")
    parser.add_argument("--html", help="HTML report file name (default: sniffer_report.html)")
    parser.add_argument("--no-html", action="store_true", help="Do not create the HTML report")
    parser.add_argument("--no-browser", action="store_true", help="Create the HTML report but do not open it in the browser")
    parser.add_argument("--web", action="store_true", help="Open the browser analyzer page (web/analyzer.html): choose a PCAP file there")
    parser.add_argument("--list-interfaces", action="store_true", help="List available interfaces")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.web:
        page = Path(__file__).resolve().parent / "web" / "analyzer.html"
        print(f"Opening analyzer page: {page}")
        webbrowser.open(page.as_uri())
        return

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(" -", iface)
        return

    if args.payload_limit < 1:
        parser.error("--payload-limit must be at least 1")

    if args.read:
        try:
            packets = rdpcap(args.read)
        except Exception as exc:
            print(f"Could not read PCAP: {exc}", file=sys.stderr)
            sys.exit(2)
        source_label = f"PCAP file: {args.read}"
        if args.filter:
            print("Note: BPF filter is applied to live capture only; PCAP mode analyzes all packets in the file.")
    elif args.demo or not args.interface:
        print("Demo mode: analyzing synthetic packets (no network, no admin/root needed).")
        print("Live capture: python sniffer.py -i <interface> | PCAP file: python sniffer.py -r file.pcap\n")
        packets = build_demo_packets()
        source_label = "Offline demo (synthetic packets)"
    else:
        if args.count < 0:
            parser.error("--count must be 0 or greater")
        print(f"Starting authorized capture on {args.interface}. Press Ctrl+C to stop.")
        packets = []
        source_label = f"Live capture on {args.interface}"
        try:
            # store=False + prn keeps packets captured so far if Ctrl+C is pressed.
            sniff(iface=args.interface, filter=args.filter or None,
                  count=args.count, store=False, prn=packets.append)
        except KeyboardInterrupt:
            print("\nCapture stopped by user.")
        except PermissionError:
            print("Permission denied. Live capture needs administrator/root privileges "
                  "(or CAP_NET_RAW on Linux). Demo and PCAP analysis do not.", file=sys.stderr)
            sys.exit(3)
        except Exception as exc:
            print(f"Capture error: {exc}", file=sys.stderr)
            sys.exit(4)

    if args.pcap_out and not args.read and packets:
        try:
            wrpcap(args.pcap_out, packets)
            print(f"PCAP saved: {args.pcap_out}")
        except Exception as exc:
            print(f"PCAP save error: {exc}", file=sys.stderr)

    rows = [packet_info(pkt, args.payload, args.payload_limit) for pkt in packets]
    if not rows:
        print("No packets captured/read.")
    else:
        print("\n=== Packet Details ===")
        for idx, row in enumerate(rows, start=1):
            print_packet(row, idx)
        show_summary(rows)

    if args.csv:
        save_csv(rows, args.csv)
        print(f"CSV report saved: {args.csv}")
    if args.json:
        save_json(rows, args.json)
        print(f"JSON report saved: {args.json}")

    if not args.no_html:
        html_path = args.html or "sniffer_report.html"
        try:
            generate_html(rows, html_path, source_label)
        except OSError as exc:
            print(f"HTML report error: {exc}", file=sys.stderr)
        else:
            print(f"HTML report saved: {html_path}")
            if not args.no_browser:
                try:
                    webbrowser.open(Path(html_path).resolve().as_uri())
                except Exception:
                    print("Could not open the browser automatically; open the HTML file manually.")


if __name__ == "__main__":
    main()
