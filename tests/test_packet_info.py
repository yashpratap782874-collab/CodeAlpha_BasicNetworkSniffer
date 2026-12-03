import csv
import ipaddress
import json
import os
import sys
import tempfile
import unittest

# Make `import sniffer` work no matter where the tests are started from.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw  # noqa: E402
from sniffer import packet_info, save_csv, save_json, generate_html, build_demo_packets, FIELDS  # noqa: E402


class PacketInfoTests(unittest.TestCase):
    def test_tcp_fields(self):
        row = packet_info(Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/TCP(sport=1234, dport=443, flags="S"))
        self.assertEqual(row["protocol"], "TCP")
        self.assertEqual(row["src_ip"], "192.0.2.1")
        self.assertEqual(row["dst_port"], 443)
        self.assertEqual(row["tcp_flags"], "S")

    def test_udp(self):
        row = packet_info(Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/UDP(sport=5000, dport=5001))
        self.assertEqual(row["protocol"], "UDP")
        self.assertEqual(row["src_port"], 5000)

    def test_dns(self):
        pkt = Ether()/IP(src="192.0.2.1", dst="192.0.2.2")/UDP(sport=5000, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.test"))
        self.assertEqual(packet_info(pkt)["protocol"], "DNS")

    def test_icmp(self):
        row = packet_info(Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/ICMP())
        self.assertEqual(row["protocol"], "ICMP")

    def test_arp(self):
        row = packet_info(Ether()/ARP(psrc="192.0.2.1", pdst="192.0.2.2"))
        self.assertEqual(row["protocol"], "ARP")
        self.assertEqual(row["src_ip"], "192.0.2.1")

    def test_ipv6_tcp(self):
        pkt = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/TCP(sport=1000, dport=80)
        row = packet_info(pkt)
        self.assertEqual(row["protocol"], "TCP")
        self.assertEqual(ipaddress.ip_address(row["src_ip"]), ipaddress.ip_address("2001:db8::1"))

    def test_other_ip_protocol_name(self):
        row = packet_info(Ether()/IP(src="192.0.2.1", dst="198.51.100.2", proto=47))
        self.assertEqual(row["protocol"], "GRE")

    def test_payload_preview_off_by_default(self):
        pkt = Ether()/IP()/TCP()/Raw(b"hello world")
        self.assertEqual(packet_info(pkt)["payload_hex_preview"], "")

    def test_payload_preview_is_capped(self):
        pkt = Ether()/IP()/TCP()/Raw(b"hello world")
        row = packet_info(pkt, show_payload=True, payload_limit=5)
        self.assertEqual(row["payload_hex_preview"], "68 65 6c 6c 6f")

    def test_demo_packets(self):
        protocols = [packet_info(p)["protocol"] for p in build_demo_packets()]
        self.assertEqual(protocols, ["TCP", "DNS", "DNS", "ICMP", "ARP"])


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.rows = [packet_info(Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/TCP(sport=1, dport=2, flags="S"))]

    def test_csv_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            save_csv(self.rows, path)
            with open(path, newline="", encoding="utf-8") as f:
                data = list(csv.DictReader(f))
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["protocol"], "TCP")

    def test_csv_empty_still_has_header(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "empty.csv")
            save_csv([], path)
            with open(path, encoding="utf-8") as f:
                header = f.readline().strip().split(",")
        self.assertEqual(header, FIELDS)

    def test_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            save_json(self.rows, path)
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        self.assertEqual(data[0]["dst_ip"], "198.51.100.2")


class HtmlReportTests(unittest.TestCase):
    def _render(self, rows):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "report.html")
            generate_html(rows, path, "test source")
            with open(path, encoding="utf-8") as f:
                return f.read()

    def test_report_contains_packets(self):
        rows = [packet_info(p) for p in build_demo_packets()]
        text = self._render(rows)
        self.assertIn("<table", text)
        self.assertIn("192.0.2.10", text)
        self.assertIn("5 packet(s)", text)

    def test_report_escapes_html(self):
        row = packet_info(build_demo_packets()[0])
        row["src_ip"] = "<script>alert(1)</script>"
        text = self._render([row])
        self.assertNotIn("<script>alert", text)
        self.assertIn("&lt;script&gt;", text)

    def test_report_with_no_packets(self):
        self.assertIn("No packets", self._render([]))


if __name__ == "__main__":
    unittest.main()
