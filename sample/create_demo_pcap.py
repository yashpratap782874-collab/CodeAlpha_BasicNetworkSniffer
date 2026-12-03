#!/usr/bin/env python3
"""Create harmless synthetic packets for offline project demonstration."""
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import wrpcap  # noqa: E402
from sniffer import build_demo_packets  # noqa: E402

out = Path(__file__).with_name("demo.pcap")
wrpcap(str(out), build_demo_packets())
print(f"Created synthetic demo PCAP: {out}")
