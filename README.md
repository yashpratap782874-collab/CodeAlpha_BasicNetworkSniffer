#  Basic Network Sniffer

A beginner-friendly Python network packet sniffer built using **Scapy**. It can capture network packets on an authorized interface, analyze an existing PCAP/PCAPNG file, display packet details, summarize protocols, and export reports.

## Features

- Live packet capture on a selected network interface
- Offline demo with five synthetic packets (no network or administrator access required)
- Read and analyze PCAP/PCAPNG files
- Identify TCP, UDP, DNS, ICMP, ARP, IPv6 and other IP protocols
- Display source/destination IP addresses, ports, TCP flags, timestamps and packet length
- Generate an HTML report and open it in a browser
- Export packet details to CSV and JSON
- Save captured packets to a PCAP file
- Apply BPF filters to live captures
- Optional limited TCP/UDP payload preview in hexadecimal
- Browser-based PCAP analyzer in `web/analyzer.html`

## Requirements

- Python 3.9 or later
- Scapy (listed in `requirements.txt`)
- Windows live capture: Npcap and an Administrator terminal
- Linux/macOS live capture: root privileges or suitable packet-capture capabilities

Only live capture requires elevated privileges. The offline demo and PCAP file analysis can run as a normal user.

## Project Structure

```text
CodeAlpha_Basic_Network_Sniffer/
├── sniffer.py
├── requirements.txt
├── README.md
├── sample/
│   └── create_demo_pcap.py
├── web/
│   └── analyzer.html
└── tests/
    ├── __init__.py
    └── test_packet_info.py
```

## Installation

1. Extract the ZIP file.
2. Open Command Prompt or PowerShell in the project folder.
3. Create a virtual environment:

   ```bash
   python -m venv .venv
   ```

4. Activate it.

   **Windows PowerShell:**
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   **Linux/macOS:**
   ```bash
   source .venv/bin/activate
   ```

5. Install the required package:

   ```bash
   python -m pip install -r requirements.txt
   ```

## How to Run

### 1. Run the offline demo (recommended first run)

```bash
python sniffer.py
```

This runs a demonstration using five harmless synthetic packets. It does not capture real network traffic and does not need administrator/root access.

The program displays packet details in the terminal and creates `sniffer_report.html`, which it attempts to open in your browser.

### 2. Open the browser-based PCAP analyzer

```bash
python sniffer.py --web
```

You can also open `web/analyzer.html` directly in a browser. Choose or drop a `.pcap` or `.pcapng` file to view its packet analysis. The browser analyzer processes the selected file locally; it is not uploaded.

### 3. List available network interfaces

```bash
python sniffer.py --list-interfaces
```

Use the interface name shown in the output for live capture.

### 4. Capture live network packets

**Windows PowerShell (run as Administrator, with Npcap installed):**

```powershell
python sniffer.py -i "Wi-Fi" -c 25
```

**Linux/macOS:**

```bash
sudo .venv/bin/python sniffer.py -i eth0 -c 25
```

Replace `Wi-Fi` or `eth0` with the interface name on your computer. The command captures up to 25 packets. Press `Ctrl+C` to stop early.

### 5. Use packet filters

Capture TCP packets only:

```bash
python sniffer.py -i "Wi-Fi" -c 50 -f "tcp"
```

Capture DNS traffic:

```bash
python sniffer.py -i "Wi-Fi" -c 30 -f "udp port 53"
```

Capture traffic for a particular host:

```bash
python sniffer.py -i "Wi-Fi" -c 30 -f "host 192.168.1.10"
```

On Linux/macOS, run live-capture commands with the required privileges.

### 6. Analyze an existing PCAP file

```bash
python sniffer.py -r capture.pcap
```

PCAP analysis does not require live-capture privileges. Note that the BPF filter option applies to live capture, not to PCAP file analysis.

## Export Reports

Save results in CSV and JSON formats:

```bash
python sniffer.py --csv report.csv --json report.json
```

Save captured/demo packets to a PCAP file:

```bash
python sniffer.py --pcap-out sample/demo.pcap
```

Choose an HTML report filename:

```bash
python sniffer.py --html my_report.html
```

Create the HTML report without opening a browser:

```bash
python sniffer.py --no-browser
```

Show terminal output only:

```bash
python sniffer.py --no-html
```

Optional payload preview:

```bash
python sniffer.py --payload
```

Payload preview is disabled by default because packet payloads may contain private information. It displays only a limited hexadecimal preview of TCP/UDP payload bytes; it does not decrypt traffic.

## Run Tests

From the project root, run:

```bash
python -m unittest discover -v
```

## How It Works

1. Scapy captures packets from a selected network interface or reads packets from a PCAP file.
2. The program extracts packet layers and metadata.
3. It identifies protocols and displays packet information.
4. It summarizes protocol counts and common source/destination IP pairs.
5. It optionally generates HTML, CSV, JSON and PCAP output files.

## Troubleshooting

- **Scapy is not installed:** Run `python -m pip install -r requirements.txt`.
- **Permission denied:** Live capture requires Administrator/root privileges.
- **No packets appear:** Check the interface name, ensure the interface is active, and generate some network traffic.
- **Windows live capture fails:** Install Npcap and run PowerShell as Administrator.
- **The demo runs instead of live capture:** Add `-i` followed by your network interface name.
- **Browser does not open automatically:** Open `sniffer_report.html` manually.
- **Linux `sudo` cannot find Scapy:** Use the virtual environment's Python, for example `sudo .venv/bin/python sniffer.py -i eth0`.

## Responsible Use

Use this tool only on networks and devices that you own or have explicit permission to monitor. Do not capture or inspect other people's traffic, credentials, messages, or private information. Keep payload preview disabled unless there is a clear, authorized reason to use it.

## Internship Demonstration

For a simple project demonstration:

1. Explain the purpose of a network sniffer.
2. Show the Python and Scapy requirements.
3. Run `python sniffer.py` to demonstrate the offline sample packets.
4. Open the generated HTML report.
5. Explain packet fields such as source IP, destination IP, protocol, ports and packet length.
6. Demonstrate PCAP analysis and CSV/JSON exports.
7. Explain that live capture requires permission and elevated privileges.
