# SentinelARP Professional - ARP Spoof & Poisoning Defense Suite

![SentinelARP Banner](https://img.shields.io/badge/SentinelARP-PRO%20v1.0-00f2fe?style=for-the-badge)
![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

SentinelARP Professional is an enterprise-grade real-time Man-In-The-Middle (MITM) and ARP spoofing detection system. It monitors raw network Ethernet frames, evaluates multi-vector anomaly detection rules, maintains dynamic IP-MAC binding state tables, and protects default gateways.

---

## Key Features

1. **Multi-Vector Threat Detection**:
   - **Gateway Hijacking (CRITICAL)**: Detects rogue ARP frames attempting to claim the default gateway's IP address.
   - **MAC Address Flip-Flop (HIGH)**: Detects IP addresses rapidly shifting MAC bindings (MITM attack indicator).
   - **Unsolicited Gratuitous ARP Floods (HIGH)**: Identifies unprompted ARP replies sent to broadcast/unicast without prior requests (`arpspoof`, `bettercap`, `ettercap`).
   - **Duplicate MAC / Multi-IP Hijacks (MEDIUM)**: Identifies a single MAC claiming 3+ distinct IP addresses.
   - **ARP Rate Anomaly (LOW)**: Detects ARP scan bursts (>20 requests/sec).
   - **Bogon Frame Inspection**: Flags invalid source MACs (e.g. `00:00:00:00:00:00`, `FF:FF:FF:FF:FF:FF`).

2. **Web GUI & WebSocket Dashboard**:
   - Modern Glassmorphism dark aesthetic interface.
   - Real-time threat alert stream with WebSocket push notifications.
   - Interactive IP-MAC network topology table with manufacturer OUI lookup.
   - Chart.js dynamic visual threat distribution graphs.
   - Audio synthesizer alarm for high-severity alerts.

3. **Rich Terminal CLI Interface**:
   - High-performance terminal UI rendered using Python `rich`.

4. **Built-In Safe Attack Simulator**:
   - In-memory traffic & attack generator to test detection logic safely without administrative privileges or network disruption.

5. **PCAP Forensic Capture Analyzer**:
   - Upload and inspect offline `.pcap` / `.pcapng` packet captures to generate security audit reports and export findings to JSON or CSV.

---

## Quick Start

### Installation

```bash
cd /home/johnwick/.gemini/antigravity/scratch/arp-spoof-detector

# Activate virtual environment
source venv/bin/activate
```

### 1. Launch Web GUI Dashboard (Default)

```bash
./venv/bin/python main.py --web --simulate
```
Open **`http://localhost:8000`** in your browser.

### 2. Launch Rich Terminal CLI

```bash
./venv/bin/python main.py --cli --simulate
```

### 3. Analyze Offline PCAP Capture

```bash
./venv/bin/python main.py --pcap path/to/capture.pcap
```

---

## Project Structure

```
arp-spoof-detector/
├── venv/                       # Pre-configured Python virtual environment
├── engine/
│   ├── arp_sniffer.py          # Real-time raw packet capture sniffer
│   ├── detector.py             # Multi-vector rule evaluation engine
│   ├── mac_table.py            # Dynamic IP-MAC state machine with OUI database
│   ├── gateway_guard.py        # Gateway MAC security & lock manager
│   └── pcap_analyzer.py        # Offline PCAP capture file parser
├── simulator/
│   └── arp_simulator.py        # Safe in-memory attack & traffic generator
├── api/
│   ├── server.py               # FastAPI REST endpoints & WebSocket server
│   └── websocket_manager.py    # WebSocket client manager
├── cli/
│   └── main_cli.py             # Rich terminal dashboard
├── static/
│   ├── index.html              # Modern Web GUI view
│   ├── css/style.css           # Glassmorphism dark theme styling
│   └── js/
│       ├── app.js              # WebSocket & UI state logic
│       └── charts.js           # Chart.js visualization logic
├── utils/
│   ├── oui_db.py               # MAC manufacturer OUI lookup
│   └── export_report.py        # JSON / CSV forensic report exporter
└── main.py                     # Primary launcher script
```
