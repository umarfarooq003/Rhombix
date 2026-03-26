# 🔍 Basic Network Sniffer

> **Rhombix Technologies Internship - Cyber Security (Month 1) - Task 1**

A Python-based network sniffer that captures and analyzes live network traffic. Built using **Scapy** for packet capture and **Tkinter** for the graphical user interface.

---

## 📋 Table of Contents

- [Features](#-features)
- [Screenshots](#-screenshots)
- [Installation](#-installation)
- [Usage](#-usage)
- [Architecture](#-architecture)
- [Supported Protocols](#-supported-protocols)
- [Export Formats](#-export-formats)
- [How It Works](#-how-it-works)
- [Author](#-author)

---

## ✨ Features

### Core Capabilities
- 🔴 **Live Packet Capture** — Real-time capture of network traffic on any interface
- 🔍 **Deep Packet Inspection** — Parse and analyze protocol headers (Ethernet, IP, TCP, UDP, ICMP, ARP, DNS)
- 📊 **Traffic Statistics** — Protocol distribution, top sources/destinations, packets-per-second
- 🎯 **BPF Filtering** — Apply Berkeley Packet Filters to target specific traffic (e.g., `tcp port 80`)
- 📁 **Export** — Save captured packets as CSV or JSON for further analysis

### GUI Features (Tkinter)
- 🌙 **Dark Theme** — Modern, GitHub-inspired dark mode interface
- 📋 **Packet Table** — Sortable table with protocol-based color coding
- 📱 **Live Dashboard** — Real-time statistics cards showing packet counts and throughput
- 🔎 **Packet Inspector** — Click any packet to view full details including payload
- ⚙️ **Interface Selector** — Easy switching between network interfaces

### CLI Features
- 🎨 **Colorized Output** — Protocol-aware color coding in terminal
- 📊 **ASCII Statistics** — Visual bar charts for protocol distribution
- 🔧 **Flexible Options** — Full control via command-line arguments
- 📝 **Verbose Mode** — Show raw payload data

---

## 🛠 Installation

### Prerequisites
- **Python 3.8+**
- **Npcap** (Windows) or **libpcap** (Linux/macOS) — required for packet capture
  - Download Npcap from: https://npcap.com/

### Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/RhombixTechnologies_Tasks.git
cd RhombixTechnologies_Tasks/NetworkSniffer

# Install dependencies
pip install -r requirements.txt
```

> ⚠️ **Note:** Network sniffing requires **administrator/root privileges**.

---

## 🚀 Usage

### GUI Mode (Default)

```bash
# Windows (Run as Administrator)
python main.py

# Linux
sudo python3 main.py
```

### CLI Mode

```bash
# Basic capture
python main.py --cli

# Capture 100 packets with HTTP filter
python main.py --cli -c 100 -f "tcp port 80"

# ICMP traffic with verbose payload
python main.py --cli -f "icmp" -v

# 30-second capture exported to CSV
python main.py --cli -t 30 -o capture.csv

# List available interfaces
python main.py --cli -l

# Show help
python main.py --cli -h
```

### CLI Options

| Option | Description | Default |
|--------|-------------|---------|
| `-i, --interface` | Network interface to capture on | Default |
| `-c, --count` | Number of packets to capture | 0 (unlimited) |
| `-f, --filter` | BPF filter string | None (all traffic) |
| `-t, --timeout` | Capture timeout in seconds | None (unlimited) |
| `-o, --output` | Export file (.csv or .json) | Console only |
| `-v, --verbose` | Show packet payload data | Off |
| `-l, --list-interfaces` | List available interfaces | — |
| `-q, --quiet` | Suppress packet output | Off |

---

## 🏗 Architecture

```
NetworkSniffer/
├── main.py            # Entry point (GUI/CLI launcher)
├── sniffer_core.py    # Core packet capture & analysis engine
├── sniffer_cli.py     # Command-line interface
├── sniffer_gui.py     # Tkinter GUI interface
├── requirements.txt   # Python dependencies
└── README.md          # Documentation
```

### Module Descriptions

| Module | Description |
|--------|-------------|
| `sniffer_core.py` | Core engine using Scapy — handles packet capture, protocol parsing, statistics tracking, and data export |
| `sniffer_cli.py` | Terminal-based interface with colorized output, argument parsing, and signal handling |
| `sniffer_gui.py` | Dark-themed Tkinter GUI with real-time packet table, statistics dashboard, and packet inspector |
| `main.py` | Entry point that routes to GUI (default) or CLI mode |

---

## 📡 Supported Protocols

| Protocol | Detection | Information Extracted |
|----------|-----------|---------------------|
| **Ethernet** | Layer 2 | Source/Destination MAC addresses |
| **IPv4** | Layer 3 | Source/Destination IP, TTL, Length |
| **IPv6** | Layer 3 | Source/Destination IP, Next Header |
| **TCP** | Layer 4 | Ports, Flags (SYN/ACK/FIN/RST/PSH), Seq/Ack numbers |
| **UDP** | Layer 4 | Source/Destination ports, Length |
| **ICMP** | Layer 4 | Type (Echo Request/Reply, Unreachable, etc.), Code |
| **DNS** | Application | Query names, Query types |
| **ARP** | Layer 2 | Operation (Request/Reply), Hardware addresses |
| **HTTP** | Application | Detected via port 80 |
| **HTTPS** | Application | Detected via port 443 |
| **SSH** | Application | Detected via port 22 |
| **FTP** | Application | Detected via ports 20/21 |
| **30+ Services** | Application | Identified by well-known port numbers |

---

## 📁 Export Formats

### CSV Export
- Tabular format with headers
- Compatible with Excel, Google Sheets, Wireshark import
- Fields: No, Time, Source, Destination, Protocol, Ports, Length, Info, MACs, Flags

### JSON Export
- Structured data with capture metadata
- Includes full statistics summary
- Fields: Capture info, statistics breakdown, individual packet records

---

## ⚙️ How It Works

### 1. Packet Capture
The sniffer uses **Scapy's `sniff()` function** to capture raw network packets from the specified interface. Packets are captured in a background thread to keep the UI responsive.

### 2. Protocol Parsing
Each captured packet is parsed layer by layer:
- **Layer 2 (Ethernet):** Extract MAC addresses
- **Layer 3 (IP/IPv6/ARP):** Extract IP addresses, protocol type
- **Layer 4 (TCP/UDP/ICMP):** Extract ports, flags, ICMP types
- **Application Layer:** Identify services by port, parse DNS queries

### 3. Statistics Engine
Real-time statistics are maintained using thread-safe counters:
- Protocol distribution (percentage of each protocol)
- Top source/destination IP addresses
- Most active ports
- Bytes captured and packets-per-second rate

### 4. Data Presentation
- **GUI Mode:** Updates the Tkinter table every 200ms with color-coded rows
- **CLI Mode:** Prints each packet with ANSI color coding in real-time

### 5. Export Engine
Captured data can be exported to CSV or JSON format for:
- Further analysis in Wireshark or Excel
- Integration with SIEM tools
- Forensic documentation

---

## 🔒 Security Notes

- This tool is designed for **educational and authorized testing purposes only**
- Always obtain proper authorization before monitoring network traffic
- Network sniffing may be illegal without proper consent on networks you don't own
- The tool only captures traffic visible to the host machine's network interface

---

## 👤 Author

**Umar Farooq**  
Rhombix Technologies — Cyber Security Internship  
Month 1, Task 1: Basic Network Sniffer

---

## 📜 License

This project is created for educational purposes as part of the Rhombix Technologies internship program.
