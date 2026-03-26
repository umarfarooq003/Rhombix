"""
╔══════════════════════════════════════════════════════════════╗
║           BASIC NETWORK SNIFFER - Core Engine               ║
║        Rhombix Technologies Internship - Task 1             ║
║              Cyber Security (Month 1)                       ║
╚══════════════════════════════════════════════════════════════╝

Core packet capture and analysis engine using Scapy.
Captures live network traffic, parses protocol layers,
and provides structured packet data for analysis.

Author: Umar Farooq
"""

import time
import threading
from datetime import datetime
from collections import defaultdict
from scapy.all import (
    sniff, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw,
    Ether, IPv6, conf, get_if_list
)


class PacketData:
    """Represents a parsed network packet with all relevant fields."""

    def __init__(self, packet_number, timestamp, src_ip, dst_ip, protocol,
                 src_port=None, dst_port=None, length=0, info="",
                 src_mac=None, dst_mac=None, flags=None, payload=None,
                 raw_packet=None):
        self.packet_number = packet_number
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.src_port = src_port
        self.dst_port = dst_port
        self.length = length
        self.info = info
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.flags = flags
        self.payload = payload
        self.raw_packet = raw_packet

    def to_dict(self):
        """Convert packet data to dictionary for export."""
        return {
            "No": self.packet_number,
            "Time": self.timestamp,
            "Source": self.src_ip,
            "Destination": self.dst_ip,
            "Protocol": self.protocol,
            "Src Port": self.src_port or "",
            "Dst Port": self.dst_port or "",
            "Length": self.length,
            "Info": self.info,
            "Src MAC": self.src_mac or "",
            "Dst MAC": self.dst_mac or "",
            "Flags": self.flags or ""
        }

    def __str__(self):
        base = f"[{self.packet_number}] {self.timestamp} | {self.protocol:6s} | "
        base += f"{self.src_ip}"
        if self.src_port:
            base += f":{self.src_port}"
        base += f" → {self.dst_ip}"
        if self.dst_port:
            base += f":{self.dst_port}"
        base += f" | Len={self.length}"
        if self.info:
            base += f" | {self.info}"
        return base


class NetworkSniffer:
    """
    Core network sniffer engine.
    
    Captures live network packets using Scapy, parses them into
    structured PacketData objects, and maintains traffic statistics.
    """

    # Common port-to-service mapping
    KNOWN_PORTS = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
        143: "IMAP", 161: "SNMP", 194: "IRC", 443: "HTTPS",
        445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
        8443: "HTTPS-Alt", 27017: "MongoDB"
    }

    def __init__(self):
        self.packets = []
        self.packet_count = 0
        self.is_sniffing = False
        self.start_time = None
        self._lock = threading.Lock()
        self._sniff_thread = None
        self._stop_event = threading.Event()

        # Statistics
        self.stats = {
            "protocol_counts": defaultdict(int),
            "top_sources": defaultdict(int),
            "top_destinations": defaultdict(int),
            "port_counts": defaultdict(int),
            "bytes_captured": 0,
            "packets_per_second": 0,
        }

    def get_interfaces(self):
        """Return available network interfaces."""
        try:
            ifaces = get_if_list()
            return ifaces if ifaces else ["default"]
        except Exception:
            return ["default"]

    def _get_tcp_flags(self, tcp_layer):
        """Extract TCP flags as a readable string."""
        flags = []
        if tcp_layer.flags:
            flag_map = {
                'S': 'SYN', 'A': 'ACK', 'F': 'FIN',
                'R': 'RST', 'P': 'PSH', 'U': 'URG',
                'E': 'ECE', 'C': 'CWR'
            }
            flag_str = str(tcp_layer.flags)
            for char in flag_str:
                if char in flag_map:
                    flags.append(flag_map[char])
        return ", ".join(flags) if flags else str(tcp_layer.flags)

    def _identify_service(self, src_port, dst_port):
        """Identify the likely service based on port numbers."""
        if dst_port in self.KNOWN_PORTS:
            return self.KNOWN_PORTS[dst_port]
        if src_port in self.KNOWN_PORTS:
            return self.KNOWN_PORTS[src_port]
        return None

    def _parse_packet(self, packet):
        """Parse a raw Scapy packet into a PacketData object."""
        with self._lock:
            self.packet_count += 1
            pkt_num = self.packet_count

        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        src_ip = dst_ip = "N/A"
        src_port = dst_port = None
        protocol = "OTHER"
        info = ""
        flags = None
        src_mac = dst_mac = None
        payload_data = None
        length = len(packet)

        # Ethernet Layer
        if packet.haslayer(Ether):
            src_mac = packet[Ether].src
            dst_mac = packet[Ether].dst

        # IP Layer
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            length = packet[IP].len or length

            # TCP Layer
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                flags = self._get_tcp_flags(tcp)
                service = self._identify_service(src_port, dst_port)
                protocol = service if service else "TCP"
                info = f"Flags: [{flags}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}"

            # UDP Layer
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                service = self._identify_service(src_port, dst_port)
                protocol = service if service else "UDP"
                info = f"Src Port: {src_port} → Dst Port: {dst_port} Len={udp.len}"

                # DNS
                if packet.haslayer(DNS):
                    protocol = "DNS"
                    if packet.haslayer(DNSQR):
                        qname = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                        info = f"DNS Query: {qname}"
                    else:
                        info = "DNS Response"

            # ICMP Layer
            elif packet.haslayer(ICMP):
                icmp = packet[ICMP]
                protocol = "ICMP"
                icmp_types = {
                    0: "Echo Reply", 3: "Dest Unreachable",
                    5: "Redirect", 8: "Echo Request",
                    11: "Time Exceeded"
                }
                icmp_type_name = icmp_types.get(icmp.type, f"Type {icmp.type}")
                info = f"{icmp_type_name} (type={icmp.type}, code={icmp.code})"

            else:
                protocol = f"IP-{packet[IP].proto}"
                info = f"IP Protocol: {packet[IP].proto}"

        # IPv6
        elif packet.haslayer(IPv6):
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst
            protocol = "IPv6"
            info = f"Next Header: {packet[IPv6].nh}"

        # ARP
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            src_ip = arp.psrc
            dst_ip = arp.pdst
            protocol = "ARP"
            op = "Request" if arp.op == 1 else "Reply"
            info = f"ARP {op}: Who has {arp.pdst}? Tell {arp.psrc}"
            if arp.op == 2:
                info = f"ARP Reply: {arp.psrc} is at {arp.hwsrc}"

        # Raw payload
        if packet.haslayer(Raw):
            raw = packet[Raw].load
            try:
                payload_data = raw[:200].decode('utf-8', errors='replace')
            except Exception:
                payload_data = raw[:200].hex()

        # Build packet data
        pkt_data = PacketData(
            packet_number=pkt_num,
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            length=length,
            info=info,
            src_mac=src_mac,
            dst_mac=dst_mac,
            flags=flags,
            payload=payload_data,
            raw_packet=packet
        )

        # Update statistics
        with self._lock:
            self.packets.append(pkt_data)
            self.stats["protocol_counts"][protocol] += 1
            self.stats["top_sources"][src_ip] += 1
            self.stats["top_destinations"][dst_ip] += 1
            self.stats["bytes_captured"] += length
            if src_port:
                self.stats["port_counts"][src_port] += 1
            if dst_port:
                self.stats["port_counts"][dst_port] += 1

        return pkt_data

    def start_capture(self, interface=None, packet_count=0, bpf_filter=None,
                      callback=None, timeout=None):
        """
        Start capturing packets in a background thread.

        Args:
            interface: Network interface to capture on (None for default)
            packet_count: Number of packets to capture (0 = unlimited) 
            bpf_filter: BPF filter string (e.g., 'tcp port 80')
            callback: Function to call for each captured packet
            timeout: Capture timeout in seconds (None = unlimited)
        """
        if self.is_sniffing:
            return

        self.is_sniffing = True
        self.start_time = time.time()
        self._stop_event.clear()

        def _capture():
            def _process(packet):
                if self._stop_event.is_set():
                    return
                pkt_data = self._parse_packet(packet)
                if callback:
                    try:
                        callback(pkt_data)
                    except Exception:
                        pass

            try:
                sniff_kwargs = {
                    "prn": _process,
                    "store": False,
                    "stop_filter": lambda p: self._stop_event.is_set(),
                }
                if interface:
                    sniff_kwargs["iface"] = interface
                if packet_count > 0:
                    sniff_kwargs["count"] = packet_count
                if bpf_filter:
                    sniff_kwargs["filter"] = bpf_filter
                if timeout:
                    sniff_kwargs["timeout"] = timeout

                sniff(**sniff_kwargs)
            except Exception as e:
                print(f"[!] Capture error: {e}")
            finally:
                self.is_sniffing = False

        self._sniff_thread = threading.Thread(target=_capture, daemon=True)
        self._sniff_thread.start()

    def stop_capture(self):
        """Stop the packet capture."""
        self._stop_event.set()
        self.is_sniffing = False

    def get_statistics(self):
        """Return current capture statistics."""
        with self._lock:
            elapsed = time.time() - self.start_time if self.start_time else 0
            pps = self.packet_count / elapsed if elapsed > 0 else 0

            top_src = sorted(self.stats["top_sources"].items(),
                             key=lambda x: x[1], reverse=True)[:10]
            top_dst = sorted(self.stats["top_destinations"].items(),
                             key=lambda x: x[1], reverse=True)[:10]
            top_ports = sorted(self.stats["port_counts"].items(),
                               key=lambda x: x[1], reverse=True)[:10]

            return {
                "total_packets": self.packet_count,
                "bytes_captured": self.stats["bytes_captured"],
                "elapsed_time": round(elapsed, 2),
                "packets_per_second": round(pps, 2),
                "protocol_distribution": dict(self.stats["protocol_counts"]),
                "top_sources": top_src,
                "top_destinations": top_dst,
                "top_ports": top_ports,
            }

    def get_packets(self, start=0, end=None, protocol_filter=None, ip_filter=None):
        """Return captured packets with optional filtering."""
        with self._lock:
            result = self.packets[start:end]

        if protocol_filter:
            pf = protocol_filter.upper()
            result = [p for p in result if p.protocol.upper() == pf]

        if ip_filter:
            result = [p for p in result
                      if ip_filter in (p.src_ip, p.dst_ip)]

        return result

    def clear(self):
        """Reset the sniffer state."""
        with self._lock:
            self.packets.clear()
            self.packet_count = 0
            self.start_time = None
            self.stats = {
                "protocol_counts": defaultdict(int),
                "top_sources": defaultdict(int),
                "top_destinations": defaultdict(int),
                "port_counts": defaultdict(int),
                "bytes_captured": 0,
                "packets_per_second": 0,
            }

    def export_to_csv(self, filename="captured_packets.csv"):
        """Export captured packets to a CSV file."""
        import csv
        with self._lock:
            packets = list(self.packets)

        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=[
                "No", "Time", "Source", "Destination", "Protocol",
                "Src Port", "Dst Port", "Length", "Info",
                "Src MAC", "Dst MAC", "Flags"
            ])
            writer.writeheader()
            for pkt in packets:
                writer.writerow(pkt.to_dict())

        return filename

    def export_to_json(self, filename="captured_packets.json"):
        """Export captured packets to a JSON file."""
        import json
        with self._lock:
            packets = list(self.packets)

        data = {
            "capture_info": {
                "total_packets": self.packet_count,
                "capture_time": datetime.now().isoformat(),
            },
            "statistics": self.get_statistics(),
            "packets": [pkt.to_dict() for pkt in packets]
        }

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, default=str)

        return filename
