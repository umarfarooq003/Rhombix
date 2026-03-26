"""
╔══════════════════════════════════════════════════════════════╗
║           BASIC NETWORK SNIFFER - CLI Interface             ║
║        Rhombix Technologies Internship - Task 1             ║
║              Cyber Security (Month 1)                       ║
╚══════════════════════════════════════════════════════════════╝

Command-line interface for the network sniffer.
Supports live capture, filtering, export, and traffic analysis.

Usage:
    python sniffer_cli.py [OPTIONS]
    
    Options:
        -i, --interface    Network interface to use
        -c, --count        Number of packets to capture (0=unlimited)
        -f, --filter       BPF filter (e.g., 'tcp port 80')
        -t, --timeout      Capture timeout in seconds
        -o, --output       Output file (csv/json)
        -v, --verbose      Show packet payload data

Author: Umar Farooq
"""

import sys
import os
import argparse
import signal
import time
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sniffer_core import NetworkSniffer


# ─── ANSI Color Codes ───
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"


# Protocol-specific colors
PROTOCOL_COLORS = {
    "TCP": Colors.BLUE,
    "UDP": Colors.GREEN,
    "ICMP": Colors.YELLOW,
    "DNS": Colors.CYAN,
    "HTTP": Colors.MAGENTA,
    "HTTPS": Colors.MAGENTA,
    "ARP": Colors.RED,
    "SSH": Colors.RED,
    "FTP": Colors.RED,
    "SMTP": Colors.YELLOW,
    "IPv6": Colors.DIM,
}


def get_protocol_color(protocol):
    """Get the ANSI color for a protocol."""
    return PROTOCOL_COLORS.get(protocol, Colors.WHITE)


def print_banner():
    """Display the application banner."""
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║       ███╗   ██╗███████╗████████╗    ███████╗███╗   ██╗       ║
    ║       ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝████╗  ██║       ║
    ║       ██╔██╗ ██║█████╗     ██║       ███████╗██╔██╗ ██║       ║
    ║       ██║╚██╗██║██╔══╝     ██║       ╚════██║██║╚██╗██║       ║
    ║       ██║ ╚████║███████╗   ██║       ███████║██║ ╚████║       ║
    ║       ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚═╝  ╚═══╝       ║
    ║                                                               ║
    ║           🔍  Basic Network Sniffer v1.0  🔍                  ║
    ║         Rhombix Technologies - Cyber Security Task            ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)


def print_packet(pkt_data, verbose=False):
    """Print a formatted packet to the console."""
    color = get_protocol_color(pkt_data.protocol)
    
    # Format source and destination with ports
    src = pkt_data.src_ip
    dst = pkt_data.dst_ip
    if pkt_data.src_port:
        src += f":{pkt_data.src_port}"
    if pkt_data.dst_port:
        dst += f":{pkt_data.dst_port}"

    # Packet number and timestamp
    line = f"{Colors.DIM}[{pkt_data.packet_number:>5}]{Colors.RESET} "
    line += f"{Colors.DIM}{pkt_data.timestamp}{Colors.RESET} "
    
    # Protocol badge
    line += f"{color}{Colors.BOLD}{pkt_data.protocol:>6s}{Colors.RESET} "
    
    # Source → Destination
    line += f"{Colors.WHITE}{src:>22s}{Colors.RESET}"
    line += f" {Colors.YELLOW}→{Colors.RESET} "
    line += f"{Colors.WHITE}{dst:<22s}{Colors.RESET}"
    
    # Length
    line += f" {Colors.DIM}Len={pkt_data.length}{Colors.RESET}"
    
    print(line)

    # Info line
    if pkt_data.info:
        print(f"       {Colors.DIM}└─ {pkt_data.info}{Colors.RESET}")

    # Verbose: show payload
    if verbose and pkt_data.payload:
        print(f"       {Colors.DIM}└─ Payload: {pkt_data.payload[:100]}{Colors.RESET}")


def print_statistics(stats):
    """Print formatted capture statistics."""
    print(f"\n{Colors.CYAN}{Colors.BOLD}{'═' * 60}")
    print(f"  📊  CAPTURE STATISTICS")
    print(f"{'═' * 60}{Colors.RESET}\n")

    print(f"  {Colors.BOLD}Total Packets:{Colors.RESET}     {stats['total_packets']}")
    print(f"  {Colors.BOLD}Bytes Captured:{Colors.RESET}    {stats['bytes_captured']:,} bytes")
    print(f"  {Colors.BOLD}Duration:{Colors.RESET}          {stats['elapsed_time']}s")
    print(f"  {Colors.BOLD}Packets/Second:{Colors.RESET}    {stats['packets_per_second']}")

    # Protocol Distribution
    if stats['protocol_distribution']:
        print(f"\n  {Colors.CYAN}{Colors.BOLD}Protocol Distribution:{Colors.RESET}")
        total = sum(stats['protocol_distribution'].values())
        for proto, count in sorted(stats['protocol_distribution'].items(),
                                   key=lambda x: x[1], reverse=True):
            pct = (count / total) * 100
            bar_len = int(pct / 2)
            bar = "█" * bar_len
            color = get_protocol_color(proto)
            print(f"    {color}{proto:>8s}{Colors.RESET} "
                  f"{color}{bar}{Colors.RESET} "
                  f"{count:>5} ({pct:.1f}%)")

    # Top Sources
    if stats['top_sources']:
        print(f"\n  {Colors.GREEN}{Colors.BOLD}Top Source IPs:{Colors.RESET}")
        for ip, count in stats['top_sources'][:5]:
            print(f"    {ip:>20s}  →  {count} packets")

    # Top Destinations
    if stats['top_destinations']:
        print(f"\n  {Colors.BLUE}{Colors.BOLD}Top Destination IPs:{Colors.RESET}")
        for ip, count in stats['top_destinations'][:5]:
            print(f"    {ip:>20s}  ←  {count} packets")

    # Top Ports
    if stats['top_ports']:
        print(f"\n  {Colors.MAGENTA}{Colors.BOLD}Top Ports:{Colors.RESET}")
        for port, count in stats['top_ports'][:5]:
            service = NetworkSniffer.KNOWN_PORTS.get(port, "Unknown")
            print(f"    Port {port:>5} ({service:>10s})  →  {count} packets")

    print(f"\n{Colors.CYAN}{'═' * 60}{Colors.RESET}\n")


def list_interfaces(sniffer):
    """List available network interfaces."""
    print(f"\n{Colors.CYAN}{Colors.BOLD}Available Network Interfaces:{Colors.RESET}\n")
    interfaces = sniffer.get_interfaces()
    for i, iface in enumerate(interfaces, 1):
        print(f"  {Colors.GREEN}{i}.{Colors.RESET} {iface}")
    print()
    return interfaces


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="🔍 Basic Network Sniffer - Captures and analyzes network traffic",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python sniffer_cli.py                         # Capture on default interface
  python sniffer_cli.py -c 100                  # Capture 100 packets
  python sniffer_cli.py -f "tcp port 80"        # Capture only HTTP traffic
  python sniffer_cli.py -f "icmp" -v            # Capture ICMP with payload
  python sniffer_cli.py -t 30 -o capture.csv    # 30s capture, export to CSV
  python sniffer_cli.py -i eth0 -f "udp"        # UDP on specific interface
        """
    )

    parser.add_argument('-i', '--interface', type=str, default=None,
                        help='Network interface to capture on')
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='Number of packets to capture (0=unlimited)')
    parser.add_argument('-f', '--filter', type=str, default=None,
                        help='BPF filter string (e.g., "tcp port 80")')
    parser.add_argument('-t', '--timeout', type=int, default=None,
                        help='Capture timeout in seconds')
    parser.add_argument('-o', '--output', type=str, default=None,
                        help='Output file for export (supports .csv and .json)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show packet payload data')
    parser.add_argument('-l', '--list-interfaces', action='store_true',
                        help='List available network interfaces')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='Suppress packet output, show only statistics')

    args = parser.parse_args()

    # Initialize sniffer
    sniffer = NetworkSniffer()

    # List interfaces mode
    if args.list_interfaces:
        print_banner()
        list_interfaces(sniffer)
        return

    # Print banner
    print_banner()

    # Show capture configuration
    print(f"  {Colors.BOLD}Configuration:{Colors.RESET}")
    print(f"    Interface:  {args.interface or 'Default'}")
    print(f"    Filter:     {args.filter or 'None (all traffic)'}")
    print(f"    Count:      {args.count or 'Unlimited'}")
    print(f"    Timeout:    {f'{args.timeout}s' if args.timeout else 'None'}")
    print(f"    Verbose:    {'Yes' if args.verbose else 'No'}")
    print(f"    Output:     {args.output or 'Console only'}")
    print()

    print(f"  {Colors.GREEN}{Colors.BOLD}▶ Starting capture...{Colors.RESET}")
    print(f"  {Colors.DIM}Press Ctrl+C to stop{Colors.RESET}\n")
    print(f"  {Colors.DIM}{'─' * 55}{Colors.RESET}\n")

    # Packet callback
    def on_packet(pkt_data):
        if not args.quiet:
            print_packet(pkt_data, verbose=args.verbose)

    # Handle Ctrl+C
    def signal_handler(sig, frame):
        print(f"\n\n  {Colors.RED}{Colors.BOLD}■ Stopping capture...{Colors.RESET}")
        sniffer.stop_capture()

    signal.signal(signal.SIGINT, signal_handler)

    # Start capture
    sniffer.start_capture(
        interface=args.interface,
        packet_count=args.count,
        bpf_filter=args.filter,
        callback=on_packet,
        timeout=args.timeout
    )

    # Wait for capture to complete
    try:
        while sniffer.is_sniffing:
            time.sleep(0.5)
    except KeyboardInterrupt:
        sniffer.stop_capture()

    # Wait a moment for final packets
    time.sleep(0.5)

    # Print statistics
    if sniffer.packet_count > 0:
        stats = sniffer.get_statistics()
        print_statistics(stats)

        # Export if requested
        if args.output:
            if args.output.endswith('.json'):
                output_file = sniffer.export_to_json(args.output)
            else:
                output_file = sniffer.export_to_csv(args.output)
            print(f"  {Colors.GREEN}✓ Packets exported to: {output_file}{Colors.RESET}\n")
    else:
        print(f"\n  {Colors.YELLOW}No packets captured.{Colors.RESET}\n")


if __name__ == "__main__":
    main()
