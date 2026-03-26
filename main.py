"""
╔══════════════════════════════════════════════════════════════╗
║           BASIC NETWORK SNIFFER - Main Entry Point          ║
║        Rhombix Technologies Internship - Task 1             ║
║              Cyber Security (Month 1)                       ║
╚══════════════════════════════════════════════════════════════╝

Main entry point for the Network Sniffer application.
Supports launching in GUI mode (default) or CLI mode.

Usage:
    python main.py              # Launch GUI
    python main.py --cli        # Launch CLI mode
    python main.py --cli -h     # Show CLI help

Author: Umar Farooq
"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def check_admin():
    """Check if running with administrator/root privileges."""
    try:
        if os.name == 'nt':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.getuid() == 0
    except Exception:
        return False


def main():
    """Main entry point - choose GUI or CLI mode."""
    # Check for admin privileges
    if not check_admin():
        print("\n[!] WARNING: Network sniffing typically requires administrator/root privileges.")
        print("    On Windows: Right-click -> 'Run as administrator'")
        print("    On Linux:   sudo python main.py\n")

    # Check for CLI mode
    if '--cli' in sys.argv:
        sys.argv.remove('--cli')
        from sniffer_cli import main as cli_main
        cli_main()
    else:
        # Default: GUI mode
        try:
            from sniffer_gui import main as gui_main
            gui_main()
        except ImportError as e:
            print(f"[!] GUI mode unavailable ({e}). Falling back to CLI mode.")
            from sniffer_cli import main as cli_main
            cli_main()
        except Exception as e:
            print(f"[!] Error launching GUI: {e}")
            print("[*] Tip: Use --cli flag for command-line mode")
            sys.exit(1)


if __name__ == "__main__":
    main()
