"""
╔══════════════════════════════════════════════════════════════╗
║           BASIC NETWORK SNIFFER - GUI Interface             ║
║        Rhombix Technologies Internship - Task 1             ║
║              Cyber Security (Month 1)                       ║
╚══════════════════════════════════════════════════════════════╝

Modern Tkinter-based GUI for the network sniffer with:
  - Real-time packet table with protocol color coding
  - Live traffic statistics dashboard
  - Protocol distribution chart
  - Packet detail inspector
  - BPF filter support
  - CSV/JSON export

Author: Umar Farooq
"""

import sys
import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sniffer_core import NetworkSniffer


# ─── Theme Colors ───
THEME = {
    "bg_primary": "#0d1117",
    "bg_secondary": "#161b22",
    "bg_tertiary": "#21262d",
    "bg_card": "#1c2128",
    "border": "#30363d",
    "text_primary": "#e6edf3",
    "text_secondary": "#8b949e",
    "text_dim": "#484f58",
    "accent_blue": "#58a6ff",
    "accent_green": "#3fb950",
    "accent_red": "#f85149",
    "accent_yellow": "#d29922",
    "accent_purple": "#bc8cff",
    "accent_cyan": "#39d2c0",
    "accent_orange": "#f0883e",
}

PROTOCOL_TAGS = {
    "TCP": "#58a6ff",
    "UDP": "#3fb950",
    "ICMP": "#d29922",
    "DNS": "#39d2c0",
    "HTTP": "#bc8cff",
    "HTTPS": "#bc8cff",
    "ARP": "#f85149",
    "SSH": "#f0883e",
    "FTP": "#f0883e",
    "IPv6": "#8b949e",
}


class SnifferGUI:
    """Modern network sniffer GUI using Tkinter."""

    def __init__(self, root):
        self.root = root
        self.sniffer = NetworkSniffer()
        self.is_capturing = False
        self.packet_queue = []
        self.update_interval = 200  # ms

        self._setup_window()
        self._setup_styles()
        self._build_ui()
        self._schedule_updates()

    def _setup_window(self):
        """Configure the main window."""
        self.root.title("🔍 Network Sniffer - Rhombix Technologies")
        self.root.geometry("1280x800")
        self.root.minsize(1000, 600)
        self.root.configure(bg=THEME["bg_primary"])

        # Try to set icon (optional)
        try:
            self.root.iconbitmap(default='')
        except Exception:
            pass

    def _setup_styles(self):
        """Configure ttk styles for dark theme."""
        self.style = ttk.Style()
        self.style.theme_use('clam')

        # Treeview (packet table)
        self.style.configure("Packet.Treeview",
                             background=THEME["bg_secondary"],
                             foreground=THEME["text_primary"],
                             fieldbackground=THEME["bg_secondary"],
                             borderwidth=0,
                             font=("Consolas", 9))
        self.style.configure("Packet.Treeview.Heading",
                             background=THEME["bg_tertiary"],
                             foreground=THEME["text_primary"],
                             borderwidth=1,
                             font=("Segoe UI", 9, "bold"))
        self.style.map("Packet.Treeview",
                       background=[("selected", THEME["accent_blue"])],
                       foreground=[("selected", "#ffffff")])

        # Buttons
        self.style.configure("Start.TButton",
                             background=THEME["accent_green"],
                             foreground="#ffffff",
                             font=("Segoe UI", 10, "bold"),
                             padding=(15, 8))
        self.style.configure("Stop.TButton",
                             background=THEME["accent_red"],
                             foreground="#ffffff",
                             font=("Segoe UI", 10, "bold"),
                             padding=(15, 8))
        self.style.configure("Action.TButton",
                             background=THEME["bg_tertiary"],
                             foreground=THEME["text_primary"],
                             font=("Segoe UI", 9),
                             padding=(10, 6))

        # Labels
        self.style.configure("Title.TLabel",
                             background=THEME["bg_primary"],
                             foreground=THEME["accent_cyan"],
                             font=("Segoe UI", 16, "bold"))
        self.style.configure("Stat.TLabel",
                             background=THEME["bg_card"],
                             foreground=THEME["text_primary"],
                             font=("Consolas", 11, "bold"))
        self.style.configure("StatLabel.TLabel",
                             background=THEME["bg_card"],
                             foreground=THEME["text_secondary"],
                             font=("Segoe UI", 8))

    def _build_ui(self):
        """Build the complete UI layout."""
        # ─── Header ───
        self._build_header()

        # ─── Controls Bar ───
        self._build_controls()

        # ─── Statistics Cards ───
        self._build_stats_bar()

        # ─── Main Content: Packet Table + Detail Panel ───
        self._build_main_content()

        # ─── Status Bar ───
        self._build_status_bar()

    def _build_header(self):
        """Build the header section."""
        header = tk.Frame(self.root, bg=THEME["bg_primary"], pady=8)
        header.pack(fill=tk.X, padx=15)

        title = tk.Label(header, text="🔍 Network Sniffer",
                         bg=THEME["bg_primary"], fg=THEME["accent_cyan"],
                         font=("Segoe UI", 18, "bold"))
        title.pack(side=tk.LEFT)

        subtitle = tk.Label(header, text="  Rhombix Technologies - Cyber Security",
                            bg=THEME["bg_primary"], fg=THEME["text_dim"],
                            font=("Segoe UI", 10))
        subtitle.pack(side=tk.LEFT, padx=(0, 10))

    def _build_controls(self):
        """Build the control bar with buttons and filter."""
        controls = tk.Frame(self.root, bg=THEME["bg_secondary"],
                            pady=8, padx=10,
                            highlightbackground=THEME["border"],
                            highlightthickness=1)
        controls.pack(fill=tk.X, padx=15, pady=(0, 8))

        # Interface selector
        tk.Label(controls, text="Interface:", bg=THEME["bg_secondary"],
                 fg=THEME["text_secondary"], font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(5, 3))

        self.iface_var = tk.StringVar(value="Default")
        interfaces = ["Default"] + self.sniffer.get_interfaces()
        self.iface_combo = ttk.Combobox(controls, textvariable=self.iface_var,
                                        values=interfaces, width=18, state="readonly")
        self.iface_combo.pack(side=tk.LEFT, padx=(0, 10))

        # BPF Filter
        tk.Label(controls, text="Filter:", bg=THEME["bg_secondary"],
                 fg=THEME["text_secondary"], font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 3))

        self.filter_var = tk.StringVar()
        self.filter_entry = tk.Entry(controls, textvariable=self.filter_var,
                                     bg=THEME["bg_tertiary"], fg=THEME["text_primary"],
                                     insertbackground=THEME["text_primary"],
                                     font=("Consolas", 10), width=30,
                                     relief=tk.FLAT, bd=5)
        self.filter_entry.pack(side=tk.LEFT, padx=(0, 10))
        self.filter_entry.insert(0, "")

        # Packet count
        tk.Label(controls, text="Count:", bg=THEME["bg_secondary"],
                 fg=THEME["text_secondary"], font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 3))

        self.count_var = tk.StringVar(value="0")
        self.count_entry = tk.Entry(controls, textvariable=self.count_var,
                                    bg=THEME["bg_tertiary"], fg=THEME["text_primary"],
                                    insertbackground=THEME["text_primary"],
                                    font=("Consolas", 10), width=6,
                                    relief=tk.FLAT, bd=5)
        self.count_entry.pack(side=tk.LEFT, padx=(0, 15))

        # Buttons
        self.start_btn = tk.Button(controls, text="▶ Start", command=self.start_capture,
                                   bg=THEME["accent_green"], fg="#ffffff",
                                   font=("Segoe UI", 9, "bold"),
                                   relief=tk.FLAT, padx=15, pady=4, cursor="hand2")
        self.start_btn.pack(side=tk.LEFT, padx=3)

        self.stop_btn = tk.Button(controls, text="■ Stop", command=self.stop_capture,
                                  bg=THEME["accent_red"], fg="#ffffff",
                                  font=("Segoe UI", 9, "bold"),
                                  relief=tk.FLAT, padx=15, pady=4, cursor="hand2",
                                  state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=3)

        self.clear_btn = tk.Button(controls, text="🗑 Clear", command=self.clear_capture,
                                   bg=THEME["bg_tertiary"], fg=THEME["text_primary"],
                                   font=("Segoe UI", 9),
                                   relief=tk.FLAT, padx=10, pady=4, cursor="hand2")
        self.clear_btn.pack(side=tk.LEFT, padx=3)

        # Export buttons (right side)
        self.export_json_btn = tk.Button(controls, text="📄 JSON", command=self.export_json,
                                         bg=THEME["bg_tertiary"], fg=THEME["text_primary"],
                                         font=("Segoe UI", 9),
                                         relief=tk.FLAT, padx=10, pady=4, cursor="hand2")
        self.export_json_btn.pack(side=tk.RIGHT, padx=3)

        self.export_csv_btn = tk.Button(controls, text="📊 CSV", command=self.export_csv,
                                        bg=THEME["bg_tertiary"], fg=THEME["text_primary"],
                                        font=("Segoe UI", 9),
                                        relief=tk.FLAT, padx=10, pady=4, cursor="hand2")
        self.export_csv_btn.pack(side=tk.RIGHT, padx=3)

    def _build_stats_bar(self):
        """Build the statistics cards bar."""
        stats_frame = tk.Frame(self.root, bg=THEME["bg_primary"])
        stats_frame.pack(fill=tk.X, padx=15, pady=(0, 8))

        # Stat cards data
        self.stat_labels = {}
        stat_cards = [
            ("total_packets", "📦 Packets", "0"),
            ("bytes_captured", "📊 Bytes", "0"),
            ("pps", "⚡ Pkts/sec", "0.0"),
            ("elapsed", "⏱ Duration", "0.0s"),
            ("tcp_count", "🔵 TCP", "0"),
            ("udp_count", "🟢 UDP", "0"),
            ("dns_count", "🟦 DNS", "0"),
            ("other_count", "🔴 Other", "0"),
        ]

        for key, label_text, default_val in stat_cards:
            card = tk.Frame(stats_frame, bg=THEME["bg_card"],
                            padx=12, pady=6,
                            highlightbackground=THEME["border"],
                            highlightthickness=1)
            card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=2)

            label = tk.Label(card, text=label_text, bg=THEME["bg_card"],
                             fg=THEME["text_secondary"], font=("Segoe UI", 8))
            label.pack(anchor=tk.W)

            value = tk.Label(card, text=default_val, bg=THEME["bg_card"],
                             fg=THEME["text_primary"], font=("Consolas", 13, "bold"))
            value.pack(anchor=tk.W)
            self.stat_labels[key] = value

    def _build_main_content(self):
        """Build the main content area with packet table and detail panel."""
        # Main paned window
        main_pane = tk.PanedWindow(self.root, orient=tk.VERTICAL,
                                   bg=THEME["bg_primary"],
                                   sashwidth=4, sashrelief=tk.FLAT)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 5))

        # ─── Packet Table ───
        table_frame = tk.Frame(main_pane, bg=THEME["bg_secondary"])

        # Treeview columns
        columns = ("no", "time", "source", "destination", "protocol",
                   "src_port", "dst_port", "length", "info")

        self.packet_tree = ttk.Treeview(table_frame, columns=columns,
                                        show="headings",
                                        style="Packet.Treeview",
                                        selectmode="browse")

        # Configure columns
        col_config = {
            "no": ("No.", 50),
            "time": ("Time", 100),
            "source": ("Source", 150),
            "destination": ("Destination", 150),
            "protocol": ("Protocol", 80),
            "src_port": ("Src Port", 70),
            "dst_port": ("Dst Port", 70),
            "length": ("Length", 70),
            "info": ("Info", 400),
        }

        for col, (heading, width) in col_config.items():
            self.packet_tree.heading(col, text=heading,
                                    command=lambda c=col: self._sort_column(c))
            self.packet_tree.column(col, width=width, minwidth=40)

        # Scrollbars
        y_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL,
                                 command=self.packet_tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL,
                                 command=self.packet_tree.xview)
        self.packet_tree.configure(yscrollcommand=y_scroll.set,
                                   xscrollcommand=x_scroll.set)

        # Pack table
        self.packet_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        y_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        x_scroll.pack(side=tk.BOTTOM, fill=tk.X)

        # Configure protocol color tags
        for proto, color in PROTOCOL_TAGS.items():
            self.packet_tree.tag_configure(proto, foreground=color)
        self.packet_tree.tag_configure("DEFAULT", foreground=THEME["text_primary"])

        # Bind selection event
        self.packet_tree.bind("<<TreeviewSelect>>", self._on_packet_select)

        main_pane.add(table_frame, minsize=200)

        # ─── Detail Panel ───
        detail_frame = tk.Frame(main_pane, bg=THEME["bg_card"],
                                highlightbackground=THEME["border"],
                                highlightthickness=1)

        detail_header = tk.Label(detail_frame, text="📋 Packet Details",
                                 bg=THEME["bg_card"], fg=THEME["accent_cyan"],
                                 font=("Segoe UI", 10, "bold"),
                                 anchor=tk.W, padx=10, pady=5)
        detail_header.pack(fill=tk.X)

        self.detail_text = tk.Text(detail_frame, bg=THEME["bg_card"],
                                   fg=THEME["text_primary"],
                                   font=("Consolas", 9),
                                   relief=tk.FLAT, padx=10, pady=5,
                                   wrap=tk.WORD, height=8,
                                   insertbackground=THEME["text_primary"],
                                   state=tk.DISABLED)
        self.detail_text.pack(fill=tk.BOTH, expand=True)

        # Configure detail text tags
        self.detail_text.tag_configure("header", foreground=THEME["accent_cyan"],
                                       font=("Consolas", 9, "bold"))
        self.detail_text.tag_configure("key", foreground=THEME["accent_yellow"])
        self.detail_text.tag_configure("value", foreground=THEME["text_primary"])

        main_pane.add(detail_frame, minsize=100)

    def _build_status_bar(self):
        """Build the status bar at the bottom."""
        status_frame = tk.Frame(self.root, bg=THEME["bg_tertiary"], pady=4)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM)

        self.status_label = tk.Label(status_frame, text="  ⏸ Ready to capture",
                                     bg=THEME["bg_tertiary"],
                                     fg=THEME["text_secondary"],
                                     font=("Segoe UI", 9),
                                     anchor=tk.W)
        self.status_label.pack(side=tk.LEFT, padx=10)

        self.status_right = tk.Label(status_frame,
                                     text="Rhombix Technologies | Cyber Security Task ",
                                     bg=THEME["bg_tertiary"],
                                     fg=THEME["text_dim"],
                                     font=("Segoe UI", 8),
                                     anchor=tk.E)
        self.status_right.pack(side=tk.RIGHT, padx=10)

    # ─── Actions ───

    def start_capture(self):
        """Start packet capture."""
        if self.is_capturing:
            return

        self.is_capturing = True
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.iface_combo.configure(state=tk.DISABLED)
        self.filter_entry.configure(state=tk.DISABLED)
        self.count_entry.configure(state=tk.DISABLED)

        # Get settings
        iface = self.iface_var.get()
        if iface == "Default":
            iface = None

        bpf_filter = self.filter_var.get().strip() or None

        try:
            count = int(self.count_var.get())
        except ValueError:
            count = 0

        self.status_label.configure(text="  🔴 Capturing...",
                                    fg=THEME["accent_green"])

        # Start capture
        self.sniffer.start_capture(
            interface=iface,
            packet_count=count,
            bpf_filter=bpf_filter,
            callback=self._on_packet_captured,
        )

    def stop_capture(self):
        """Stop packet capture."""
        self.sniffer.stop_capture()
        self.is_capturing = False

        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.iface_combo.configure(state="readonly")
        self.filter_entry.configure(state=tk.NORMAL)
        self.count_entry.configure(state=tk.NORMAL)

        self.status_label.configure(
            text=f"  ⏸ Capture stopped. {self.sniffer.packet_count} packets captured.",
            fg=THEME["text_secondary"])

    def clear_capture(self):
        """Clear all captured data."""
        self.sniffer.clear()
        self.packet_tree.delete(*self.packet_tree.get_children())
        self._reset_stats()
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.configure(state=tk.DISABLED)
        self.status_label.configure(text="  ⏸ Ready to capture",
                                    fg=THEME["text_secondary"])

    def export_csv(self):
        """Export packets to CSV."""
        if self.sniffer.packet_count == 0:
            messagebox.showwarning("Export", "No packets to export!")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            title="Export to CSV")

        if filepath:
            self.sniffer.export_to_csv(filepath)
            messagebox.showinfo("Export", f"Exported {self.sniffer.packet_count} packets to CSV!")

    def export_json(self):
        """Export packets to JSON."""
        if self.sniffer.packet_count == 0:
            messagebox.showwarning("Export", "No packets to export!")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            title="Export to JSON")

        if filepath:
            self.sniffer.export_to_json(filepath)
            messagebox.showinfo("Export", f"Exported {self.sniffer.packet_count} packets to JSON!")

    # ─── Callbacks & Updates ───

    def _on_packet_captured(self, pkt_data):
        """Thread-safe callback when a packet is captured."""
        self.packet_queue.append(pkt_data)

    def _schedule_updates(self):
        """Schedule periodic UI updates."""
        self._process_packet_queue()
        self._update_stats()
        self.root.after(self.update_interval, self._schedule_updates)

    def _process_packet_queue(self):
        """Process queued packets and add to table."""
        # Process up to 50 packets per update
        packets_to_process = self.packet_queue[:50]
        self.packet_queue = self.packet_queue[50:]

        for pkt in packets_to_process:
            tag = pkt.protocol if pkt.protocol in PROTOCOL_TAGS else "DEFAULT"
            self.packet_tree.insert("", tk.END, values=(
                pkt.packet_number,
                pkt.timestamp,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.protocol,
                pkt.src_port or "",
                pkt.dst_port or "",
                pkt.length,
                pkt.info[:80] if pkt.info else ""
            ), tags=(tag,))

        # Auto-scroll to bottom
        if packets_to_process:
            children = self.packet_tree.get_children()
            if children:
                self.packet_tree.see(children[-1])

    def _update_stats(self):
        """Update statistics display."""
        if not self.sniffer.start_time:
            return

        stats = self.sniffer.get_statistics()

        self.stat_labels["total_packets"].configure(
            text=f"{stats['total_packets']:,}")
        self.stat_labels["bytes_captured"].configure(
            text=self._format_bytes(stats['bytes_captured']))
        self.stat_labels["pps"].configure(
            text=f"{stats['packets_per_second']:.1f}")
        self.stat_labels["elapsed"].configure(
            text=f"{stats['elapsed_time']:.1f}s")

        proto = stats['protocol_distribution']
        self.stat_labels["tcp_count"].configure(
            text=str(proto.get("TCP", 0)))
        self.stat_labels["udp_count"].configure(
            text=str(proto.get("UDP", 0)))
        self.stat_labels["dns_count"].configure(
            text=str(proto.get("DNS", 0)))

        other = sum(v for k, v in proto.items()
                    if k not in ("TCP", "UDP", "DNS"))
        self.stat_labels["other_count"].configure(text=str(other))

    def _reset_stats(self):
        """Reset statistics display."""
        for key in self.stat_labels:
            self.stat_labels[key].configure(text="0")

    def _on_packet_select(self, event):
        """Show details of selected packet."""
        selection = self.packet_tree.selection()
        if not selection:
            return

        item = self.packet_tree.item(selection[0])
        values = item['values']
        if not values:
            return

        pkt_num = int(values[0]) - 1
        if pkt_num < 0 or pkt_num >= len(self.sniffer.packets):
            return

        pkt = self.sniffer.packets[pkt_num]

        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)

        # Build detail view
        self.detail_text.insert(tk.END, f"═══ Packet #{pkt.packet_number} ═══\n", "header")
        self.detail_text.insert(tk.END, f"\n")

        details = [
            ("Timestamp", pkt.timestamp),
            ("Protocol", pkt.protocol),
            ("Source IP", pkt.src_ip),
            ("Destination IP", pkt.dst_ip),
            ("Source Port", pkt.src_port or "N/A"),
            ("Dest Port", pkt.dst_port or "N/A"),
            ("Length", f"{pkt.length} bytes"),
            ("Source MAC", pkt.src_mac or "N/A"),
            ("Dest MAC", pkt.dst_mac or "N/A"),
            ("Flags", pkt.flags or "N/A"),
        ]

        for key, val in details:
            self.detail_text.insert(tk.END, f"  {key}: ", "key")
            self.detail_text.insert(tk.END, f"{val}\n", "value")

        if pkt.info:
            self.detail_text.insert(tk.END, f"\n  Info: ", "key")
            self.detail_text.insert(tk.END, f"{pkt.info}\n", "value")

        if pkt.payload:
            self.detail_text.insert(tk.END, f"\n═══ Payload Data ═══\n", "header")
            self.detail_text.insert(tk.END, f"  {pkt.payload}\n", "value")

        self.detail_text.configure(state=tk.DISABLED)

    def _sort_column(self, col):
        """Sort treeview by column."""
        items = [(self.packet_tree.set(k, col), k)
                 for k in self.packet_tree.get_children('')]
        try:
            items.sort(key=lambda t: int(t[0]))
        except ValueError:
            items.sort()

        for index, (val, k) in enumerate(items):
            self.packet_tree.move(k, '', index)

    @staticmethod
    def _format_bytes(num_bytes):
        """Format bytes to human-readable string."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if abs(num_bytes) < 1024.0:
                return f"{num_bytes:.1f} {unit}"
            num_bytes /= 1024.0
        return f"{num_bytes:.1f} TB"


def main():
    """Launch the GUI application."""
    root = tk.Tk()
    app = SnifferGUI(root)

    # Handle window close
    def on_close():
        if app.is_capturing:
            app.sniffer.stop_capture()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
