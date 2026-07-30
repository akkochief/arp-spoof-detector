import time
import sys
from typing import Optional
from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich.align import Align

from engine.detector import ARPDetector
from simulator.arp_simulator import ARPSimulator

class CLIDashboard:
    def __init__(self, detector: ARPDetector):
        self.detector = detector
        self.console = Console()
        self.simulator = ARPSimulator(self.detector)

    def _generate_header_panel(self) -> Panel:
        stats = self.detector.stats
        gw = self.detector.gateway_guard

        status_color = "bold red" if stats["threats_detected"] > 0 else "bold green"
        status_text = "⚠️ ATTACK DETECTED" if stats["threats_detected"] > 0 else "🛡️ NETWORK PROTECTED"

        header_text = Text()
        header_text.append("   SENTINEL-ARP PROFESSIONAL EDITION v1.0   \n", style="bold cyan")
        header_text.append(f"Status: [{status_color}]{status_text}[/{status_color}]  |  ", style="bold white")
        header_text.append(f"Gateway: {gw.gateway_ip} ({gw.gateway_mac})  |  ", style="dim white")
        header_text.append(f"Total Packets: {stats['total_packets']}  |  ", style="bright_blue")
        header_text.append(f"Threats: {stats['threats_detected']}", style="bold red")

        return Panel(header_text, style="cyan", border_style="bright_blue")

    def _generate_alerts_table(self) -> Table:
        table = Table(title="🚨 Real-Time Security Alert Stream", expand=True, border_style="dim white")
        table.add_column("Time", style="dim", width=10)
        table.add_column("Severity", width=10)
        table.add_column("Vector", width=18, style="cyan")
        table.add_column("Title", width=25, style="bold white")
        table.add_column("Attacker IP / MAC", style="yellow")
        table.add_column("Description", style="dim white")

        recent_alerts = self.detector.alerts[-6:]
        if not recent_alerts:
            table.add_row("-", "INFO", "SYSTEM", "No threats detected", "-", "Monitoring ARP frames...")
            return table

        sev_colors = {
            "CRITICAL": "bold white on red",
            "HIGH": "bold red",
            "MEDIUM": "bold yellow",
            "LOW": "cyan",
            "INFO": "green"
        }

        for a in reversed(recent_alerts):
            sev_style = sev_colors.get(a["severity"], "white")
            table.add_row(
                a["time_formatted"],
                f"[{sev_style}]{a['severity']}[/{sev_style}]",
                a["vector"],
                a["title"],
                f"{a['attacker_ip']}\n{a['attacker_mac']}",
                a["description"]
            )

        return table

    def _generate_devices_table(self) -> Table:
        table = Table(title="🖥️ Monitored IP-MAC Network Devices", expand=True, border_style="dim white")
        table.add_column("IP Address", style="bold green", width=16)
        table.add_column("MAC Address", style="bright_yellow", width=18)
        table.add_column("Manufacturer OUI", style="white", width=22)
        table.add_column("Role", style="cyan", width=12)
        table.add_column("Packets", style="bright_blue", width=10)
        table.add_column("Status", width=12)

        hosts = self.detector.mac_table.get_all_entries()
        for h in hosts:
            role = "GATEWAY" if h["is_gateway"] else "HOST"
            status_style = "bold red" if h["status"] == "ATTACKER" else "green"
            table.add_row(
                h["ip"],
                h["mac"],
                h["vendor"],
                role,
                str(h["packet_count"]),
                f"[{status_style}]{h['status']}[/{status_style}]"
            )

        return table

    def run(self):
        self.simulator.populate_baseline()
        self.console.clear()

        layout = Layout()
        layout.split(
            Layout(name="header", size=4),
            Layout(name="alerts", size=10),
            Layout(name="devices", size=10),
            Layout(name="footer", size=3)
        )

        footer_text = Text(
            "Controls: Press Ctrl+C to Exit  |  [S] Run Attack Simulation  |  [G] Poison Gateway Test",
            style="dim white"
        )
        layout["footer"].update(Panel(footer_text, border_style="dim blue"))

        try:
            with Live(layout, refresh_per_second=2, console=self.console):
                while True:
                    layout["header"].update(self._generate_header_panel())
                    layout["alerts"].update(Panel(self._generate_alerts_table(), border_style="red"))
                    layout["devices"].update(Panel(self._generate_devices_table(), border_style="green"))
                    time.sleep(0.5)
        except KeyboardInterrupt:
            self.console.print("\n[bold green]SentinelARP CLI Exited Cleanly.[/bold green]")
