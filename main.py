import sys
import os
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    parser = argparse.ArgumentParser(
        description="SentinelARP Professional - ARP Spoof & Poisoning Defense Suite"
    )
    parser.add_argument("--web", action="store_true", help="Launch Web GUI Dashboard (FastAPI + WebSockets)")
    parser.add_argument("--cli", action="store_true", help="Launch Rich Terminal CLI Dashboard")
    parser.add_argument("--simulate", action="store_true", help="Start background ARP traffic & attack simulation")
    parser.add_argument("--pcap", type=str, help="Analyze specified .pcap / .pcapng file and display report")
    parser.add_argument("--host", type=str, default="0.0.0.0", help="Host address for Web Server (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Port for Web Server (default: 8000)")

    args = parser.parse_args()

    if not (args.web or args.cli or args.pcap):
        args.web = True

    if args.pcap:
        from engine.pcap_analyzer import PCAPAnalyzer
        from rich.console import Console
        from rich.json import JSON
        console = Console()
        console.print(f"[bold cyan]Analyzing PCAP Capture File:[bold cyan] {args.pcap}")
        try:
            report = PCAPAnalyzer.analyze_file(args.pcap)
            console.print(report)
        except Exception as e:
            console.print(f"[bold red]Error analyzing PCAP:[bold red] {e}")
        return

    if args.cli:
        from engine.detector import ARPDetector
        from cli.main_cli import CLIDashboard
        detector = ARPDetector()
        dashboard = CLIDashboard(detector)
        if args.simulate:
            dashboard.simulator.start_background_simulation()
        dashboard.run()
        return

    if args.web:
        import uvicorn
        from api.server import app, simulator, sniffer

        print(f"===============================================================")
        print(f" 🛡️  SENTINEL-ARP PROFESSIONAL WEB DASHBOARD STARTING ")
        print(f" 🌐 Dashboard URL : http://localhost:{args.port}")
        print(f" 📡 API Status    : http://localhost:{args.port}/api/status")
        print(f"===============================================================")

        if args.simulate:
            simulator.start_background_simulation()

        sniffer.start()

        uvicorn.run(app, host=args.host, port=args.port, log_level="info")

if __name__ == "__main__":
    main()
