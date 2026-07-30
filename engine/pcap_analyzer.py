import os
from typing import Dict, Any, List
from engine.detector import ARPDetector

class PCAPAnalyzer:
    def __init__(self, pcap_path: str):
        self.pcap_path = pcap_path

    def analyze(() -> Dict[str, Any]:
        pass

    @staticmethod
    def analyze_file(pcap_path: str) -> Dict[str, Any]:
        if not os.path.exists(pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

        try:
            from scapy.all import rdpcap, ARP, Ether
        except ImportError:
            raise RuntimeError("Scapy library is required for PCAP analysis")

        detector = ARPDetector()
        packets = rdpcap(pcap_path)

        arp_count = 0
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_layer = pkt[ARP]
                arp_count += 1
                op = int(arp_layer.op)
                src_ip = arp_layer.psrc
                src_mac = arp_layer.hwsrc
                dst_ip = arp_layer.pdst
                dst_mac = arp_layer.hwdst

                detector.process_packet(op, src_ip, src_mac, dst_ip, dst_mac)

        severity_counts = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0
        }
        for alert in detector.alerts:
            sev = alert.get("severity", "INFO")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "pcap_file": os.path.basename(pcap_path),
            "file_path": pcap_path,
            "total_frames": len(packets),
            "arp_frames": arp_count,
            "threats_found": len(detector.alerts),
            "severity_summary": severity_counts,
            "detected_hosts": detector.mac_table.get_all_entries(),
            "alerts": detector.alerts
        }
