import threading
import time
from typing import Optional, Callable
from engine.detector import ARPDetector

class ARPSniffer:
    def __init__(self, detector: ARPDetector, interface: Optional[str] = None):
        self.detector = detector
        self.interface = interface
        self.running = False
        self._thread: Optional[threading.Thread] = None

    def _packet_callback(self, pkt):
        try:
            from scapy.all import ARP
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                op = int(arp.op)
                src_ip = str(arp.psrc)
                src_mac = str(arp.hwsrc)
                dst_ip = str(arp.pdst)
                dst_mac = str(arp.hwdst)

                self.detector.process_packet(op, src_ip, src_mac, dst_ip, dst_mac)
        except Exception:
            pass

    def start(self):
        if self.running:
            return
        self.running = True

        def _sniff_loop():
            try:
                from scapy.all import sniff
                kwargs = {"filter": "arp", "prn": self._packet_callback, "store": False}
                if self.interface:
                    kwargs["iface"] = self.interface
                sniff(**kwargs)
            except Exception as e:

                print(f"[ARPSniffer] Note: Live socket sniffing ended ({e}). Use simulation or PCAP mode.")
                self.running = False

        self._thread = threading.Thread(target=_sniff_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
