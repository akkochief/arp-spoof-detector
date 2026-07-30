import time
import random
import threading
from typing import Optional
from engine.detector import ARPDetector

class ARPSimulator:
    def __init__(self, detector: ARPDetector):
        self.detector = detector
        self.running = False
        self._thread: Optional[threading.Thread] = None

        self.gateway_ip = self.detector.gateway_guard.gateway_ip or "192.168.1.1"
        self.gateway_mac = self.detector.gateway_guard.gateway_mac or "00:11:22:33:44:55"

        self.hosts = [
            {"ip": "192.168.1.10", "mac": "70:85:c2:a1:b2:c3"},
            {"ip": "192.168.1.15", "mac": "00:19:e0:11:22:33"},
            {"ip": "192.168.1.20", "mac": "b8:27:eb:aa:bb:cc"},
            {"ip": "192.168.1.50", "mac": "00:13:02:44:55:66"},
        ]
        self.attacker_mac = "08:00:27:99:88:77"
        self.attacker_ip = "192.168.1.105"

    def populate_baseline(self):
        self.detector.process_packet(2, self.gateway_ip, self.gateway_mac, "192.168.1.10", "70:85:c2:a1:b2:c3")
        for h in self.hosts:
            self.detector.process_packet(2, h["ip"], h["mac"], self.gateway_ip, self.gateway_mac)

    def trigger_gateway_poisoning(self):
        victim = self.hosts[0]

        self.detector.process_packet(
            op=2,
            src_ip=self.gateway_ip,
            src_mac=self.attacker_mac,
            dst_ip=victim["ip"],
            dst_mac=victim["mac"]
        )

    def trigger_mitm_flip_flop(self):
        victim_ip = "192.168.1.10"

        self.detector.process_packet(op=2, src_ip=victim_ip, src_mac=self.attacker_mac, dst_ip=self.gateway_ip, dst_mac=self.gateway_mac)
        time.sleep(0.1)

        self.detector.process_packet(op=2, src_ip=victim_ip, src_mac="70:85:c2:a1:b2:c3", dst_ip=self.gateway_ip, dst_mac=self.gateway_mac)

    def trigger_gratuitous_flood(self):
        for _ in range(5):
            self.detector.process_packet(
                op=2,
                src_ip="192.168.1.10",
                src_mac=self.attacker_mac,
                dst_ip="192.168.1.10",
                dst_mac="ff:ff:ff:ff:ff:ff"
            )

    def trigger_arp_sweep(self):
        for i in range(1, 30):
            target_ip = f"192.168.1.{i}"
            self.detector.process_packet(
                op=1,
                src_ip=self.attacker_ip,
                src_mac=self.attacker_mac,
                dst_ip=target_ip,
                dst_mac="00:00:00:00:00:00"
            )

    def start_background_simulation(self, interval_sec: float = 2.5):
        if self.running:
            return
        self.running = True
        self.populate_baseline()

        def _loop():
            step = 0
            while self.running:
                step += 1

                h = random.choice(self.hosts)
                self.detector.process_packet(1, h["ip"], h["mac"], self.gateway_ip, self.gateway_mac)
                self.detector.process_packet(2, self.gateway_ip, self.gateway_mac, h["ip"], h["mac"])

                if step % 5 == 0:
                    self.trigger_gateway_poisoning()
                elif step % 8 == 0:
                    self.trigger_gratuitous_flood()
                elif step % 12 == 0:
                    self.trigger_mitm_flip_flop()

                time.sleep(interval_sec)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
