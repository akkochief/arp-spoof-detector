import time
import uuid
from typing import Dict, List, Optional, Any, Callable
from engine.mac_table import MACTable
from engine.gateway_guard import GatewayGuard

class AlertSeverity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class DetectionVector:
    GATEWAY_POISONING = "GATEWAY_POISONING"
    MAC_FLIP_FLOP = "MAC_FLIP_FLOP"
    UNSOLICITED_REPLY = "UNSOLICITED_REPLY"
    DUPLICATE_MAC = "DUPLICATE_MAC"
    ARP_FLOOD = "ARP_FLOOD"
    BOGON_FRAME = "BOGON_FRAME"

class ARPDetector:
    def __init__(self, gateway_ip: Optional[str] = None, gateway_mac: Optional[str] = None):
        self.mac_table = MACTable()
        self.gateway_guard = GatewayGuard(gateway_ip, gateway_mac)

        if self.gateway_guard.gateway_ip and self.gateway_guard.gateway_mac:
            self.mac_table.register_or_update(
                self.gateway_guard.gateway_ip,
                self.gateway_guard.gateway_mac,
                is_gateway=True
            )

        self.alerts: List[Dict[str, Any]] = []
        self.pending_requests: Dict[str, float] = {}
        self.mac_rate_tracker: Dict[str, List[float]] = {}

        self.stats = {
            "total_packets": 0,
            "requests_count": 0,
            "replies_count": 0,
            "gratuitous_count": 0,
            "threats_detected": 0
        }

        self.alert_callbacks: List[Callable[[Dict[str, Any]], None]] = []

    def register_alert_callback(self, callback: Callable[[Dict[str, Any]], None]):
        self.alert_callbacks.append(callback)

    def _emit_alert(self, severity: str, vector: str, title: str, description: str,
                    attacker_ip: str, attacker_mac: str, victim_ip: str = "N/A", victim_mac: str = "N/A") -> Dict[str, Any]:
        alert = {
            "id": str(uuid.uuid4())[:8],
            "timestamp": time.time(),
            "time_formatted": time.strftime("%H:%M:%S", time.localtime()),
            "severity": severity,
            "vector": vector,
            "title": title,
            "description": description,
            "attacker_ip": attacker_ip,
            "attacker_mac": attacker_mac.lower(),
            "victim_ip": victim_ip,
            "victim_mac": victim_mac.lower()
        }
        self.alerts.append(alert)
        self.stats["threats_detected"] += 1

        for cb in self.alert_callbacks:
            try:
                cb(alert)
            except Exception:
                pass

        return alert

    def process_packet(self, op: int, src_ip: str, src_mac: str, dst_ip: str, dst_mac: str) -> List[Dict[str, Any]]:
        src_mac = src_mac.lower()
        dst_mac = dst_mac.lower()
        now = time.time()
        packet_alerts = []

        self.stats["total_packets"] += 1
        if op == 1:
            self.stats["requests_count"] += 1
        elif op == 2:
            self.stats["replies_count"] += 1

        if src_mac in ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"]:
            alert = self._emit_alert(
                AlertSeverity.HIGH,
                DetectionVector.BOGON_FRAME,
                "Invalid Source MAC Frame",
                f"Received ARP frame with reserved/bogon source MAC {src_mac}",
                src_ip, src_mac
            )
            packet_alerts.append(alert)

        is_gw_poisoned, msg = self.gateway_guard.verify_arp_reply(src_ip, src_mac)
        if is_gw_poisoned and msg:
            alert = self._emit_alert(
                AlertSeverity.CRITICAL,
                DetectionVector.GATEWAY_POISONING,
                "Default Gateway Poisoned!",
                msg,
                src_ip, src_mac,
                self.gateway_guard.gateway_ip or "Gateway",
                self.gateway_guard.gateway_mac or "Gateway-MAC"
            )
            packet_alerts.append(alert)

        entry, mac_changed = self.mac_table.register_or_update(src_ip, src_mac)
        if mac_changed and not entry.is_gateway:
            old_mac = entry.mac_history[-1].get("previous_mac", "unknown")
            alert = self._emit_alert(
                AlertSeverity.HIGH,
                DetectionVector.MAC_FLIP_FLOP,
                "MAC Address Shift (MITM Suspected)",
                f"IP address {src_ip} shifted from MAC {old_mac} to MAC {src_mac}",
                src_ip, src_mac,
                src_ip, old_mac
            )
            packet_alerts.append(alert)

        mapped_ips = self.mac_table.get_ips_for_mac(src_mac)
        if len(mapped_ips) >= 3:
            alert = self._emit_alert(
                AlertSeverity.MEDIUM,
                DetectionVector.DUPLICATE_MAC,
                "Single MAC Claiming Multiple IPs",
                f"MAC {src_mac} is currently bound to {len(mapped_ips)} distinct IPs: {', '.join(mapped_ips[:4])}",
                src_ip, src_mac
            )
            packet_alerts.append(alert)

        is_gratuitous = (src_ip == dst_ip) or (dst_mac in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"])
        if is_gratuitous:
            self.stats["gratuitous_count"] += 1

        req_key = f"{src_ip}->{dst_ip}"
        if op == 2:
            if is_gratuitous:
                alert = self._emit_alert(
                    AlertSeverity.HIGH,
                    DetectionVector.UNSOLICITED_REPLY,
                    "Gratuitous ARP Reply Detected",
                    f"Gratuitous ARP reply broadcasted by {src_ip} ({src_mac}) without target prompt",
                    src_ip, src_mac, dst_ip, dst_mac
                )
                packet_alerts.append(alert)
            else:

                reverse_key = f"{dst_ip}->{src_ip}"
                if reverse_key in self.pending_requests:
                    del self.pending_requests[reverse_key]
                else:
                    alert = self._emit_alert(
                        AlertSeverity.MEDIUM,
                        DetectionVector.UNSOLICITED_REPLY,
                        "Unsolicited ARP Reply",
                        f"Host {src_mac} sent ARP reply to {dst_ip} without prior ARP request",
                        src_ip, src_mac, dst_ip, dst_mac
                    )
                    packet_alerts.append(alert)
        elif op == 1:
            self.pending_requests[req_key] = now

        cutoff = now - 10.0
        self.pending_requests = {k: v for k, v in self.pending_requests.items() if v > cutoff}

        if src_mac not in self.mac_rate_tracker:
            self.mac_rate_tracker[src_mac] = []
        self.mac_rate_tracker[src_mac].append(now)

        self.mac_rate_tracker[src_mac] = [t for t in self.mac_rate_tracker[src_mac] if t > now - 1.0]

        if len(self.mac_rate_tracker[src_mac]) > 20:
            alert = self._emit_alert(
                AlertSeverity.LOW,
                DetectionVector.ARP_FLOOD,
                "ARP Rate Burst Anomaly",
                f"High volume of ARP frames ({len(self.mac_rate_tracker[src_mac])} pkt/s) from MAC {src_mac}",
                src_ip, src_mac
            )
            packet_alerts.append(alert)

        return packet_alerts
