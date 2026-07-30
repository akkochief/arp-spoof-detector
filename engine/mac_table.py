import time
from typing import Dict, List, Optional, Any
from utils.oui_db import lookup_mac_vendor

class HostEntry:
    def __init__(self, ip: str, mac: str, is_gateway: bool = False):
        self.ip = ip
        self.mac = mac.lower()
        self.vendor = lookup_mac_vendor(self.mac)
        self.first_seen = time.time()
        self.last_seen = time.time()
        self.packet_count = 1
        self.mac_history: List[Dict[str, Any]] = [
            {"mac": self.mac, "timestamp": self.first_seen, "vendor": self.vendor}
        ]
        self.is_gateway = is_gateway
        self.is_locked = False
        self.status = "NORMAL"

    def update_mac(self, new_mac: str) -> bool:
        new_mac = new_mac.lower()
        self.last_seen = time.time()
        self.packet_count += 1

        if self.mac != new_mac:
            old_mac = self.mac
            self.mac = new_mac
            self.vendor = lookup_mac_vendor(new_mac)
            self.mac_history.append({
                "mac": new_mac,
                "timestamp": self.last_seen,
                "vendor": self.vendor,
                "previous_mac": old_mac
            })
            return True
        return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "packet_count": self.packet_count,
            "is_gateway": self.is_gateway,
            "is_locked": self.is_locked,
            "status": self.status,
            "mac_history_count": len(self.mac_history)
        }

class MACTable:
    def __init__(self):
        self._entries: Dict[str, HostEntry] = {}
        self._mac_to_ips: Dict[str, set] = {}

    def get_host(self, ip: str) -> Optional[HostEntry]:
        return self._entries.get(ip)

    def register_or_update(self, ip: str, mac: str, is_gateway: bool = False) -> tuple[HostEntry, bool]:
        mac = mac.lower()
        mac_changed = False

        if ip in self._entries:
            entry = self._entries[ip]
            old_mac = entry.mac
            mac_changed = entry.update_mac(mac)
            if mac_changed:
                if old_mac in self._mac_to_ips and ip in self._mac_to_ips[old_mac]:
                    self._mac_to_ips[old_mac].remove(ip)
        else:
            entry = HostEntry(ip, mac, is_gateway=is_gateway)
            self._entries[ip] = entry

        if mac not in self._mac_to_ips:
            self._mac_to_ips[mac] = set()
        self._mac_to_ips[mac].add(ip)

        return entry, mac_changed

    def get_ips_for_mac(self, mac: str) -> List[str]:
        return list(self._mac_to_ips.get(mac.lower(), set()))

    def get_all_entries(self) -> List[Dict[str, Any]]:
        return [entry.to_dict() for entry in sorted(self._entries.values(), key=lambda x: x.ip)]

    def lock_host(self, ip: str, locked: bool = True):
        if ip in self._entries:
            self._entries[ip].is_locked = locked

    def clear(self):
        self._entries.clear()
        self._mac_to_ips.clear()
