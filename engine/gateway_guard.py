import os
import subprocess
import re
from typing import Optional, Tuple

class GatewayGuard:
    def __init__(self, target_gateway_ip: Optional[str] = None, target_gateway_mac: Optional[str] = None):
        self.gateway_ip = target_gateway_ip
        self.gateway_mac = target_gateway_mac.lower() if target_gateway_mac else None
        self.is_locked = False
        self.interface = "eth0"

        if not self.gateway_ip or not self.gateway_mac:
            self._discover_gateway()

    def _discover_gateway(self):
        try:

            with open("/proc/net/route", "r") as f:
                for line in f:
                    fields = line.strip().split()
                    if len(fields) >= 3 and fields[1] == "00000000" and fields[7] == "00000000":
                        self.interface = fields[0]

                        gw_hex = fields[2]
                        ip_parts = [str(int(gw_hex[i:i+2], 16)) for i in range(6, -1, -2)]
                        self.gateway_ip = ".".join(ip_parts)
                        break
        except Exception:
            pass

        if not self.gateway_ip:
            self.gateway_ip = "192.168.1.1"

        try:
            with open("/proc/net/arp", "r") as f:
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 4 and parts[0] == self.gateway_ip:
                        self.gateway_mac = parts[3].lower()
                        break
        except Exception:
            pass

        if not self.gateway_mac or self.gateway_mac == "00:00:00:00:00:00":
            self.gateway_mac = "00:11:22:33:44:55"

    def set_gateway(self, ip: str, mac: str):
        self.gateway_ip = ip
        self.gateway_mac = mac.lower()

    def lock_gateway(self) -> bool:
        self.is_locked = True
        try:
            if os.geteuid() == 0 and self.gateway_ip and self.gateway_mac:
                subprocess.run(
                    ["arp", "-s", self.gateway_ip, self.gateway_mac],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                return True
        except Exception:
            pass
        return False

    def verify_arp_reply(self, src_ip: str, src_mac: str) -> Tuple[bool, Optional[str]]:
        if not self.gateway_ip or not self.gateway_mac:
            return False, None

        src_mac = src_mac.lower()
        if src_ip == self.gateway_ip:
            if src_mac != self.gateway_mac:
                msg = (
                    f"CRITICAL GATEWAY HIJACK! IP {src_ip} expected MAC {self.gateway_mac}, "
                    f"but received frame from MAC {src_mac}"
                )
                return True, msg
        return False, None
