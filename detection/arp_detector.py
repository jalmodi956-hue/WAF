import threading
import subprocess
from datetime import datetime
from detection.alert_engine import alert_engine


class ARPDetector:
    def __init__(self):
        self._lock = threading.Lock()
        self._gateway_ip = None
        self._gateway_mac = None
        self._arp_table = {}
        self._alert_cooldown = {}
        self._cooldown_seconds = 60

    def set_gateway(self, ip, mac):
        with self._lock:
            self._gateway_ip = ip
            self._gateway_mac = mac

    def process_packet(self, packet_data):
        pass

    def check_arp_spoofing(self):
        current_arp = self._get_arp_table()

        with self._lock:
            if not self._gateway_ip or not self._gateway_mac:
                self._arp_table = current_arp
                return

            for ip, mac in current_arp.items():
                if ip == self._gateway_ip and mac != self._gateway_mac:
                    if not self._is_cooled_down(ip):
                        self._alert_cooldown[ip] = datetime.utcnow()
                        alert_engine.create_alert(
                            severity="critical",
                            category="arp_spoof",
                            title=f"ARP spoofing detected — gateway MAC changed",
                            description=(
                                f"Gateway {self._gateway_ip} MAC changed from "
                                f"{self._gateway_mac} to {mac}. "
                                f"This may indicate an ARP spoofing attack."
                            ),
                            source_ip=ip,
                            threat_score=45,
                        )

            for ip, mac in current_arp.items():
                if ip in self._arp_table and self._arp_table[ip] != mac:
                    if ip != self._gateway_ip and not self._is_cooled_down(ip):
                        self._alert_cooldown[ip] = datetime.utcnow()
                        alert_engine.create_alert(
                            severity="medium",
                            category="arp_anomaly",
                            title=f"ARP table change for {ip}",
                            description=f"MAC for {ip} changed from {self._arp_table[ip]} to {mac}",
                            source_ip=ip,
                            threat_score=15,
                        )

            duplicates = self._find_duplicate_macs(current_arp)
            for mac, ips in duplicates.items():
                if not self._is_cooled_down(f"dup_{mac}"):
                    self._alert_cooldown[f"dup_{mac}"] = datetime.utcnow()
                    alert_engine.create_alert(
                        severity="high",
                        category="arp_spoof",
                        title=f"Duplicate MAC address detected",
                        description=f"MAC {mac} is associated with multiple IPs: {', '.join(ips)}",
                        threat_score=35,
                    )

            self._arp_table = current_arp

    def _get_arp_table(self):
        arp_table = {}
        try:
            result = subprocess.run(
                ["arp", "-an"], capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "no entry" in line.lower():
                    continue
                parts = line.split()
                if len(parts) >= 4:
                    ip = parts[1].strip("()")
                    mac = parts[3]
                    if mac not in ("(incomplete)", "ff:ff:ff:ff:ff:ff"):
                        arp_table[ip] = mac
        except Exception:
            pass
        return arp_table

    def _find_duplicate_macs(self, arp_table):
        mac_to_ips = defaultdict(list)
        for ip, mac in arp_table.items():
            mac_to_ips[mac].append(ip)
        return {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}

    def _is_cooled_down(self, key):
        if key in self._alert_cooldown:
            elapsed = (datetime.utcnow() - self._alert_cooldown[key]).total_seconds()
            return elapsed < self._cooldown_seconds
        return False

    def get_stats(self):
        with self._lock:
            return {
                "gateway_ip": self._gateway_ip,
                "gateway_mac": self._gateway_mac,
                "tracked_entries": len(self._arp_table),
            }


arp_detector = ARPDetector()
