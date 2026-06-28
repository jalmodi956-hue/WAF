import threading
import subprocess
from datetime import datetime
from detection.alert_engine import alert_engine
from config import KNOWN_DNS_SERVERS


class DNSMonitor:
    def __init__(self):
        self._lock = threading.Lock()
        self._known_dns = set(KNOWN_DNS_SERVERS)
        self._dns_queries = []
        self._max_queries = 100
        self._alert_cooldown = {}
        self._cooldown_seconds = 120

    def process_packet(self, packet_data):
        if packet_data.get("protocol") != "DNS":
            return

        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        dst_port = packet_data.get("dst_port")

        if dst_port == 53 and src_ip:
            dns_server = dst_ip
        elif src_port := packet_data.get("src_port") and src_port == 53:
            dns_server = src_ip
        else:
            return

        if not dns_server:
            return

        now = datetime.utcnow()
        query_data = {
            "timestamp": now,
            "src_ip": src_ip,
            "dns_server": dns_server,
        }

        with self._lock:
            self._dns_queries.append(query_data)
            if len(self._dns_queries) > self._max_queries:
                self._dns_queries.pop(0)

        if dns_server not in self._known_dns:
            if not self._is_cooled_down(dns_server):
                self._alert_cooldown[dns_server] = now
                alert_engine.create_alert(
                    severity="medium",
                    category="dns_anomaly",
                    title=f"Unknown DNS server: {dns_server}",
                    description=(
                        f"DNS query from {src_ip} sent to unknown DNS server "
                        f"{dns_server}. Known servers: {', '.join(sorted(self._known_dns))}"
                    ),
                    source_ip=src_ip,
                    dest_ip=dns_server,
                    threat_score=20,
                )

    def check_dns_server_change(self):
        try:
            result = subprocess.run(
                ["resolvectl", "status"], capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "DNS Server" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        server = parts[1].strip().split()[0]
                        if server and server not in self._known_dns:
                            if not self._is_cooled_down(f"system_{server}"):
                                self._alert_cooldown[f"system_{server}"] = datetime.utcnow()
                                alert_engine.create_alert(
                                    severity="low",
                                    category="dns_config",
                                    title=f"System DNS server changed to {server}",
                                    description=f"System DNS resolver is now using {server}",
                                    dest_ip=server,
                                    threat_score=10,
                                )
        except Exception:
            pass

    def _is_cooled_down(self, key):
        if key in self._alert_cooldown:
            elapsed = (datetime.utcnow() - self._alert_cooldown[key]).total_seconds()
            return elapsed < self._cooldown_seconds
        return False

    def get_recent_queries(self, limit=20):
        with self._lock:
            return list(self._dns_queries[-limit:])

    def get_stats(self):
        with self._lock:
            return {
                "total_queries": len(self._dns_queries),
                "known_dns_servers": list(self._known_dns),
            }


dns_monitor = DNSMonitor()
