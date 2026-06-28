import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
from detection.alert_engine import alert_engine
from config import PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW


class PortScanDetector:
    def __init__(self):
        self._lock = threading.Lock()
        self._syn_tracker = defaultdict(list)
        self._blocked_ips = set()
        self._window = PORT_SCAN_WINDOW
        self._threshold = PORT_SCAN_THRESHOLD

    def process_packet(self, packet_data):
        if packet_data.get("protocol") != "TCP":
            return

        flags = packet_data.get("flags", "")
        if "SYN" not in flags or "ACK" in flags:
            return

        src_ip = packet_data.get("src_ip")
        dst_port = packet_data.get("dst_port")
        if not src_ip or not dst_port:
            return

        now = datetime.utcnow()
        with self._lock:
            self._syn_tracker[src_ip].append((now, dst_port))
            cutoff = now - timedelta(seconds=self._window)
            self._syn_tracker[src_ip] = [
                (t, p) for t, p in self._syn_tracker[src_ip] if t > cutoff
            ]

            unique_ports = set(p for _, p in self._syn_tracker[src_ip])

            if len(unique_ports) >= self._threshold and src_ip not in self._blocked_ips:
                self._blocked_ips.add(src_ip)
                port_list = ", ".join(str(p) for p in sorted(unique_ports)[:10])
                alert_engine.create_alert(
                    severity="high",
                    category="port_scan",
                    title=f"Port scan detected from {src_ip}",
                    description=(
                        f"Source IP {src_ip} sent SYN packets to "
                        f"{len(unique_ports)} different ports in {self._window}s. "
                        f"Ports: {port_list}{'...' if len(unique_ports) > 10 else ''}"
                    ),
                    source_ip=src_ip,
                    threat_score=30,
                )
                del self._syn_tracker[src_ip]

    def get_stats(self):
        with self._lock:
            return {
                "tracked_ips": len(self._syn_tracker),
                "blocked_ips": list(self._blocked_ips),
            }

    def reset(self):
        with self._lock:
            self._syn_tracker.clear()
            self._blocked_ips.clear()


port_scan_detector = PortScanDetector()
