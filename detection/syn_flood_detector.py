import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
from detection.alert_engine import alert_engine
from config import SYN_FLOOD_THRESHOLD, SYN_FLOOD_WINDOW


class SYNFloodDetector:
    def __init__(self):
        self._lock = threading.Lock()
        self._syn_counter = defaultdict(list)
        self._blocked_ips = set()
        self._window = SYN_FLOOD_WINDOW
        self._threshold = SYN_FLOOD_THRESHOLD

    def process_packet(self, packet_data):
        if packet_data.get("protocol") != "TCP":
            return

        flags = packet_data.get("flags", "")
        if "SYN" not in flags or "ACK" in flags:
            return

        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        if not src_ip or not dst_ip:
            return

        now = datetime.utcnow()
        with self._lock:
            self._syn_counter[src_ip].append(now)
            cutoff = now - timedelta(seconds=self._window)
            self._syn_counter[src_ip] = [
                t for t in self._syn_counter[src_ip] if t > cutoff
            ]

            syn_count = len(self._syn_counter[src_ip])

            if syn_count >= self._threshold and src_ip not in self._blocked_ips:
                self._blocked_ips.add(src_ip)
                alert_engine.create_alert(
                    severity="critical",
                    category="syn_flood",
                    title=f"SYN flood attack from {src_ip}",
                    description=(
                        f"Source {src_ip} sent {syn_count} SYN packets "
                        f"to {dst_ip} in {self._window}s (threshold: {self._threshold})."
                    ),
                    source_ip=src_ip,
                    dest_ip=dst_ip,
                    threat_score=50,
                )
                del self._syn_counter[src_ip]

    def get_stats(self):
        with self._lock:
            return {
                "tracked_ips": len(self._syn_counter),
                "blocked_ips": list(self._blocked_ips),
                "threshold": self._threshold,
                "window": self._window,
            }

    def reset(self):
        with self._lock:
            self._syn_counter.clear()
            self._blocked_ips.clear()


syn_flood_detector = SYNFloodDetector()
