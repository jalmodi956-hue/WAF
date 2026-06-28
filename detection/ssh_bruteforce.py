import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
from detection.alert_engine import alert_engine


class SSHBruteForceDetector:
    def __init__(self):
        self._lock = threading.Lock()
        self._ssh_attempts = defaultdict(list)
        self._blocked_ips = set()
        self._window = 60
        self._threshold = 5
        self._alert_cooldown = {}
        self._cooldown_seconds = 300

    def process_packet(self, packet_data):
        if packet_data.get("protocol") != "TCP":
            return

        dst_port = packet_data.get("dst_port")
        if dst_port != 22:
            return

        src_ip = packet_data.get("src_ip")
        flags = packet_data.get("flags", "")

        if not src_ip:
            return

        now = datetime.utcnow()

        if "SYN" in flags and "ACK" not in flags:
            with self._lock:
                self._ssh_attempts[src_ip].append(now)
                cutoff = now - timedelta(seconds=self._window)
                self._ssh_attempts[src_ip] = [
                    t for t in self._ssh_attempts[src_ip] if t > cutoff
                ]

                attempt_count = len(self._ssh_attempts[src_ip])

                if attempt_count >= self._threshold and src_ip not in self._blocked_ips:
                    if not self._is_cooled_down(src_ip):
                        self._blocked_ips.add(src_ip)
                        self._alert_cooldown[src_ip] = now
                        alert_engine.create_alert(
                            severity="high",
                            category="ssh_bruteforce",
                            title=f"SSH brute force attempt from {src_ip}",
                            description=(
                                f"Source {src_ip} attempted {attempt_count} SSH connections "
                                f"in {self._window}s (threshold: {self._threshold})."
                            ),
                            source_ip=src_ip,
                            dest_ip=packet_data.get("dst_ip"),
                            threat_score=35,
                        )
                        del self._ssh_attempts[src_ip]

        elif "RST" in flags or "FIN" in flags:
            with self._lock:
                if src_ip in self._ssh_attempts and self._ssh_attempts[src_ip]:
                    self._ssh_attempts[src_ip].pop(0)

    def _is_cooled_down(self, key):
        if key in self._alert_cooldown:
            elapsed = (datetime.utcnow() - self._alert_cooldown[key]).total_seconds()
            return elapsed < self._cooldown_seconds
        return False

    def get_stats(self):
        with self._lock:
            return {
                "tracked_ips": len(self._ssh_attempts),
                "blocked_ips": list(self._blocked_ips),
                "threshold": self._threshold,
                "window": self._window,
            }

    def reset(self):
        with self._lock:
            self._ssh_attempts.clear()
            self._blocked_ips.clear()


ssh_bruteforce_detector = SSHBruteForceDetector()
