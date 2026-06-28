import subprocess
import threading
from datetime import datetime


class IPBlocker:
    def __init__(self):
        self._lock = threading.Lock()
        self._blocked = {}

    def block(self, ip, reason="Auto-block"):
        with self._lock:
            if ip in self._blocked:
                return {"status": "already_blocked", "ip": ip}

        try:
            result = subprocess.run(
                ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                with self._lock:
                    self._blocked[ip] = {
                        "reason": reason,
                        "timestamp": datetime.utcnow().isoformat(),
                    }
                return {"status": "blocked", "ip": ip, "reason": reason}
            return {"status": "error", "ip": ip, "error": result.stderr}
        except Exception as e:
            return {"status": "error", "ip": ip, "error": str(e)}

    def unblock(self, ip):
        try:
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True, timeout=5
            )
            with self._lock:
                self._blocked.pop(ip, None)
            return {"status": "unblocked", "ip": ip}
        except Exception as e:
            return {"status": "error", "ip": ip, "error": str(e)}

    def is_blocked(self, ip):
        with self._lock:
            return ip in self._blocked

    def get_blocked(self):
        with self._lock:
            return dict(self._blocked)


ip_blocker = IPBlocker()
