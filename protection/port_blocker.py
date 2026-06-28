import subprocess
import threading
from datetime import datetime


class PortBlocker:
    def __init__(self):
        self._lock = threading.Lock()
        self._blocked = {}

    def block(self, port, protocol="tcp", reason="Manual block"):
        key = f"{port}/{protocol}"
        with self._lock:
            if key in self._blocked:
                return {"status": "already_blocked", "port": port, "protocol": protocol}

        try:
            result = subprocess.run(
                ["iptables", "-I", "INPUT", "1", "-p", protocol,
                 "--dport", str(port), "-j", "DROP"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                with self._lock:
                    self._blocked[key] = {
                        "port": port,
                        "protocol": protocol,
                        "reason": reason,
                        "timestamp": datetime.utcnow().isoformat(),
                    }
                return {"status": "blocked", "port": port, "protocol": protocol}
            return {"status": "error", "error": result.stderr}
        except Exception as e:
            return {"status": "error", "error": str(e)}

    def unblock(self, port, protocol="tcp"):
        try:
            subprocess.run(
                ["iptables", "-D", "INPUT", "-p", protocol,
                 "--dport", str(port), "-j", "DROP"],
                capture_output=True, timeout=5
            )
            key = f"{port}/{protocol}"
            with self._lock:
                self._blocked.pop(key, None)
            return {"status": "unblocked", "port": port, "protocol": protocol}
        except Exception as e:
            return {"status": "error", "error": str(e)}

    def is_blocked(self, port, protocol="tcp"):
        key = f"{port}/{protocol}"
        with self._lock:
            return key in self._blocked

    def get_blocked(self):
        with self._lock:
            return [
                {"port": v["port"], "protocol": v["protocol"]}
                for v in self._blocked.values()
            ]


port_blocker = PortBlocker()
