import subprocess
import threading
import json
from datetime import datetime


class IptablesManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._blocked_ips = []
        self._blocked_ports = []
        self._chain_name = "NETWORK_GUARDIAN"

    def _run_cmd(self, cmd):
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10
            )
            return result.returncode == 0, result.stdout.strip(), result.stderr.strip()
        except Exception as e:
            return False, "", str(e)

    def _ensure_chain(self):
        self._run_cmd(["iptables", "-N", self._chain_name])
        self._run_cmd(["iptables", "-F", self._chain_name])
        rules_check = self._run_cmd(["iptables", "-L", self._chain_name, "-n"])
        if self._chain_name not in (rules_check[1] + rules_check[2]):
            return False
        check = self._run_cmd(["iptables", "-C", "INPUT", "-j", self._chain_name])
        if not check[0]:
            self._run_cmd(["iptables", "-A", "INPUT", "-j", self._chain_name])
        return True

    def block_ip(self, ip, reason="Manual block"):
        with self._lock:
            if any(item["ip"] == ip for item in self._blocked_ips):
                return {"status": "already_blocked", "ip": ip}

            self._ensure_chain()
            ok, out, err = self._run_cmd(
                ["iptables", "-A", self._chain_name, "-s", ip, "-j", "DROP"]
            )
            if ok:
                self._blocked_ips.append({
                    "ip": ip,
                    "reason": reason,
                    "timestamp": datetime.utcnow().isoformat(),
                })
                self._save_persistence()
                return {"status": "blocked", "ip": ip, "reason": reason}
            return {"status": "error", "ip": ip, "error": err}

    def unblock_ip(self, ip):
        with self._lock:
            self._run_cmd(
                ["iptables", "-D", self._chain_name, "-s", ip, "-j", "DROP"]
            )
            self._blocked_ips = [item for item in self._blocked_ips if item["ip"] != ip]
            self._save_persistence()
            return {"status": "unblocked", "ip": ip}

    def block_port(self, port, protocol="tcp", reason="Manual block"):
        with self._lock:
            key = f"{port}/{protocol}"
            if any(f"{item['port']}/{item['protocol']}" == key for item in self._blocked_ports):
                return {"status": "already_blocked", "port": port, "protocol": protocol}

            self._ensure_chain()
            ok, out, err = self._run_cmd(
                ["iptables", "-A", self._chain_name, "-p", protocol,
                 "--dport", str(port), "-j", "DROP"]
            )
            if ok:
                self._blocked_ports.append({
                    "port": port,
                    "protocol": protocol,
                    "reason": reason,
                    "timestamp": datetime.utcnow().isoformat(),
                })
                self._save_persistence()
                return {"status": "blocked", "port": port, "protocol": protocol}
            return {"status": "error", "error": err}

    def unblock_port(self, port, protocol="tcp"):
        with self._lock:
            self._run_cmd(
                ["iptables", "-D", self._chain_name, "-p", protocol,
                 "--dport", str(port), "-j", "DROP"]
            )
            key = f"{port}/{protocol}"
            self._blocked_ports = [
                item for item in self._blocked_ports
                if f"{item['port']}/{item['protocol']}" != key
            ]
            self._save_persistence()
            return {"status": "unblocked", "port": port, "protocol": protocol}

    def get_stats(self):
        with self._lock:
            return {
                "blocked_ips": list(self._blocked_ips),
                "blocked_ports": list(self._blocked_ports),
                "chain_name": self._chain_name,
            }

    def _save_persistence(self):
        try:
            data = {
                "blocked_ips": self._blocked_ips,
                "blocked_ports": self._blocked_ports,
            }
            from config import BASE_DIR
            persistence_file = BASE_DIR / "config" / "firewall_state.json"
            with open(persistence_file, "w") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass

    def _load_persistence(self):
        try:
            from config import BASE_DIR
            persistence_file = BASE_DIR / "config" / "firewall_state.json"
            if persistence_file.exists():
                with open(persistence_file) as f:
                    data = json.load(f)
                for item in data.get("blocked_ips", []):
                    self.block_ip(item["ip"], item.get("reason", "Restored"))
                for item in data.get("blocked_ports", []):
                    self.block_port(item["port"], item.get("protocol", "tcp"),
                                   item.get("reason", "Restored"))
        except Exception:
            pass

    def cleanup(self):
        self._run_cmd(["iptables", "-F", self._chain_name])
        self._run_cmd(["iptables", "-D", "INPUT", "-j", self._chain_name])
        self._run_cmd(["iptables", "-X", self._chain_name])


iptables_manager = IptablesManager()
