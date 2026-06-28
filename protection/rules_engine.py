import json
import threading
from pathlib import Path
from datetime import datetime
from config import BASE_DIR


class RulesEngine:
    def __init__(self):
        self._lock = threading.Lock()
        self._rules = []
        self._rules_file = BASE_DIR / "config" / "rules.json"
        self._load_rules()

    def _load_rules(self):
        try:
            if self._rules_file.exists():
                with open(self._rules_file) as f:
                    data = json.load(f)
                self._rules = data.get("rules", [])
        except Exception:
            self._rules = []

    def _save_rules(self):
        try:
            with open(self._rules_file, "w") as f:
                json.dump({"rules": self._rules}, f, indent=2)
        except Exception:
            pass

    def get_rules(self):
        with self._lock:
            return list(self._rules)

    def add_rule(self, rule_data):
        with self._lock:
            max_id = max((r["id"] for r in self._rules), default=0)
            new_rule = {
                "id": max_id + 1,
                "name": rule_data.get("name", f"Rule {max_id + 1}"),
                "action": rule_data.get("action", "block"),
                "protocol": rule_data.get("protocol", "tcp"),
                "port": rule_data.get("port", 0),
                "enabled": rule_data.get("enabled", True),
                "description": rule_data.get("description", ""),
                "created_at": datetime.utcnow().isoformat(),
            }
            self._rules.append(new_rule)
            self._save_rules()
            self._apply_rule(new_rule)
            return {"status": "added", "rule": new_rule}

    def remove_rule(self, rule_id):
        with self._lock:
            rule = next((r for r in self._rules if r["id"] == rule_id), None)
            if not rule:
                return {"status": "not_found", "id": rule_id}
            self._remove_iptables_rule(rule)
            self._rules = [r for r in self._rules if r["id"] != rule_id]
            self._save_rules()
            return {"status": "removed", "id": rule_id}

    def toggle_rule(self, rule_id):
        with self._lock:
            rule = next((r for r in self._rules if r["id"] == rule_id), None)
            if not rule:
                return {"status": "not_found"}
            rule["enabled"] = not rule["enabled"]
            if rule["enabled"]:
                self._apply_rule(rule)
            else:
                self._remove_iptables_rule(rule)
            self._save_rules()
            return {"status": "toggled", "enabled": rule["enabled"]}

    def _apply_rule(self, rule):
        if not rule.get("enabled", True):
            return
        import subprocess
        protocol = rule.get("protocol", "tcp")
        port = rule.get("port", 0)
        action = rule.get("action", "block").upper()
        if action not in ("DROP", "REJECT", "ACCEPT"):
            action = "DROP"
        if protocol == "both":
            for proto in ["tcp", "udp"]:
                self._add_iptables(proto, port, action)
        else:
            self._add_iptables(protocol, port, action)

    def _add_iptables(self, protocol, port, action):
        import subprocess
        cmd = ["iptables", "-A", "INPUT", "-p", protocol]
        if port and port > 0:
            cmd.extend(["--dport", str(port)])
        cmd.extend(["-j", action])
        try:
            subprocess.run(cmd, capture_output=True, timeout=5)
        except Exception:
            pass

    def _remove_iptables_rule(self, rule):
        import subprocess
        protocol = rule.get("protocol", "tcp")
        port = rule.get("port", 0)
        action = rule.get("action", "block").upper()
        if action not in ("DROP", "REJECT", "ACCEPT"):
            action = "DROP"
        cmd = ["iptables", "-D", "INPUT", "-p", protocol]
        if port and port > 0:
            cmd.extend(["--dport", str(port)])
        cmd.extend(["-j", action])
        try:
            subprocess.run(cmd, capture_output=True, timeout=5)
        except Exception:
            pass

    def evaluate_packet(self, packet_data):
        with self._lock:
            rules = [r for r in self._rules if r.get("enabled", True)]

        for rule in rules:
            proto = rule.get("protocol", "tcp")
            port = rule.get("port", 0)
            action = rule.get("action", "block")

            if proto != "both" and packet_data.get("protocol", "").lower() != proto:
                continue
            if port and port > 0 and packet_data.get("dst_port") != port:
                continue
            if action == "block":
                return {"action": "block", "rule": rule}

        return {"action": "allow", "rule": None}


rules_engine = RulesEngine()
