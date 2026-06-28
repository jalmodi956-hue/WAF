import threading
import time
from datetime import datetime
from collections import defaultdict
from database.session import get_db_session
from database.queries import add_alert


class AlertEngine:
    def __init__(self):
        self._lock = threading.Lock()
        self._alert_callbacks = []
        self._alert_history = []
        self._max_history = 200

        self.SEVERITY_SCORES = {
            "critical": 50,
            "high": 35,
            "medium": 20,
            "low": 10,
        }

        self._threat_score = 0
        self._threat_score_max = 100
        self._score_decay_rate = 2
        self._last_decay = time.time()

    def register_callback(self, callback):
        self._alert_callbacks.append(callback)

    def create_alert(self, severity, category, title, description=None,
                     source_ip=None, dest_ip=None, threat_score=None):
        if threat_score is None:
            threat_score = self.SEVERITY_SCORES.get(severity, 10)

        alert_data = {
            "timestamp": datetime.utcnow(),
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "threat_score": threat_score,
        }

        with self._lock:
            self._threat_score = min(
                self._threat_score + threat_score, self._threat_score_max
            )
            self._alert_history.append(alert_data)
            if len(self._alert_history) > self._max_history:
                self._alert_history.pop(0)

        self._save_to_db(alert_data)

        for callback in self._alert_callbacks:
            try:
                callback(alert_data)
            except Exception:
                pass

        return alert_data

    def get_threat_score(self):
        self._decay_score()
        with self._lock:
            return self._threat_score

    def _decay_score(self):
        now = time.time()
        elapsed = now - self._last_decay
        decay = int(elapsed * self._score_decay_rate)
        if decay > 0:
            with self._lock:
                self._threat_score = max(0, self._threat_score - decay)
            self._last_decay = now

    def get_recent_alerts(self, limit=50):
        with self._lock:
            return list(self._alert_history[-limit:])

    def get_alert_stats(self):
        with self._lock:
            alerts = list(self._alert_history)
        total = len(alerts)
        critical = sum(1 for a in alerts if a["severity"] == "critical")
        high = sum(1 for a in alerts if a["severity"] == "high")
        medium = sum(1 for a in alerts if a["severity"] == "medium")
        low = sum(1 for a in alerts if a["severity"] == "low")
        return {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "threat_score": self.get_threat_score(),
        }

    def _save_to_db(self, alert_data):
        try:
            with get_db_session() as db:
                add_alert(
                    db,
                    severity=alert_data["severity"],
                    category=alert_data["category"],
                    title=alert_data["title"],
                    description=alert_data.get("description"),
                    source_ip=alert_data.get("source_ip"),
                    dest_ip=alert_data.get("dest_ip"),
                    threat_score=alert_data["threat_score"],
                )
        except Exception as e:
            print(f"[ERROR] Saving alert to DB: {e}")


alert_engine = AlertEngine()
