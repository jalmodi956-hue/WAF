import threading
import time
from datetime import datetime
import psutil
from database.session import get_db_session
from database.queries import add_bandwidth_sample


class BandwidthMonitor:
    def __init__(self):
        self.running = False
        self._thread = None
        self._lock = threading.Lock()
        self._last_counters = None
        self._last_time = None
        self.current_stats = {
            "upload_speed": 0.0,
            "download_speed": 0.0,
            "bytes_sent": 0,
            "bytes_recv": 0,
            "packets_sent": 0,
            "packets_recv": 0,
        }
        self._history = []
        self._max_history = 300

    def _get_counters(self):
        counters = psutil.net_io_counters()
        return {
            "bytes_sent": counters.bytes_sent,
            "bytes_recv": counters.bytes_recv,
            "packets_sent": counters.packets_sent,
            "packets_recv": counters.packets_recv,
        }

    def _calculate_speed(self):
        now = time.time()
        current = self._get_counters()

        if self._last_counters and self._last_time:
            elapsed = now - self._last_time
            if elapsed > 0:
                bytes_sent_diff = current["bytes_sent"] - self._last_counters["bytes_sent"]
                bytes_recv_diff = current["bytes_recv"] - self._last_counters["bytes_recv"]

                upload_speed = bytes_sent_diff / elapsed
                download_speed = bytes_recv_diff / elapsed

                with self._lock:
                    self.current_stats = {
                        "upload_speed": upload_speed,
                        "download_speed": download_speed,
                        "bytes_sent": current["bytes_sent"],
                        "bytes_recv": current["bytes_recv"],
                        "packets_sent": current["packets_sent"],
                        "packets_recv": current["packets_recv"],
                    }

                    history_entry = {
                        "timestamp": datetime.utcnow().isoformat(),
                        "upload_speed": round(upload_speed, 2),
                        "download_speed": round(download_speed, 2),
                    }
                    self._history.append(history_entry)
                    if len(self._history) > self._max_history:
                        self._history.pop(0)

        self._last_counters = current
        self._last_time = now

    def get_current_stats(self):
        with self._lock:
            return dict(self.current_stats)

    def get_history(self, limit=None):
        with self._lock:
            if limit:
                return list(self._history[-limit:])
            return list(self._history)

    @staticmethod
    def format_speed(bytes_per_sec):
        if bytes_per_sec >= 1_000_000:
            return f"{bytes_per_sec / 1_000_000:.1f} MB/s"
        elif bytes_per_sec >= 1_000:
            return f"{bytes_per_sec / 1_000:.1f} KB/s"
        else:
            return f"{bytes_per_sec:.0f} B/s"

    def start(self, interval=1.0):
        if self.running:
            return
        self.running = True
        self._last_counters = self._get_counters()
        self._last_time = time.time()
        self._thread = threading.Thread(
            target=self._run_loop, args=(interval,), daemon=True
        )
        self._thread.start()

    def _run_loop(self, interval):
        while self.running:
            try:
                self._calculate_speed()
                self._save_to_db()
            except Exception as e:
                print(f"[ERROR] Bandwidth monitor: {e}")
            time.sleep(interval)

    def _save_to_db(self):
        with self._lock:
            stats = dict(self.current_stats)
        try:
            with get_db_session() as db:
                add_bandwidth_sample(
                    db,
                    bytes_sent=stats["bytes_sent"],
                    bytes_recv=stats["bytes_recv"],
                    packets_sent=stats["packets_sent"],
                    packets_recv=stats["packets_recv"],
                    upload_speed=stats["upload_speed"],
                    download_speed=stats["download_speed"],
                )
        except Exception as e:
            print(f"[ERROR] Saving bandwidth to DB: {e}")

    def stop(self):
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
