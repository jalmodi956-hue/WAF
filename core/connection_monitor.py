import threading
import time
from datetime import datetime
from collections import defaultdict
from database.session import get_db_session
from database.models import Connection


class ConnectionMonitor:
    def __init__(self):
        self.running = False
        self._thread = None
        self._lock = threading.Lock()
        self._connections = {}
        self._callbacks = []

    def register_callback(self, callback):
        self._callbacks.append(callback)

    def process_packet(self, packet_data):
        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        src_port = packet_data.get("src_port")
        dst_port = packet_data.get("dst_port")
        protocol = packet_data.get("protocol")
        size = packet_data.get("size", 0)

        if not src_ip or not dst_ip:
            return

        conn_key = self._make_key(src_ip, dst_ip, src_port, dst_port, protocol)

        with self._lock:
            if conn_key in self._connections:
                conn = self._connections[conn_key]
                conn["packet_count"] += 1
                conn["bytes_transferred"] += size
                conn["last_seen"] = datetime.utcnow()
                if conn["state"] == "new":
                    conn["state"] = "active"
            else:
                conn = {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "state": "new",
                    "packet_count": 1,
                    "bytes_transferred": size,
                    "first_seen": datetime.utcnow(),
                    "last_seen": datetime.utcnow(),
                }
                self._connections[conn_key] = conn

                for callback in self._callbacks:
                    try:
                        callback(conn)
                    except Exception:
                        pass

    def _make_key(self, src_ip, dst_ip, src_port, dst_port, protocol):
        return f"{src_ip}:{src_port or 0}-{dst_ip}:{dst_port or 0}-{protocol}"

    def get_connections(self):
        with self._lock:
            return [
                {
                    "src_ip": c["src_ip"],
                    "dst_ip": c["dst_ip"],
                    "src_port": c["src_port"],
                    "dst_port": c["dst_port"],
                    "protocol": c["protocol"],
                    "state": c["state"],
                    "packet_count": c["packet_count"],
                    "bytes_transferred": c["bytes_transferred"],
                    "first_seen": c["first_seen"].isoformat(),
                    "last_seen": c["last_seen"].isoformat(),
                }
                for c in self._connections.values()
            ]

    def get_connection_count(self):
        with self._lock:
            return len(self._connections)

    def get_top_talkers(self, limit=10):
        with self._lock:
            sorted_conns = sorted(
                self._connections.values(),
                key=lambda c: c["bytes_transferred"],
                reverse=True,
            )[:limit]
            return [
                {
                    "ip": c["src_ip"],
                    "bytes": c["bytes_transferred"],
                    "packets": c["packet_count"],
                }
                for c in sorted_conns
            ]

    def start(self, interval=5):
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(
            target=self._run_loop, args=(interval,), daemon=True
        )
        self._thread.start()

    def _run_loop(self, interval):
        while self.running:
            try:
                self._cleanup_stale_connections()
                self._save_to_db()
            except Exception as e:
                print(f"[ERROR] Connection monitor loop: {e}")
            time.sleep(interval)

    def _cleanup_stale_connections(self, timeout=120):
        now = datetime.utcnow()
        stale_keys = []
        with self._lock:
            for key, conn in self._connections.items():
                elapsed = (now - conn["last_seen"]).total_seconds()
                if elapsed > timeout:
                    stale_keys.append(key)
            for key in stale_keys:
                self._connections[key]["state"] = "closed"
                del self._connections[key]

    def _save_to_db(self):
        with self._lock:
            active = [
                c for c in self._connections.values()
                if c["state"] in ("new", "active")
            ]
        try:
            with get_db_session() as db:
                for conn in active[:50]:
                    existing = db.query(Connection).filter(
                        Connection.src_ip == conn["src_ip"],
                        Connection.dst_ip == conn["dst_ip"],
                        Connection.src_port == conn["src_port"],
                        Connection.dst_port == conn["dst_port"],
                        Connection.state == "active",
                    ).first()
                    if existing:
                        existing.packet_count = conn["packet_count"]
                        existing.bytes_transferred = conn["bytes_transferred"]
                    else:
                        db.add(Connection(
                            src_ip=conn["src_ip"],
                            dst_ip=conn["dst_ip"],
                            src_port=conn["src_port"],
                            dst_port=conn["dst_port"],
                            protocol=conn["protocol"],
                            state=conn["state"],
                            packet_count=conn["packet_count"],
                            bytes_transferred=conn["bytes_transferred"],
                        ))
                db.commit()
        except Exception as e:
            print(f"[ERROR] Saving connections to DB: {e}")

    def stop(self):
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
