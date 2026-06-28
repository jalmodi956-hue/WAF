import threading
import time
import socket
import subprocess
from datetime import datetime
from scapy.all import ARP, Ether, srp, conf
from database.session import get_db_session
from database.queries import add_device


class DeviceDiscovery:
    def __init__(self, interface=None):
        self.interface = interface
        self.running = False
        self._thread = None
        self._lock = threading.Lock()
        self._devices = {}
        self._gateway_ip = None
        self._gateway_mac = None
        self._callbacks = []

    def register_callback(self, callback):
        self._callbacks.append(callback)

    def _get_default_gateway(self):
        try:
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=5
            )
            parts = result.stdout.strip().split()
            if "via" in parts:
                idx = parts.index("via")
                return parts[idx + 1]
        except Exception:
            pass
        return None

    def _get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return None

    def _get_arp_table(self):
        arp_table = {}
        try:
            result = subprocess.run(
                ["arp", "-an"], capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "no entry" in line.lower():
                    continue
                parts = line.split()
                if len(parts) >= 4:
                    ip = parts[1].strip("()")
                    mac = parts[3]
                    if mac != "(incomplete)" and mac != "ff:ff:ff:ff:ff:ff":
                        arp_table[ip] = mac
        except Exception:
            pass
        return arp_table

    def scan_network(self, subnet=None):
        if not subnet:
            local_ip = self._get_local_ip()
            if not local_ip:
                return {}
            parts = local_ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

        devices = {}
        try:
            arp = ARP(pdst=subnet)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether / arp
            result = srp(packet, timeout=3, verbose=False, iface=self.interface)[0]

            for sent, received in result:
                ip = received.psrc
                mac = received.hwsrc
                devices[ip] = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": self._resolve_hostname(ip),
                    "vendor": self._get_vendor(mac),
                    "first_seen": datetime.utcnow(),
                    "last_seen": datetime.utcnow(),
                }
        except Exception as e:
            print(f"[ERROR] Network scan failed: {e}")

        arp_table = self._get_arp_table()
        for ip, mac in arp_table.items():
            if ip not in devices:
                devices[ip] = {
                    "ip": ip,
                    "mac": mac,
                    "hostname": self._resolve_hostname(ip),
                    "vendor": self._get_vendor(mac),
                    "first_seen": datetime.utcnow(),
                    "last_seen": datetime.utcnow(),
                }

        gateway = self._get_default_gateway()
        if gateway and gateway in devices:
            devices[gateway]["is_gateway"] = True
            self._gateway_ip = gateway
            self._gateway_mac = devices[gateway]["mac"]

        return devices

    def _resolve_hostname(self, ip):
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except (socket.herror, socket.gaierror, OSError):
            return None

    def _get_vendor(self, mac):
        if not mac:
            return None
        mac_prefix = mac.upper()[:8]
        known_vendors = {
            "00:50:56": "VMware",
            "00:0C:29": "VMware",
            "08:00:27": "VirtualBox",
            "52:54:00": "QEMU/KVM",
            "00:15:5D": "Hyper-V",
            "B8:27:EB": "Raspberry Pi",
            "DC:A6:32": "Raspberry Pi",
            "00:1A:2B": "Cisco",
            "00:1B:21": "Intel",
            "AC:DE:48": "Private",
        }
        for prefix, vendor in known_vendors.items():
            if mac_prefix.startswith(prefix):
                return vendor
        return None

    def get_devices(self):
        with self._lock:
            return dict(self._devices)

    def get_gateway(self):
        return self._gateway_ip, self._gateway_mac

    def start(self, interval=60):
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
                devices = self.scan_network()
                with self._lock:
                    for ip, info in devices.items():
                        if ip in self._devices:
                            self._devices[ip]["last_seen"] = datetime.utcnow()
                            self._devices[ip]["is_online"] = True
                        else:
                            self._devices[ip] = info
                            for callback in self._callbacks:
                                try:
                                    callback(info)
                                except Exception:
                                    pass
                self._save_devices_to_db()
            except Exception as e:
                print(f"[ERROR] Device discovery loop: {e}")
            time.sleep(interval)

    def _save_devices_to_db(self):
        with self._lock:
            devices_snapshot = dict(self._devices)
        try:
            with get_db_session() as db:
                for ip, info in devices_snapshot.items():
                    add_device(
                        db,
                        ip_address=ip,
                        mac_address=info.get("mac"),
                        hostname=info.get("hostname"),
                        vendor=info.get("vendor"),
                        is_gateway=info.get("is_gateway", False),
                    )
        except Exception as e:
            print(f"[ERROR] Saving devices to DB: {e}")

    def stop(self):
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
