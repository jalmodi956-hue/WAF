import threading
import time
import subprocess
from datetime import datetime
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, conf


class PacketSniffer:
    def __init__(self, interface=None):
        self.interface = interface
        self.running = False
        self.packet_count = 0
        self._lock = threading.Lock()
        self._callbacks = []
        self._thread = None
        self._packet_buffer = []
        self._buffer_lock = threading.Lock()
        self._buffer_size = 200

    def _detect_interfaces(self):
        try:
            result = subprocess.run(
                ["ls", "/sys/class/net/"],
                capture_output=True, text=True, timeout=3
            )
            interfaces = result.stdout.strip().split()
            return interfaces
        except Exception:
            return ["eth0"]

    def register_callback(self, callback):
        self._callbacks.append(callback)

    def _process_packet(self, packet):
        self.packet_count += 1
        now = datetime.utcnow()

        src_ip = dst_ip = protocol = flags = payload_preview = None
        src_port = dst_port = None
        size = len(packet)

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flag_val = packet[TCP].flags
            flag_map = {0x01: "FIN", 0x02: "SYN", 0x04: "RST",
                        0x08: "ACK", 0x10: "PSH", 0x20: "URG"}
            flags_list = [flag_map[f] for f in flag_map if flag_val & f]
            flags = ",".join(flags_list) if flags_list else str(flag_val)

        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"

        if DNS in packet:
            protocol = "DNS"
            if packet[DNS].qr == 0:
                dst_port = 53
            else:
                src_port = 53

        if Raw in packet:
            try:
                payload_preview = str(packet[Raw].load[:100])
            except Exception:
                payload_preview = "<binary>"

        is_suspicious = False
        if src_ip and dst_ip:
            is_suspicious = self._basic_suspicion_check(packet, flags, dst_port)

        packet_data = {
            "timestamp": now,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol or "OTHER",
            "size": size,
            "flags": flags,
            "payload_preview": payload_preview,
            "is_suspicious": is_suspicious,
        }

        for callback in self._callbacks:
            try:
                callback(packet_data)
            except Exception:
                pass

        with self._buffer_lock:
            self._packet_buffer.append(packet_data)
            if len(self._packet_buffer) > self._buffer_size:
                self._packet_buffer.pop(0)

        return packet_data

    def _basic_suspicion_check(self, packet, flags, dst_port):
        if TCP in packet and flags:
            if "SYN" in flags and "ACK" not in flags:
                common_attack_ports = [23, 21, 22, 3389, 445, 135, 139]
                if dst_port in common_attack_ports:
                    return True
        return False

    def get_recent_packets(self, count=None):
        with self._buffer_lock:
            ip_packets = [p for p in self._packet_buffer if p.get("src_ip")]
            if count:
                return list(ip_packets[-count:])
            return list(ip_packets)

    def get_stats(self):
        return {
            "total_packets": self.packet_count,
            "running": self.running,
            "interface": self.interface or "all",
        }

    def start(self):
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        interfaces = self._detect_interfaces()
        filter_str = "ip or ip6"

        if self.interface:
            ifaces = [self.interface]
        else:
            ifaces = interfaces

        print(f"[SNIFFER] Capturing on: {', '.join(ifaces)}")

        def _sniff_iface(iface):
            try:
                sniff(
                    iface=iface,
                    filter=filter_str,
                    prn=self._process_packet,
                    store=False,
                    stop_filter=lambda _: not self.running,
                )
            except PermissionError:
                print(f"[ERROR] No permission to capture on {iface}")
            except Exception as e:
                print(f"[ERROR] Sniffer on {iface} failed: {e}")

        if len(ifaces) == 1:
            _sniff_iface(ifaces[0])
        else:
            threads = []
            for iface in ifaces:
                t = threading.Thread(target=_sniff_iface, args=(iface,), daemon=True)
                threads.append(t)
                t.start()
            for t in threads:
                t.join()

    def stop(self):
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
