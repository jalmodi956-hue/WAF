import sys
import os
import signal
import asyncio
import threading
import time
import uvicorn
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import FASTAPI_HOST, FASTAPI_PORT, SNIFF_INTERFACE
from database.session import init_db
from core.packet_sniffer import PacketSniffer
from core.device_discovery import DeviceDiscovery
from core.connection_monitor import ConnectionMonitor
from core.bandwidth_monitor import BandwidthMonitor
from detection.alert_engine import alert_engine
from detection.portscan_detector import port_scan_detector
from detection.arp_detector import arp_detector
from detection.syn_flood_detector import syn_flood_detector
from detection.dns_monitor import dns_monitor
from detection.ssh_bruteforce import ssh_bruteforce_detector
from protection.iptables_manager import iptables_manager
from protection.rules_engine import rules_engine
from protection.ip_blocker import ip_blocker
from protection.port_blocker import port_blocker
from dashboard.app import app, set_engine_refs, broadcast_alert_sync


class NetworkGuardian:
    def __init__(self, interface=None):
        self.interface = interface
        self.sniffer = PacketSniffer(interface=interface)
        self.device_discovery = DeviceDiscovery(interface=interface)
        self.connection_monitor = ConnectionMonitor()
        self.bandwidth_monitor = BandwidthMonitor()
        self._running = False
        self._arp_thread = None
        self._auto_block_thread = None

    def _detection_pipeline(self, packet_data):
        self.connection_monitor.process_packet(packet_data)

        port_scan_detector.process_packet(packet_data)
        syn_flood_detector.process_packet(packet_data)
        dns_monitor.process_packet(packet_data)
        ssh_bruteforce_detector.process_packet(packet_data)

        rule_result = rules_engine.evaluate_packet(packet_data)

        src_ip = packet_data.get("src_ip")
        if src_ip and port_scan_detector._blocked_ips:
            if src_ip in port_scan_detector._blocked_ips:
                iptables_manager.block_ip(src_ip, "Auto-blocked: Port scan detected")

        if src_ip and syn_flood_detector._blocked_ips:
            if src_ip in syn_flood_detector._blocked_ips:
                iptables_manager.block_ip(src_ip, "Auto-blocked: SYN flood detected")

        if src_ip and ssh_bruteforce_detector._blocked_ips:
            if src_ip in ssh_bruteforce_detector._blocked_ips:
                iptables_manager.block_ip(src_ip, "Auto-blocked: SSH brute force detected")

    def _alert_callback(self, alert_data):
        try:
            broadcast_alert_sync(alert_data)
        except Exception:
            pass

    def _arp_check_loop(self):
        while self._running:
            try:
                gw_ip, gw_mac = self.device_discovery.get_gateway()
                if gw_ip and gw_mac:
                    arp_detector.set_gateway(gw_ip, gw_mac)
                arp_detector.check_arp_spoofing()
                dns_monitor.check_dns_server_change()
            except Exception as e:
                print(f"[ERROR] ARP/DNS check loop: {e}")
            time.sleep(10)

    def _auto_block_loop(self):
        while self._running:
            try:
                for ip in port_scan_detector._blocked_ips:
                    if not iptables_manager._blocked_ips or \
                       not any(b["ip"] == ip for b in iptables_manager._blocked_ips):
                        iptables_manager.block_ip(ip, "Auto-blocked: Port scan")

                for ip in syn_flood_detector._blocked_ips:
                    if not iptables_manager._blocked_ips or \
                       not any(b["ip"] == ip for b in iptables_manager._blocked_ips):
                        iptables_manager.block_ip(ip, "Auto-blocked: SYN flood")

                for ip in ssh_bruteforce_detector._blocked_ips:
                    if not iptables_manager._blocked_ips or \
                       not any(b["ip"] == ip for b in iptables_manager._blocked_ips):
                        iptables_manager.block_ip(ip, "Auto-blocked: SSH brute force")
            except Exception as e:
                print(f"[ERROR] Auto-block loop: {e}")
            time.sleep(5)

    def start(self):
        print("=" * 60)
        print("  Network Guardian v2.0 — Full Protection")
        print("=" * 60)

        print("[1/9] Initializing database...")
        init_db()

        print("[2/9] Starting alert engine...")
        alert_engine.register_callback(self._alert_callback)

        print("[3/9] Starting packet sniffer with detection pipeline...")
        self.sniffer.register_callback(self._detection_pipeline)
        self.sniffer.start()

        print("[4/9] Starting device discovery...")
        self.device_discovery.start(interval=60)
        devices = self.device_discovery.scan_network()
        print(f"       Found {len(devices)} devices on network")

        gw_ip, gw_mac = self.device_discovery.get_gateway()
        if gw_ip:
            arp_detector.set_gateway(gw_ip, gw_mac)
            print(f"       Gateway: {gw_ip} ({gw_mac})")

        print("[5/9] Starting connection monitor...")
        self.connection_monitor.start(interval=5)

        print("[6/9] Starting bandwidth monitor...")
        self.bandwidth_monitor.start(interval=1.0)

        print("[7/9] Starting ARP/DNS check loop...")
        self._arp_thread = threading.Thread(target=self._arp_check_loop, daemon=True)
        self._arp_thread.start()

        print("[8/9] Initializing firewall (iptables)...")
        iptables_manager._ensure_chain()
        iptables_manager._load_persistence()
        rules_engine._load_rules()

        print("[9/9] Starting auto-block loop...")
        self._auto_block_thread = threading.Thread(target=self._auto_block_loop, daemon=True)
        self._auto_block_thread.start()

        set_engine_refs({
            "sniffer": self.sniffer,
            "device_discovery": self.device_discovery,
            "connection_monitor": self.connection_monitor,
            "bandwidth": self.bandwidth_monitor,
            "alert_engine": alert_engine,
            "port_scan_detector": port_scan_detector,
            "arp_detector": arp_detector,
            "syn_flood_detector": syn_flood_detector,
            "dns_monitor": dns_monitor,
            "ssh_bruteforce_detector": ssh_bruteforce_detector,
            "iptables_manager": iptables_manager,
            "rules_engine": rules_engine,
            "ip_blocker": ip_blocker,
            "port_blocker": port_blocker,
        })

        self._running = True
        print("=" * 60)
        print(f"  Dashboard:   http://{FASTAPI_HOST}:{FASTAPI_PORT}")
        print(f"  Interface:   {self.interface or 'default'}")
        print(f"  Detectors:   Port Scan | ARP Spoof | SYN Flood | DNS | SSH")
        print(f"  Protection:  iptables | Auto-block | Custom Rules")
        print(f"  Status:      PROTECTED")
        print("=" * 60)

    def stop(self):
        print("\n[SHUTDOWN] Stopping Network Guardian...")
        self._running = False
        self.sniffer.stop()
        self.device_discovery.stop()
        self.connection_monitor.stop()
        self.bandwidth_monitor.stop()
        print("[SHUTDOWN] All modules stopped.")

    def run_server(self):
        config = uvicorn.Config(
            app=app,
            host=FASTAPI_HOST,
            port=FASTAPI_PORT,
            log_level="info",
            access_log=False,
        )
        server = uvicorn.Server(config)
        try:
            server.run()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def main():
    guardian = NetworkGuardian(interface=SNIFF_INTERFACE)

    def signal_handler(sig, frame):
        guardian.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    guardian.start()
    guardian.run_server()


if __name__ == "__main__":
    main()
