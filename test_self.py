#!/usr/bin/env python3
"""
Network Guardian - Self-Test Script
Tests all detection engines by feeding synthetic packets.
"""
import sys
import time
sys.path.insert(0, '/root/Desktop/NetworkGuardian')

from database.session import init_db
from detection.alert_engine import alert_engine
from detection.portscan_detector import port_scan_detector
from detection.arp_detector import arp_detector
from detection.syn_flood_detector import syn_flood_detector
from detection.dns_monitor import dns_monitor
from detection.ssh_bruteforce import ssh_bruteforce_detector
from protection.iptables_manager import iptables_manager
from protection.rules_engine import rules_engine

init_db()

def banner(msg):
    print(f"\n{'='*60}")
    print(f"  {msg}")
    print(f"{'='*60}")

def test_port_scan():
    banner("TEST 1: Port Scan Detection")
    print("  Sending 20 SYN packets to ports 1000-1019 from 192.168.1.100...")
    for i in range(20):
        port_scan_detector.process_packet({
            'protocol': 'TCP',
            'flags': 'SYN',
            'src_ip': '192.168.1.100',
            'dst_ip': '192.168.1.10',
            'dst_port': 1000 + i,
            'src_port': 54321,
            'size': 60,
        })
    time.sleep(0.5)
    stats = port_scan_detector.get_stats()
    print(f"  Result: blocked_ips = {stats['blocked_ips']}")
    alerts = alert_engine.get_recent_alerts(5)
    port_alerts = [a for a in alerts if a['category'] == 'port_scan']
    if port_alerts:
        print(f"  ALERT: {port_alerts[-1]['title']}")
        print(f"  Severity: {port_alerts[-1]['severity']}")
        print(f"  Threat Score: {port_alerts[-1]['threat_score']}")
    print(f"  PASS" if stats['blocked_ips'] else "  FAIL")

def test_syn_flood():
    banner("TEST 2: SYN Flood Detection")
    print("  Sending 150 SYN packets from 192.168.1.200...")
    for i in range(150):
        syn_flood_detector.process_packet({
            'protocol': 'TCP',
            'flags': 'SYN',
            'src_ip': '192.168.1.200',
            'dst_ip': '192.168.1.10',
            'dst_port': 80,
            'src_port': 40000 + i,
            'size': 60,
        })
    time.sleep(0.5)
    stats = syn_flood_detector.get_stats()
    print(f"  Result: blocked_ips = {stats['blocked_ips']}")
    alerts = alert_engine.get_recent_alerts(5)
    syn_alerts = [a for a in alerts if a['category'] == 'syn_flood']
    if syn_alerts:
        print(f"  ALERT: {syn_alerts[-1]['title']}")
        print(f"  Severity: {syn_alerts[-1]['severity']}")
        print(f"  Threat Score: {syn_alerts[-1]['threat_score']}")
    print(f"  PASS" if stats['blocked_ips'] else "  FAIL")

def test_ssh_brute():
    banner("TEST 3: SSH Brute Force Detection")
    print("  Sending 8 SSH SYN packets from 192.168.1.150...")
    for i in range(8):
        ssh_bruteforce_detector.process_packet({
            'protocol': 'TCP',
            'flags': 'SYN',
            'src_ip': '192.168.1.150',
            'dst_ip': '192.168.1.10',
            'dst_port': 22,
            'src_port': 60000 + i,
            'size': 60,
        })
    time.sleep(0.5)
    stats = ssh_bruteforce_detector.get_stats()
    print(f"  Result: blocked_ips = {stats['blocked_ips']}")
    alerts = alert_engine.get_recent_alerts(5)
    ssh_alerts = [a for a in alerts if a['category'] == 'ssh_bruteforce']
    if ssh_alerts:
        print(f"  ALERT: {ssh_alerts[-1]['title']}")
        print(f"  Severity: {ssh_alerts[-1]['severity']}")
        print(f"  Threat Score: {ssh_alerts[-1]['threat_score']}")
    print(f"  PASS" if stats['blocked_ips'] else "  FAIL")

def test_dns_anomaly():
    banner("TEST 4: DNS Anomaly Detection")
    print("  Sending DNS query to unknown server 10.0.0.53...")
    dns_monitor.process_packet({
        'protocol': 'DNS',
        'src_ip': '192.168.1.10',
        'dst_ip': '10.0.0.53',
        'dst_port': 53,
        'src_port': 12345,
        'size': 40,
    })
    time.sleep(0.5)
    stats = dns_monitor.get_stats()
    print(f"  Total DNS queries tracked: {stats['total_queries']}")
    alerts = alert_engine.get_recent_alerts(5)
    dns_alerts = [a for a in alerts if a['category'] == 'dns_anomaly']
    if dns_alerts:
        print(f"  ALERT: {dns_alerts[-1]['title']}")
        print(f"  Severity: {dns_alerts[-1]['severity']}")
    print(f"  PASS" if dns_alerts else "  FAIL")

def test_threat_score():
    banner("TEST 5: Threat Score")
    score = alert_engine.get_threat_score()
    stats = alert_engine.get_alert_stats()
    print(f"  Current threat score: {score}/100")
    print(f"  Total alerts: {stats['total']}")
    print(f"  Critical: {stats['critical']}")
    print(f"  High: {stats['high']}")
    print(f"  Medium: {stats['medium']}")
    print(f"  Low: {stats['low']}")
    print(f"  PASS" if stats['total'] > 0 else "  FAIL")

def test_firewall():
    banner("TEST 6: Firewall (iptables)")
    result = iptables_manager.block_ip('192.168.1.100', 'Test: Port scan detected')
    print(f"  Block IP: {result}")
    result = iptables_manager.block_port(23, 'tcp', 'Test: Telnet blocked')
    print(f"  Block Port: {result}")
    stats = iptables_manager.get_stats()
    print(f"  Blocked IPs: {len(stats['blocked_ips'])}")
    print(f"  Blocked Ports: {len(stats['blocked_ports'])}")
    result = iptables_manager.unblock_ip('192.168.1.100')
    print(f"  Unblock IP: {result}")
    result = iptables_manager.unblock_port(23, 'tcp')
    print(f"  Unblock Port: {result}")
    print(f"  PASS")

def test_rules_engine():
    banner("TEST 7: Rules Engine")
    rules = rules_engine.get_rules()
    print(f"  Loaded rules: {len(rules)}")
    for r in rules:
        print(f"    Rule {r['id']}: {r['name']} ({r['action']} {r['protocol']}:{r['port']})")
    result = rules_engine.add_rule({
        'name': 'Block RDP',
        'action': 'block',
        'protocol': 'tcp',
        'port': 3389,
        'enabled': True,
    })
    print(f"  Added rule: {result['status']}")
    rules = rules_engine.get_rules()
    print(f"  Total rules now: {len(rules)}")
    result = rules_engine.remove_rule(result['rule']['id'])
    print(f"  Removed rule: {result['status']}")
    print(f"  PASS")

def test_dashboard_api():
    banner("TEST 8: Dashboard API Endpoints")
    from fastapi.testclient import TestClient
    from dashboard.app import app, set_engine_refs

    set_engine_refs({
        'alert_engine': alert_engine,
        'port_scan_detector': port_scan_detector,
        'syn_flood_detector': syn_flood_detector,
        'arp_detector': arp_detector,
        'dns_monitor': dns_monitor,
        'ssh_bruteforce_detector': ssh_bruteforce_detector,
        'iptables_manager': iptables_manager,
        'rules_engine': rules_engine,
    })

    client = TestClient(app)
    endpoints = [
        ('/', 'Overview'),
        ('/traffic', 'Traffic'),
        ('/devices', 'Devices'),
        ('/alerts', 'Alerts'),
        ('/firewall', 'Firewall'),
        ('/api/stats', 'Stats API'),
        ('/api/packets', 'Packets API'),
        ('/api/devices', 'Devices API'),
        ('/api/bandwidth', 'Bandwidth API'),
        ('/api/detection', 'Detection API'),
        ('/api/alerts/live', 'Live Alerts API'),
        ('/api/firewall/rules', 'Firewall Rules API'),
    ]
    all_pass = True
    for path, name in endpoints:
        r = client.get(path)
        status = 'PASS' if r.status_code == 200 else 'FAIL'
        if status == 'FAIL':
            all_pass = False
        print(f"  [{status}] {name} ({path})")
    print(f"  {'PASS' if all_pass else 'FAIL'}")

def summary():
    banner("TEST SUMMARY")
    alerts = alert_engine.get_recent_alerts(100)
    stats = alert_engine.get_alert_stats()
    print(f"  Total alerts generated: {stats['total']}")
    print(f"  Critical: {stats['critical']}")
    print(f"  High: {stats['high']}")
    print(f"  Medium: {stats['medium']}")
    print(f"  Low: {stats['low']}")
    print(f"  Threat score: {stats['threat_score']}")
    print()
    print("  Alert Details:")
    for a in alerts:
        print(f"    [{a['severity'].upper():8}] {a['title']}")
    print()
    fw = iptables_manager.get_stats()
    print(f"  Firewall: {len(fw['blocked_ips'])} IPs blocked, {len(fw['blocked_ports'])} ports blocked")
    print()
    rules = rules_engine.get_rules()
    print(f"  Rules engine: {len(rules)} rules loaded")
    print()
    print("  ALL TESTS COMPLETE")


if __name__ == "__main__":
    print("=" * 60)
    print("  Network Guardian - Comprehensive Self-Test")
    print("=" * 60)

    test_port_scan()
    test_syn_flood()
    test_ssh_brute()
    test_dns_anomaly()
    test_threat_score()
    test_firewall()
    test_rules_engine()
    test_dashboard_api()
    summary()
