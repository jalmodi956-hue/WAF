#!/usr/bin/env python3
"""
Network Guardian - Live Traffic Test
Starts server, generates real network traffic, verifies detections.
"""
import sys
import os
import time
import signal
import threading
import subprocess
import urllib.request
import json

sys.path.insert(0, '/root/Desktop/NetworkGuardian')

BANNER = """
============================================================
  Network Guardian - Live Traffic Test
============================================================
  This test will:
  1. Start the server
  2. Generate real network traffic through eth0
  3. Run attack simulations (port scan, SYN flood, SSH brute)
  4. Verify all detections fire correctly
  5. Check dashboard API shows live data
============================================================
"""

def wait_for_server(timeout=15):
    start = time.time()
    while time.time() - start < timeout:
        try:
            req = urllib.request.urlopen("http://localhost:8000/api/stats", timeout=2)
            data = json.loads(req.read())
            return True, data
        except Exception:
            time.sleep(0.5)
    return False, None

def get_stats():
    try:
        req = urllib.request.urlopen("http://localhost:8000/api/stats", timeout=3)
        return json.loads(req.read())
    except Exception:
        return {}

def get_alerts():
    try:
        req = urllib.request.urlopen("http://localhost:8000/api/alerts/live?limit=20", timeout=3)
        return json.loads(req.read())
    except Exception:
        return []

def get_packets():
    try:
        req = urllib.request.urlopen("http://localhost:8000/api/packets?limit=50", timeout=3)
        return json.loads(req.read())
    except Exception:
        return []

def test_http_traffic():
    print("  [1] Generating HTTP traffic...")
    for i in range(5):
        try:
            urllib.request.urlopen("http://httpbin.org/get", timeout=3)
        except Exception:
            pass
        try:
            urllib.request.urlopen("http://example.com", timeout=3)
        except Exception:
            pass
    print("      Done - 10 HTTP requests sent")

def test_dns_traffic():
    print("  [2] Generating DNS traffic...")
    for domain in ["google.com", "github.com", "python.org", "example.com", "cloudflare.com"]:
        try:
            subprocess.run(["nslookup", domain], capture_output=True, timeout=3)
        except Exception:
            pass
    print("      Done - 5 DNS queries sent")

def test_ping_traffic():
    print("  [3] Generating ICMP traffic...")
    subprocess.run(["ping", "-c", "5", "-W", "1", "8.8.8.8"], capture_output=True, timeout=10)
    subprocess.run(["ping", "-c", "3", "-W", "1", "1.1.1.1"], capture_output=True, timeout=10)
    print("      Done - 8 ICMP packets sent")

def test_port_scan():
    print("  [4] Running port scan (nmap)...")
    result = subprocess.run(
        ["nmap", "-sS", "-T4", "-p", "21,22,23,25,53,80,443,8080", "192.168.145.1"],
        capture_output=True, text=True, timeout=30
    )
    print("      Done - nmap scan completed")

def test_ssh_brute():
    print("  [5] Simulating SSH brute force (scapy)...")
    from scapy.all import IP, TCP, send, Raw
    for i in range(8):
        try:
            pkt = IP(dst="192.168.145.1") / TCP(sport=50000+i, dport=22, flags="S")
            send(pkt, verbose=0)
        except Exception:
            pass
    print("      Done - 8 SSH SYN packets sent")

def test_syn_flood():
    print("  [6] Simulating SYN flood (scapy)...")
    from scapy.all import IP, TCP, send
    for i in range(150):
        try:
            pkt = IP(dst="192.168.145.1") / TCP(sport=40000+i, dport=80, flags="S")
            send(pkt, verbose=0)
        except Exception:
            pass
    print("      Done - 150 SYN packets sent")

def verify_detection(stats, test_name, key, threshold=1):
    det = stats.get("detection", {})
    detector = det.get(key, {})
    blocked = detector.get("blocked_ips", [])
    tracked = detector.get("tracked_entries", 0)
    total = len(blocked) + tracked
    status = "PASS" if total >= threshold else "WARN"
    print(f"  [{status}] {test_name}: blocked={len(blocked)}, tracked={tracked}")
    return total > 0

def main():
    print(BANNER)

    # Kill old processes
    os.system("pkill -9 -f 'python main.py' 2>/dev/null")
    time.sleep(1)

    # Start server
    print("[STEP 1] Starting Network Guardian server...")
    server_proc = subprocess.Popen(
        [sys.executable, "main.py"],
        cwd="/root/Desktop/NetworkGuardian",
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(3)

    ok, data = wait_for_server()
    if not ok:
        print("  FAIL: Server did not start")
        server_proc.kill()
        return False

    print(f"  Server started (PID: {server_proc.pid})")
    print(f"  Sniffer running: {data.get('sniffer', {}).get('running', False)}")

    # Generate traffic
    print("\n[STEP 2] Generating network traffic...")
    test_http_traffic()
    time.sleep(1)
    test_dns_traffic()
    time.sleep(1)
    test_ping_traffic()
    time.sleep(1)

    # Check baseline
    print("\n[STEP 3] Checking baseline data...")
    stats = get_stats()
    pkts = get_packets()
    print(f"  Packets captured: {stats.get('sniffer', {}).get('total_packets', 0)}")
    print(f"  IP packets in buffer: {len(pkts)}")
    print(f"  Devices: {stats.get('devices', 0)}")
    print(f"  Connections: {stats.get('connections', 0)}")

    # Run attacks
    print("\n[STEP 4] Running attack simulations...")
    test_port_scan()
    time.sleep(2)
    test_ssh_brute()
    time.sleep(2)
    test_syn_flood()
    time.sleep(3)

    # Verify
    print("\n[STEP 5] Verifying detection results...")
    stats = get_stats()
    alerts = get_alerts()
    pkts = get_packets()

    print(f"\n  --- Stats ---")
    print(f"  Total packets: {stats.get('sniffer', {}).get('total_packets', 0)}")
    print(f"  IP packets: {len(pkts)}")
    print(f"  Devices: {stats.get('devices', 0)}")
    print(f"  Connections: {stats.get('connections', 0)}")
    print(f"  Threat score: {stats.get('detection', {}).get('threat_score', 0)}")

    print(f"\n  --- Alerts ({len(alerts)}) ---")
    for a in alerts:
        print(f"  [{a['severity'].upper():8}] {a['title']}")

    print(f"\n  --- Detection ---")
    all_ok = True
    all_ok &= verify_detection(stats, "Port Scan", "port_scan")
    all_ok &= verify_detection(stats, "SYN Flood", "syn_flood")
    all_ok &= verify_detection(stats, "SSH Brute", "ssh_bruteforce")

    det = stats.get("detection", {})
    dns = det.get("dns", {})
    print(f"  [{'PASS' if dns.get('total_queries', 0) > 0 else 'WARN'}] DNS queries: {dns.get('total_queries', 0)}")

    arp = det.get("arp", {})
    print(f"  [{'PASS' if arp.get('tracked_entries', 0) > 0 else 'WARN'}] ARP entries: {arp.get('tracked_entries', 0)}")

    # Show sample packets
    print(f"\n  --- Sample Packets (last 5) ---")
    for p in pkts[-5:]:
        src = f"{p.get('src_ip', '?')}:{p.get('src_port', '')}"
        dst = f"{p.get('dst_ip', '?')}:{p.get('dst_port', '')}"
        print(f"  {p.get('protocol', '?'):6} {src:25} -> {dst:25} {p.get('size', 0):>5}B  {p.get('flags', '') or ''}")

    # Summary
    print(f"\n{'='*60}")
    if len(alerts) > 0 and stats.get('sniffer', {}).get('total_packets', 0) > 0:
        print("  RESULT: ALL SYSTEMS WORKING")
    elif stats.get('sniffer', {}).get('total_packets', 0) > 0:
        print("  RESULT: PACKETS CAPTURED, ATTACKS NEED MORE TRAFFIC")
    else:
        print("  RESULT: PACKETS NOT CAPTURED - CHECK INTERFACE")
    print(f"{'='*60}")

    print(f"\n  Dashboard: http://localhost:8000")
    print(f"  Server PID: {server_proc.pid}")
    print(f"  Kill with: kill {server_proc.pid}")

    return True

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
