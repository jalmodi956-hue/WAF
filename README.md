# Network Guardian

A host-based intrusion detection and prevention system (IDS/IPS) built in Python for Kali Linux. It monitors network traffic in real-time, detects threats (port scans, ARP spoofing, SYN floods, DNS anomalies, SSH brute force), and automatically blocks attackers via iptables — all through a live web dashboard.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        FastAPI Dashboard (:8000)                │
│  ┌──────────┬──────────┬─────────┬────────┬──────────┐         │
│  │ Overview │ Traffic  │ Devices │ Alerts │ Firewall │         │
│  └────┬─────┴────┬─────┴────┬────┴───┬────┴────┬─────┘         │
│       └──────────┴──────────┴────────┴─────────┘               │
│                         │ HTTP Polling (1.5s)                   │
└─────────────────────────┼───────────────────────────────────────┘
                          │
┌─────────────────────────┼───────────────────────────────────────┐
│              Detection Pipeline (per-packet)                    │
│  ┌────────────┬──────────┬───────────┬──────────┬────────────┐  │
│  │ Port Scan  │ARP Spoof │ SYN Flood │DNS Anom. │ SSH Brute  │  │
│  │ Detector   │Detector  │ Detector  │ Monitor  │  Detector  │  │
│  └─────┬──────┴─────┬────┴─────┬─────┴────┬─────┴─────┬──────┘  │
│        └────────────┴──────────┴──────────┴───────────┘         │
│                        │ Alert Engine (threat scoring)          │
└────────────────────────┼────────────────────────────────────────┘
                         │
┌────────────────────────┼────────────────────────────────────────┐
│              Protection Layer                                   │
│  ┌─────────────┬──────────────┬───────────┬──────────────┐      │
│  │  iptables   │   IP Block   │Port Block │ Custom Rules │      │
│  │  Manager    │              │           │    Engine    │      │
│  └─────────────┴──────────────┴───────────┴──────────────┘      │
└─────────────────────────────────────────────────────────────────┘
                         │
┌────────────────────────┼────────────────────────────────────────┐
│              Core Monitoring                                     │
│  ┌──────────┬──────────┬────────────┬─────────────────┐         │
│  │ Sniffer  │ Device   │ Connection │   Bandwidth     │         │
│  │ (Scapy)  │ Discovery│  Monitor   │    Monitor      │         │
│  └──────────┴──────────┴────────────┴─────────────────┘         │
└─────────────────────────────────────────────────────────────────┘
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.13 |
| Packet Capture | Scapy |
| Web Framework | FastAPI + Uvicorn |
| Frontend | Jinja2 + DaisyUI (Tailwind) + Chart.js |
| Database | SQLite + SQLAlchemy |
| Network Discovery | python-nmap + ARP scan |
| Firewall | iptables (Linux) |
| System Metrics | psutil |

## Project Structure

```
NetworkGuardian/
├── main.py                 # Entry point — wires all modules, runs server
├── config.py               # All configuration thresholds and settings
├── start.sh                # One-command startup script
├── requirements.txt        # Python dependencies
│
├── core/                   # Network monitoring
│   ├── packet_sniffer.py   # Scapy-based packet capture (all interfaces)
│   ├── device_discovery.py # ARP scan + nmap for device enumeration
│   ├── connection_monitor.py # Live connection tracking
│   └── bandwidth_monitor.py  # Upload/download speed via psutil
│
├── detection/              # Threat detection engines
│   ├── alert_engine.py     # Central alert system + threat scoring (0-100)
│   ├── portscan_detector.py  # SYN-per-port counting
│   ├── arp_detector.py     # Gateway MAC monitoring + duplicate MAC detection
│   ├── syn_flood_detector.py # SYN-per-second counting
│   ├── dns_monitor.py      # Unknown DNS server detection
│   └── ssh_bruteforce.py   # Port 22 SYN counting
│
├── protection/             # Active defense
│   ├── iptables_manager.py # iptables chain management + persistence
│   ├── ip_blocker.py       # Low-level IP blocking
│   ├── port_blocker.py     # Low-level port blocking
│   └── rules_engine.py     # Custom allow/block rules per packet
│
├── dashboard/              # Web UI
│   ├── app.py              # FastAPI routes + API endpoints
│   └── templates/          # Jinja2 HTML templates
│       ├── base.html       # Layout + polling engine
│       ├── overview.html   # Dashboard with charts + detection stats
│       ├── traffic.html    # Live packet table
│       ├── alerts.html     # Alert history with severity
│       ├── devices.html    # Network device list
│       └── firewall.html   # Block IPs/ports, manage rules
│
├── database/               # Persistence layer
│   ├── models.py           # SQLAlchemy models (Packet, Device, Alert, etc.)
│   ├── session.py          # DB engine + session management
│   └── queries.py          # Query helpers
│
├── config/
│   ├── rules.json          # Default firewall rules (Telnet/FTP blocked)
│   └── firewall_state.json # iptables persistence state
│
├── test_self.py            # Synthetic packet self-test (all 8 tests)
└── test_live.py            # Live traffic + attack test script
```

## Quick Start

### Prerequisites

- Kali Linux (or any Linux with iptables + Python 3.10+)
- Root/sudo access (required for packet capture and iptables)
- VMware/VirtualBox with bridged or NAT network

### 1. Clone and Setup

```bash
cd ~/Desktop
git clone <repo-url> NetworkGuardian
cd NetworkGuardian

# Create virtual environment and install dependencies
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Start the Server

```bash
# Option A: Using startup script (auto-creates venv if missing)
chmod +x start.sh
./start.sh

# Option B: Manual start
source venv/bin/activate
sudo python main.py
```

### 3. Access Dashboard

Open browser on your host machine:

```
http://<KALI_IP>:8000
```

Find your Kali IP:
```bash
ip addr show | grep "inet " | grep -v 127.0.0.1
```

## Detection Engines

### Port Scan Detector
- **Trigger:** 15+ unique ports accessed from a single IP within 2 seconds
- **Action:** Alerts + auto-blocks the source IP
- **Method:** Tracks SYN packets per source IP, counts distinct destination ports

### ARP Spoof Detector
- **Trigger:** Gateway MAC address changes or duplicate MAC addresses
- **Action:** Alerts on potential man-in-the-middle attack
- **Method:** Periodic ARP polling of gateway, compares against known MAC

### SYN Flood Detector
- **Trigger:** 100+ SYN packets per second from a single IP
- **Action:** Alerts + auto-blocks the source IP
- **Method:** SYN counter with sliding time window

### DNS Anomaly Monitor
- **Trigger:** DNS queries to servers not in the known DNS whitelist
- **Action:** Alerts on potential DNS exfiltration or spoofing
- **Method:** Inspects UDP port 53 traffic against `KNOWN_DNS_SERVERS` list

### SSH Brute Force Detector
- **Trigger:** 5+ SYN packets to port 22 within 60 seconds
- **Action:** Alerts + auto-blocks the source IP
- **Method:** Tracks connection attempts to SSH port per source IP

## Configuration

Edit `config.py` to tune detection thresholds:

```python
# Port scan detection
PORT_SCAN_THRESHOLD = 15    # unique ports to trigger
PORT_SCAN_WINDOW = 2.0      # time window (seconds)

# SYN flood detection
SYN_FLOOD_THRESHOLD = 100   # packets per second
SYN_FLOOD_WINDOW = 1.0      # time window (seconds)

# SSH brute force
SSH_THRESHOLD = 5           # attempts to trigger
SSH_WINDOW = 60             # time window (seconds)

# Known DNS servers (add your network's DNS)
KNOWN_DNS_SERVERS = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "10.184.34.90"]

# Update intervals
BANDWIDTH_UPDATE_INTERVAL = 1.0
DEVICE_SCAN_INTERVAL = 60.0
```

## Dashboard Pages

| Page | Description |
|------|-------------|
| **Overview** | Live stats: packets, bandwidth chart, threat level, detection engine counts, recent alerts |
| **Live Traffic** | Scrolling table of all captured packets with protocol, src/dst IPs, flags |
| **Devices** | Network device inventory with IP, MAC, hostname, vendor, last seen |
| **Alerts** | Alert history with severity (Critical/High/Medium/Low), timestamps |
| **Firewall** | Block/unblock IPs and ports, manage custom iptables rules |

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/stats` | GET | Full system state (sniffer, bandwidth, detection, firewall) |
| `/api/packets` | GET | Recent captured packets (`?limit=50`) |
| `/api/alerts/live` | GET | Recent alerts (`?limit=10`) |
| `/api/devices` | GET | Discovered network devices |
| `/api/bandwidth` | GET | Current bandwidth stats |
| `/api/bandwidth/history` | GET | Bandwidth history (`?limit=60`) |
| `/api/firewall/block-ip` | POST | Block an IP address |
| `/api/firewall/unblock-ip` | POST | Unblock an IP address |
| `/api/firewall/block-port` | POST | Block a port |
| `/api/firewall/rules` | GET | List custom rules |
| `/api/firewall/rules` | POST | Add a custom rule |
| `/api/firewall/rules/{id}` | DELETE | Delete a custom rule |

## Testing

### Self-Test (Synthetic Packets)

Runs all 8 detection engines against crafted packets — no network needed:

```bash
sudo ./venv/bin/python test_self.py
```

Expected output: All 8 tests PASS.

### Live Test (Real Network)

Generates real traffic from Kali and runs attack simulations:

```bash
sudo ./venv/bin/python test_live.py
```

This will:
1. Generate HTTP/DNS/ICMP traffic
2. Run a port scan simulation (Scapy SYN packets)
3. Run an SSH brute force simulation
4. Verify alerts appear in the database

### Manual Attack Testing

From another machine on the same network:

```bash
# Port scan (triggers port scan detector)
nmap -sS -T4 <KALI_IP>

# SSH brute force (triggers SSH detector)
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://<KALI_IP>
```

## Firewall (iptables)

Network Guardian creates its own iptables chain called `NETWORK_GUARDIAN`:

```bash
# View blocked IPs
sudo iptables -L NETWORK_GUARDIAN -n

# View the full chain with system rules
sudo iptables -L -n | grep -A 50 NETWORK_GUARDIAN

# Manually clear all blocked IPs
sudo iptables -F NETWORK_GUARDIAN

# Delete the chain entirely
sudo iptables -D INPUT -j NETWORK_GUARDIAN
sudo iptables -X NETWORK_GUARDIAN
```

Firewall state persists across restarts in `config/firewall_state.json`.

## Troubleshooting

### Server won't start (port in use)
```bash
fuser -k 8000/tcp
sudo python main.py
```

### No packets captured
```bash
# Check if running as root
whoami  # should show: root

# Check interfaces
ip link show

# Test capture manually
sudo python -c "from scapy.all import *; sniff(count=5, timeout=10).summary()"
```

### Dashboard shows 0 values
- Ensure server is running: `curl http://localhost:8000/api/stats`
- Check browser console for JS errors (F12)
- Verify Kali IP is reachable from host browser

### iptables permission denied
```bash
# Must run as root
sudo python main.py
```

### Self-blocked own IP
If the detector auto-blocks Kali's own IP during testing:
```bash
sudo iptables -F NETWORK_GUARDIAN
```

## License

This project is for educational and research purposes.
