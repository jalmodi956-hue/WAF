import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATABASE_DIR = BASE_DIR / "database"
DATABASE_DIR.mkdir(exist_ok=True)
DATABASE_URL = f"sqlite:///{DATABASE_DIR}/network_guardian.db"

LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(exist_ok=True)

RULES_FILE = BASE_DIR / "config" / "rules.json"
BLACKLIST_FILE = BASE_DIR / "config" / "blacklist.json"

FASTAPI_HOST = "0.0.0.0"
FASTAPI_PORT = 8000

SNIFF_INTERFACE = None
SNIFF_PROMISCUOUS = True
SNIFF_PACKET_COUNT = 0
SNIFF_STORE = False

BANDWIDTH_UPDATE_INTERVAL = 1.0
DEVICE_SCAN_INTERVAL = 60.0
CONNECTION_TRACK_INTERVAL = 5.0

PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW = 2.0
SYN_FLOOD_THRESHOLD = 100
SYN_FLOOD_WINDOW = 1.0

KNOWN_DNS_SERVERS = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "10.184.34.90", "224.0.0.251"]
