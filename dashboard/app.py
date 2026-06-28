from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pathlib import Path
import json
import asyncio
import threading
from datetime import datetime

from config import FASTAPI_HOST, FASTAPI_PORT

app = FastAPI(title="Network Guardian", version="2.0.0")

BASE_DIR = Path(__file__).resolve().parent
static_dir = BASE_DIR / "static"
templates_dir = BASE_DIR / "templates"
static_dir.mkdir(exist_ok=True)
templates_dir.mkdir(exist_ok=True)

app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
templates = Jinja2Templates(directory=str(templates_dir))

ws_manager = None
engine_refs = {}


class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        dead = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead.append(connection)
        for conn in dead:
            self.active_connections.remove(conn)

    @property
    def count(self):
        return len(self.active_connections)


ws_manager = ConnectionManager()


def set_engine_refs(refs: dict):
    global engine_refs
    engine_refs = refs


def _build_full_state():
    stats = {
        "sniffer": {},
        "bandwidth": {},
        "connections": 0,
        "devices": 0,
        "alerts": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        "detection": {},
        "firewall": {},
    }
    if "sniffer" in engine_refs:
        stats["sniffer"] = engine_refs["sniffer"].get_stats()
    if "bandwidth" in engine_refs:
        stats["bandwidth"] = engine_refs["bandwidth"].get_current_stats()
    if "connection_monitor" in engine_refs:
        stats["connections"] = engine_refs["connection_monitor"].get_connection_count()
    if "device_discovery" in engine_refs:
        stats["devices"] = len(engine_refs["device_discovery"].get_devices())
    if "alert_engine" in engine_refs:
        stats["alerts"] = engine_refs["alert_engine"].get_alert_stats()
        stats["detection"]["threat_score"] = engine_refs["alert_engine"].get_threat_score()
    if "port_scan_detector" in engine_refs:
        stats["detection"]["port_scan"] = engine_refs["port_scan_detector"].get_stats()
    if "syn_flood_detector" in engine_refs:
        stats["detection"]["syn_flood"] = engine_refs["syn_flood_detector"].get_stats()
    if "arp_detector" in engine_refs:
        stats["detection"]["arp"] = engine_refs["arp_detector"].get_stats()
    if "dns_monitor" in engine_refs:
        stats["detection"]["dns"] = engine_refs["dns_monitor"].get_stats()
    if "ssh_bruteforce_detector" in engine_refs:
        stats["detection"]["ssh_bruteforce"] = engine_refs["ssh_bruteforce_detector"].get_stats()
    if "iptables_manager" in engine_refs:
        stats["firewall"] = engine_refs["iptables_manager"].get_stats()
    if "rules_engine" in engine_refs:
        stats["firewall"]["rules"] = engine_refs["rules_engine"].get_rules()
    return stats


@app.get("/", response_class=HTMLResponse)
async def overview(request: Request):
    return templates.TemplateResponse(request, "overview.html")


@app.get("/traffic", response_class=HTMLResponse)
async def traffic_page(request: Request):
    return templates.TemplateResponse(request, "traffic.html")


@app.get("/devices", response_class=HTMLResponse)
async def devices_page(request: Request):
    return templates.TemplateResponse(request, "devices.html")


@app.get("/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request):
    return templates.TemplateResponse(request, "alerts.html")


@app.get("/firewall", response_class=HTMLResponse)
async def firewall_page(request: Request):
    return templates.TemplateResponse(request, "firewall.html")


@app.get("/api/stats")
async def get_stats():
    return _build_full_state()


@app.get("/api/packets")
async def get_packets(limit: int = 50):
    if "sniffer" in engine_refs:
        return engine_refs["sniffer"].get_recent_packets(limit)
    return []


@app.get("/api/connections")
async def get_connections():
    if "connection_monitor" in engine_refs:
        return engine_refs["connection_monitor"].get_connections()
    return []


@app.get("/api/devices")
async def get_devices():
    if "device_discovery" in engine_refs:
        devices = engine_refs["device_discovery"].get_devices()
        return [
            {
                "ip": d["ip"],
                "mac": d.get("mac"),
                "hostname": d.get("hostname"),
                "vendor": d.get("vendor"),
                "is_gateway": d.get("is_gateway", False),
                "last_seen": d["last_seen"].isoformat(),
            }
            for d in devices.values()
        ]
    return []


@app.get("/api/bandwidth")
async def get_bandwidth():
    if "bandwidth" in engine_refs:
        return engine_refs["bandwidth"].get_current_stats()
    return {}


@app.get("/api/bandwidth/history")
async def get_bandwidth_history(limit: int = 60):
    if "bandwidth" in engine_refs:
        return engine_refs["bandwidth"].get_history(limit)
    return []


@app.get("/api/alerts")
async def get_alerts(limit: int = 50):
    if "alert_engine" in engine_refs:
        alerts = engine_refs["alert_engine"].get_recent_alerts(limit)
        return [
            {
                "timestamp": a["timestamp"].isoformat(),
                "severity": a["severity"],
                "category": a["category"],
                "title": a["title"],
                "description": a.get("description"),
                "source_ip": a.get("source_ip"),
                "dest_ip": a.get("dest_ip"),
                "threat_score": a["threat_score"],
            }
            for a in reversed(alerts)
        ]
    return []


@app.get("/api/alerts/live")
async def get_live_alerts(limit: int = 20):
    return await get_alerts(limit)


@app.get("/api/detection")
async def get_detection_stats():
    stats = {}
    if "port_scan_detector" in engine_refs:
        stats["port_scan"] = engine_refs["port_scan_detector"].get_stats()
    if "syn_flood_detector" in engine_refs:
        stats["syn_flood"] = engine_refs["syn_flood_detector"].get_stats()
    if "arp_detector" in engine_refs:
        stats["arp"] = engine_refs["arp_detector"].get_stats()
    if "dns_monitor" in engine_refs:
        stats["dns"] = engine_refs["dns_monitor"].get_stats()
    if "ssh_bruteforce_detector" in engine_refs:
        stats["ssh_bruteforce"] = engine_refs["ssh_bruteforce_detector"].get_stats()
    if "alert_engine" in engine_refs:
        stats["threat_score"] = engine_refs["alert_engine"].get_threat_score()
        stats["alert_stats"] = engine_refs["alert_engine"].get_alert_stats()
    return stats


@app.get("/dns/queries")
async def get_dns_queries():
    if "dns_monitor" in engine_refs:
        queries = engine_refs["dns_monitor"].get_recent_queries(30)
        return [
            {
                "timestamp": q["timestamp"].isoformat(),
                "src_ip": q["src_ip"],
                "dns_server": q["dns_server"],
            }
            for q in queries
        ]
    return []


@app.get("/api/firewall/rules")
async def get_firewall_rules():
    if "rules_engine" in engine_refs:
        return engine_refs["rules_engine"].get_rules()
    return []


@app.post("/api/firewall/block-ip")
async def block_ip(request: Request):
    body = await request.json()
    ip = body.get("ip")
    reason = body.get("reason", "Manual block")
    if not ip:
        return {"error": "IP required"}
    if "iptables_manager" in engine_refs:
        result = engine_refs["iptables_manager"].block_ip(ip, reason)
        return result
    return {"error": "Firewall not available"}


@app.post("/api/firewall/unblock-ip")
async def unblock_ip(request: Request):
    body = await request.json()
    ip = body.get("ip")
    if not ip:
        return {"error": "IP required"}
    if "iptables_manager" in engine_refs:
        result = engine_refs["iptables_manager"].unblock_ip(ip)
        return result
    return {"error": "Firewall not available"}


@app.post("/api/firewall/block-port")
async def block_port(request: Request):
    body = await request.json()
    port = body.get("port")
    protocol = body.get("protocol", "tcp")
    reason = body.get("reason", "Manual block")
    if not port:
        return {"error": "Port required"}
    if "iptables_manager" in engine_refs:
        result = engine_refs["iptables_manager"].block_port(port, protocol, reason)
        return result
    return {"error": "Firewall not available"}


@app.post("/api/firewall/unblock-port")
async def unblock_port(request: Request):
    body = await request.json()
    port = body.get("port")
    protocol = body.get("protocol", "tcp")
    if not port:
        return {"error": "Port required"}
    if "iptables_manager" in engine_refs:
        result = engine_refs["iptables_manager"].unblock_port(port, protocol)
        return result
    return {"error": "Firewall not available"}


@app.post("/api/firewall/rules")
async def add_firewall_rule(request: Request):
    body = await request.json()
    if "rules_engine" in engine_refs:
        result = engine_refs["rules_engine"].add_rule(body)
        return result
    return {"error": "Rules engine not available"}


@app.delete("/api/firewall/rules/{rule_id}")
async def delete_firewall_rule(rule_id: int):
    if "rules_engine" in engine_refs:
        result = engine_refs["rules_engine"].remove_rule(rule_id)
        return result
    return {"error": "Rules engine not available"}


@app.post("/api/firewall/auto-block/{ip}")
async def auto_block_ip(ip: str):
    if "iptables_manager" in engine_refs:
        result = engine_refs["iptables_manager"].block_ip(ip, "Auto-block by detection engine")
        return result
    return {"error": "Firewall not available"}


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await asyncio.sleep(1)
            state = _build_full_state()
            if "sniffer" in engine_refs:
                state["recent_packets"] = engine_refs["sniffer"].get_recent_packets(10)
            if "alert_engine" in engine_refs:
                state["recent_alerts"] = [
                    {
                        "timestamp": a["timestamp"].isoformat(),
                        "severity": a["severity"],
                        "title": a["title"],
                        "source_ip": a.get("source_ip"),
                    }
                    for a in engine_refs["alert_engine"].get_recent_alerts(5)
                ]
            try:
                await websocket.send_json({"type": "state", "data": state})
            except Exception:
                break
    except WebSocketDisconnect:
        pass
    finally:
        ws_manager.disconnect(websocket)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


async def broadcast_alert(alert_data: dict):
    await ws_manager.broadcast({"type": "alert", "data": alert_data})


def broadcast_alert_sync(alert_data: dict):
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.ensure_future(broadcast_alert(alert_data))
        else:
            loop.run_until_complete(broadcast_alert(alert_data))
    except RuntimeError:
        pass
