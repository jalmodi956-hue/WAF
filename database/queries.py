from datetime import datetime
from sqlalchemy.orm import Session

from database.models import Packet, Device, Connection, Alert, BandwidthSample, Session as SessionModel


def add_packet(db: Session, src_ip: str, dst_ip: str, protocol: str,
               src_port: int = None, dst_port: int = None, size: int = 0,
               flags: str = None, payload_preview: str = None, is_suspicious: bool = False):
    packet = Packet(
        src_ip=src_ip, dst_ip=dst_ip, protocol=protocol,
        src_port=src_port, dst_port=dst_port, size=size,
        flags=flags, payload_preview=payload_preview, is_suspicious=is_suspicious
    )
    db.add(packet)
    db.commit()
    return packet


def add_device(db: Session, ip_address: str, mac_address: str = None,
               hostname: str = None, vendor: str = None, is_gateway: bool = False):
    existing = db.query(Device).filter(Device.ip_address == ip_address).first()
    if existing:
        existing.last_seen = datetime.utcnow()
        existing.is_online = True
        if mac_address:
            existing.mac_address = mac_address
        if hostname:
            existing.hostname = hostname
        db.commit()
        return existing
    device = Device(
        ip_address=ip_address, mac_address=mac_address,
        hostname=hostname, vendor=vendor, is_gateway=is_gateway
    )
    db.add(device)
    db.commit()
    return device


def add_alert(db: Session, severity: str, category: str, title: str,
              description: str = None, source_ip: str = None, dest_ip: str = None,
              threat_score: int = 0):
    alert = Alert(
        severity=severity, category=category, title=title,
        description=description, source_ip=source_ip, dest_ip=dest_ip,
        threat_score=threat_score
    )
    db.add(alert)
    db.commit()
    return alert


def add_bandwidth_sample(db: Session, bytes_sent: int, bytes_recv: int,
                         packets_sent: int, packets_recv: int,
                         upload_speed: float, download_speed: float):
    sample = BandwidthSample(
        bytes_sent=bytes_sent, bytes_recv=bytes_recv,
        packets_sent=packets_sent, packets_recv=packets_recv,
        upload_speed=upload_speed, download_speed=download_speed
    )
    db.add(sample)
    db.commit()
    return sample


def get_recent_alerts(db: Session, limit: int = 50):
    return db.query(Alert).order_by(Alert.timestamp.desc()).limit(limit).all()


def get_online_devices(db: Session):
    return db.query(Device).filter(Device.is_online == True).all()


def get_recent_packets(db: Session, limit: int = 100):
    return db.query(Packet).order_by(Packet.timestamp.desc()).limit(limit).all()


def get_alert_stats(db: Session):
    total = db.query(Alert).count()
    critical = db.query(Alert).filter(Alert.severity == "critical").count()
    high = db.query(Alert).filter(Alert.severity == "high").count()
    medium = db.query(Alert).filter(Alert.severity == "medium").count()
    low = db.query(Alert).filter(Alert.severity == "low").count()
    return {
        "total": total, "critical": critical, "high": high,
        "medium": medium, "low": low
    }


def get_traffic_stats(db: Session):
    total_packets = db.query(Packet).count()
    protocols = db.query(Packet.protocol, db.func.count(Packet.id)).group_by(Packet.protocol).all()
    return {
        "total_packets": total_packets,
        "protocols": {p: c for p, c in protocols}
    }


def get_latest_bandwidth(db: Session):
    return db.query(BandwidthSample).order_by(BandwidthSample.timestamp.desc()).first()
