from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text, ForeignKey, Index
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class Packet(Base):
    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=False)
    size = Column(Integer, default=0)
    flags = Column(String(20), nullable=True)
    payload_preview = Column(Text, nullable=True)
    is_suspicious = Column(Boolean, default=False)

    __table_args__ = (
        Index("idx_packet_timestamp", "timestamp"),
        Index("idx_packet_src_ip", "src_ip"),
        Index("idx_packet_dst_ip", "dst_ip"),
        Index("idx_packet_protocol", "protocol"),
    )


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    ip_address = Column(String(45), nullable=False, unique=True)
    mac_address = Column(String(17), nullable=True)
    hostname = Column(String(255), nullable=True)
    vendor = Column(String(255), nullable=True)
    is_online = Column(Boolean, default=True)
    is_gateway = Column(Boolean, default=False)

    __table_args__ = (
        Index("idx_device_ip", "ip_address"),
    )


class Connection(Base):
    __tablename__ = "connections"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=False)
    state = Column(String(20), default="active")
    packet_count = Column(Integer, default=0)
    bytes_transferred = Column(Integer, default=0)

    __table_args__ = (
        Index("idx_conn_src", "src_ip"),
        Index("idx_conn_dst", "dst_ip"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    severity = Column(String(10), nullable=False)
    category = Column(String(50), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    source_ip = Column(String(45), nullable=True)
    dest_ip = Column(String(45), nullable=True)
    threat_score = Column(Integer, default=0)
    is_resolved = Column(Boolean, default=False)

    __table_args__ = (
        Index("idx_alert_timestamp", "timestamp"),
        Index("idx_alert_severity", "severity"),
    )


class BandwidthSample(Base):
    __tablename__ = "bandwidth_samples"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    bytes_sent = Column(Integer, default=0)
    bytes_recv = Column(Integer, default=0)
    packets_sent = Column(Integer, default=0)
    packets_recv = Column(Integer, default=0)
    upload_speed = Column(Float, default=0.0)
    download_speed = Column(Float, default=0.0)


class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    start_time = Column(DateTime, default=datetime.utcnow, nullable=False)
    end_time = Column(DateTime, nullable=True)
    network_name = Column(String(255), nullable=True)
    local_ip = Column(String(45), nullable=True)
    total_packets = Column(Integer, default=0)
    total_alerts = Column(Integer, default=0)
    total_devices = Column(Integer, default=0)
    threat_score = Column(Integer, default=0)
