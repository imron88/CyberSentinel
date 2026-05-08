from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime


class LogEvent(BaseModel):
    id: Optional[int] = None
    timestamp: datetime
    source_ip: str
    username: Optional[str] = None
    event_type: str          # ssh_login, ssh_fail, port_scan, nginx_access, nginx_error
    status: Optional[str] = None
    port: Optional[int] = None
    method: Optional[str] = None
    url: Optional[str] = None
    response_code: Optional[int] = None
    bytes_sent: Optional[int] = None
    raw_line: Optional[str] = None


class ThreatEvent(BaseModel):
    id: Optional[int] = None
    log_event_id: Optional[int] = None
    timestamp: datetime
    source_ip: str
    username: Optional[str] = None
    event_type: str
    severity: str            # LOW, MEDIUM, HIGH, CRITICAL
    anomaly_score: float
    label: str
    description: str
    recommendation: str
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None


class StatsResponse(BaseModel):
    total_events: int
    threat_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    ips_monitored: int
    top_ips: List[dict]


class AttackerInfo(BaseModel):
    ip: str
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    threat_count: int
    severity: str
    last_seen: datetime
    anomaly_score: float


class AnalyzeRequest(BaseModel):
    log_lines: Optional[List[str]] = None
    log_type: Optional[str] = "auth"   # auth | access


class AnalyzeResponse(BaseModel):
    events_processed: int
    threats_found: int
    results: List[ThreatEvent]


class WSAlert(BaseModel):
    type: str = "alert"
    threat: ThreatEvent
