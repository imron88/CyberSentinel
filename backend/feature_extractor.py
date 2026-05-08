"""
Extract numerical ML features from parsed LogEvent objects.
Features are computed per IP per 5-minute time bucket.
"""
from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Dict, Any
import numpy as np
from models import LogEvent

BUCKET_SECONDS = 300   # 5-minute windows


def _bucket_key(ts: datetime) -> int:
    """Round timestamp down to 5-minute bucket epoch."""
    epoch = int(ts.timestamp())
    return epoch - (epoch % BUCKET_SECONDS)


def extract_features(events: List[LogEvent]) -> List[Dict[str, Any]]:
    """
    Group events by (source_ip, 5-min bucket), compute features, return records.
    Each record contains all features plus metadata (ip, bucket_ts, event indices).
    """
    # group events
    groups: Dict[tuple, List[int]] = defaultdict(list)
    for i, ev in enumerate(events):
        ts = ev.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = (ev.source_ip, _bucket_key(ts))
        groups[key].append(i)

    records: List[Dict[str, Any]] = []
    for (ip, bucket), indices in groups.items():
        bucket_events = [events[i] for i in indices]
        bucket_ts = datetime.fromtimestamp(bucket, tz=timezone.utc)

        failed_logins = sum(1 for e in bucket_events if e.event_type == "ssh_fail")
        success_logins = sum(1 for e in bucket_events if e.event_type == "ssh_login")
        invalid_users = sum(1 for e in bucket_events if e.event_type == "invalid_user")
        port_probes = sum(1 for e in bucket_events if e.event_type == "port_probe")
        nginx_events = [e for e in bucket_events if e.event_type in ("nginx_access", "nginx_error")]
        nginx_errors = sum(1 for e in bucket_events if e.event_type == "nginx_error")

        unique_usernames = len(set(
            e.username for e in bucket_events if e.username
        ))
        unique_ports = len(set(
            e.port for e in bucket_events if e.port
        ))

        total_bytes = [e.bytes_sent for e in nginx_events if e.bytes_sent]
        avg_bytes = float(np.mean(total_bytes)) if total_bytes else 0.0

        request_rate = len(nginx_events) / BUCKET_SECONDS * 60  # per minute
        error_rate = (nginx_errors / len(nginx_events)) if nginx_events else 0.0

        hour = bucket_ts.hour
        is_weekend = int(bucket_ts.weekday() >= 5)

        # suspicious URL indicators
        suspicious_urls = sum(
            1 for e in nginx_events
            if e.url and any(p in (e.url or "") for p in
                             [".env", "wp-admin", "phpmyadmin", ".git",
                              "passwd", ".php", "cmd=", "xmlrpc"])
        )

        records.append({
            "ip": ip,
            "bucket_ts": bucket_ts,
            "event_indices": indices,
            # ML features (must be numeric)
            "failed_login_count": failed_logins,
            "success_login_count": success_logins,
            "invalid_user_count": invalid_users,
            "port_probe_count": port_probes,
            "unique_usernames_tried": unique_usernames,
            "unique_ports_scanned": unique_ports,
            "request_rate": request_rate,
            "error_rate": error_rate,
            "avg_bytes": avg_bytes,
            "hour_of_day": hour,
            "is_weekend": is_weekend,
            "suspicious_url_count": suspicious_urls,
            "total_events": len(indices),
        })

    return records


FEATURE_COLS = [
    "failed_login_count",
    "success_login_count",
    "invalid_user_count",
    "port_probe_count",
    "unique_usernames_tried",
    "unique_ports_scanned",
    "request_rate",
    "error_rate",
    "avg_bytes",
    "hour_of_day",
    "is_weekend",
    "suspicious_url_count",
    "total_events",
]


def records_to_matrix(records: List[Dict[str, Any]]) -> np.ndarray:
    """Convert list of feature records to numpy matrix for ML."""
    if not records:
        return np.zeros((0, len(FEATURE_COLS)))
    rows = []
    for r in records:
        row = [float(r.get(col, 0)) for col in FEATURE_COLS]
        rows.append(row)
    return np.array(rows, dtype=np.float64)
