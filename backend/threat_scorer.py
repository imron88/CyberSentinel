"""
Map anomaly scores + event features → CVSS-style severity with human-readable
labels, descriptions, and remediation recommendations.
"""
from typing import Dict, Any
from models import ThreatEvent, LogEvent
from datetime import datetime, timezone


# ── thresholds ────────────────────────────────────────────────────────────────
CRITICAL_SCORE = -0.35
HIGH_SCORE     = -0.20
MEDIUM_SCORE   = -0.08


def _detect_pattern(record: Dict[str, Any]) -> str:
    """Heuristically determine the primary attack pattern from features."""
    fc = record.get("failed_login_count", 0)
    uu = record.get("unique_usernames_tried", 0)
    up = record.get("unique_ports_scanned", 0)
    pp = record.get("port_probe_count", 0)
    sb = record.get("avg_bytes", 0)
    su = record.get("suspicious_url_count", 0)
    er = record.get("error_rate", 0)

    if fc >= 20 and uu <= 3:
        return "brute_force"
    if uu >= 8 or (fc >= 10 and uu >= 5):
        return "credential_stuffing"
    if up >= 15 or pp >= 20:
        return "port_scan"
    if sb > 500_000:
        return "large_payload"
    if su >= 3 or er > 0.6:
        return "web_attack"
    return "anomaly"


_PATTERN_META = {
    "brute_force": {
        "label": "Brute Force Attack",
        "description": "Repeated failed authentication attempts from a single source IP indicate an automated brute-force attack targeting SSH credentials.",
        "recommendation": "Block source IP immediately via firewall. Enable fail2ban with a low threshold. Enforce key-based SSH authentication and disable password login.",
    },
    "credential_stuffing": {
        "label": "Credential Stuffing",
        "description": "Multiple different usernames attempted from the same IP in a short window, consistent with credential stuffing using leaked password databases.",
        "recommendation": "Block source IP. Implement rate limiting on authentication endpoints. Enable MFA. Monitor for successful logins from flagged IPs.",
    },
    "port_scan": {
        "label": "Port Scan Detected",
        "description": "Rapid connection attempts across many different ports from a single source, indicating network reconnaissance.",
        "recommendation": "Block IP at perimeter firewall. Review exposed services and close unused ports. Enable port-knocking or VPN for sensitive services.",
    },
    "large_payload": {
        "label": "Suspicious Large Payload",
        "description": "Abnormally large HTTP POST request detected, potentially indicating data exfiltration, file upload exploitation, or buffer overflow attempt.",
        "recommendation": "Inspect request body for malicious content. Enforce upload size limits. Check for unusual data egress patterns in logs.",
    },
    "web_attack": {
        "label": "Web Application Attack",
        "description": "Requests to sensitive paths (.env, admin panels, PHP shells) with high error rates indicate web application scanning or exploitation attempts.",
        "recommendation": "Enable WAF rules. Block scanning IPs. Audit and remove sensitive files from web root. Review error logs for successful exploitation.",
    },
    "anomaly": {
        "label": "Behavioral Anomaly",
        "description": "ML model detected unusual traffic patterns that deviate significantly from the baseline, requiring further investigation.",
        "recommendation": "Review full request history from this IP. Compare traffic volume and timing against baseline. Consider temporary rate limiting.",
    },
}


def score_threat(
    record: Dict[str, Any],
    anomaly_score: float,
    representative_event: LogEvent,
) -> ThreatEvent:
    """
    Build a ThreatEvent from a feature record and its ML anomaly score.
    """
    pattern = _detect_pattern(record)
    meta = _PATTERN_META.get(pattern, _PATTERN_META["anomaly"])

    # Severity mapping
    # Calibrate with pattern context
    effective_score = anomaly_score
    if pattern == "brute_force":
        effective_score = min(anomaly_score, -0.30)   # push toward CRITICAL
    elif pattern in ("credential_stuffing", "port_scan"):
        effective_score = min(anomaly_score, -0.18)   # push toward HIGH

    if effective_score <= CRITICAL_SCORE:
        severity = "CRITICAL"
    elif effective_score <= HIGH_SCORE:
        severity = "HIGH"
    elif effective_score <= MEDIUM_SCORE:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    ts = representative_event.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    return ThreatEvent(
        timestamp=ts,
        source_ip=record["ip"],
        username=representative_event.username,
        event_type=pattern,
        severity=severity,
        anomaly_score=round(float(anomaly_score), 4),
        label=meta["label"],
        description=meta["description"],
        recommendation=meta["recommendation"],
    )
