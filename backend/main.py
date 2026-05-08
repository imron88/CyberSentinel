"""
CyberSentinel — FastAPI main application
Provides REST endpoints + WebSocket real-time alerts
"""
import asyncio
import os
import random
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

import database
import geo_lookup
import log_generator
import log_parser
import feature_extractor
import ml_engine
import threat_scorer
from models import (
    AnalyzeRequest,
    AnalyzeResponse,
    AttackerInfo,
    StatsResponse,
    ThreatEvent,
)
from websocket_manager import manager

# ── paths ─────────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(__file__)
LOG_DIR = os.path.join(BASE_DIR, "..", "logs")
AUTH_LOG = os.path.join(LOG_DIR, "auth.log")
ACCESS_LOG = os.path.join(LOG_DIR, "access.log")

# Global ML model reference
_model = None


# ── startup ───────────────────────────────────────────────────────────────────

async def _bootstrap() -> None:
    """Generate logs → parse → extract features → train/load ML model → seed DB."""
    global _model

    await database.init_db()

    # Generate synthetic logs if they don't exist or are empty
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(AUTH_LOG) or os.path.getsize(AUTH_LOG) < 100:
        print("[main] Generating synthetic logs…")
        log_generator.generate_logs()

    # Parse both log files
    auth_events = log_parser.parse_file(AUTH_LOG, "auth")
    access_events = log_parser.parse_file(ACCESS_LOG, "access")
    all_events = auth_events + access_events
    print(f"[main] Parsed {len(all_events)} log events")

    # Persist events to DB
    if all_events:
        await database.insert_events(all_events)

    # Feature extraction + ML
    records = feature_extractor.extract_features(all_events)
    X = feature_extractor.records_to_matrix(records)
    print(f"[main] Extracted {len(records)} feature records")

    if X.shape[0] >= 10:
        _model = ml_engine.load_or_train(X)
        predictions, scores = ml_engine.score(_model, X)

        threats: list[ThreatEvent] = []
        for i, (pred, score_val) in enumerate(zip(predictions, scores)):
            if pred == -1:   # anomaly
                record = records[i]
                # pick the first event from this bucket as representative
                rep_idx = record["event_indices"][0]
                rep_event = all_events[rep_idx]
                threat = threat_scorer.score_threat(record, float(score_val), rep_event)
                threats.append(threat)

        print(f"[main] Detected {len(threats)} threats")

        # Geo-enrich threats
        if threats:
            enriched = await geo_lookup.enrich_threats(threats)
            await database.insert_threats(enriched)
    else:
        print("[main] Not enough data to train ML model")

    # Start background broadcaster
    asyncio.create_task(_alert_broadcaster())
    print("[main] CyberSentinel ready [OK]")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await _bootstrap()
    yield


# ── app ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="CyberSentinel API",
    description="AI-Powered Threat Detection Dashboard",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/api/events", response_model=List[dict])
async def get_events(limit: int = Query(100, ge=1, le=1000)):
    """Return recent log events."""
    return await database.fetch_events(limit)


@app.get("/api/threats", response_model=List[dict])
async def get_threats(
    severity: Optional[str] = Query(None, description="Filter by severity level"),
    limit: int = Query(200, ge=1, le=1000),
):
    """Return threat events, optionally filtered by severity."""
    valid = {"LOW", "MEDIUM", "HIGH", "CRITICAL", None}
    if severity and severity.upper() not in valid:
        raise HTTPException(status_code=400, detail=f"Invalid severity. Use: LOW, MEDIUM, HIGH, CRITICAL")
    return await database.fetch_threats(severity, limit)


@app.get("/api/stats", response_model=dict)
async def get_stats():
    """Return aggregate statistics."""
    return await database.fetch_stats()


@app.get("/api/top-attackers", response_model=List[dict])
async def get_top_attackers():
    """Return top 5 attacker IPs ranked by threat count."""
    return await database.fetch_top_attackers(5)


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_logs(req: AnalyzeRequest):
    """
    Analyze a provided list of log lines (or re-run on stored logs).
    Returns detected threats.
    """
    global _model

    if req.log_lines:
        events = log_parser.parse_lines(req.log_lines, req.log_type or "auth")
    else:
        # re-analyze stored logs
        auth_events = log_parser.parse_file(AUTH_LOG, "auth")
        access_events = log_parser.parse_file(ACCESS_LOG, "access")
        events = auth_events + access_events

    if not events:
        return AnalyzeResponse(events_processed=0, threats_found=0, results=[])

    records = feature_extractor.extract_features(events)
    X = feature_extractor.records_to_matrix(records)

    if X.shape[0] < 2:
        return AnalyzeResponse(events_processed=len(events), threats_found=0, results=[])

    if _model is None:
        _model = ml_engine.load_or_train(X)

    predictions, scores = ml_engine.score(_model, X)
    threats: list[ThreatEvent] = []
    for i, (pred, score_val) in enumerate(zip(predictions, scores)):
        if pred == -1:
            record = records[i]
            rep_event = events[record["event_indices"][0]]
            threat = threat_scorer.score_threat(record, float(score_val), rep_event)
            threats.append(threat)

    if threats:
        enriched = await geo_lookup.enrich_threats(threats)
        await database.insert_threats(enriched)
        # broadcast new CRITICAL/HIGH threats
        for t in enriched:
            sev = t.get("severity") if isinstance(t, dict) else t.severity
            if sev in ("CRITICAL", "HIGH"):
                await manager.broadcast({"type": "alert", "threat": t})

    return AnalyzeResponse(
        events_processed=len(events),
        threats_found=len(threats),
        results=threats,
    )


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "CyberSentinel", "model_loaded": _model is not None}


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    """Stream CRITICAL/HIGH alerts to connected clients."""
    await manager.connect(websocket)
    try:
        while True:
            # keep-alive ping; actual broadcasts come from _alert_broadcaster
            await asyncio.sleep(30)
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
    except Exception:
        await manager.disconnect(websocket)


# ── background broadcaster ────────────────────────────────────────────────────

async def _alert_broadcaster() -> None:
    """
    Every 3 seconds, pull the most recent CRITICAL/HIGH threat from DB
    and broadcast it to all WebSocket clients — simulating a live feed.
    """
    severity_cycle = ["CRITICAL", "HIGH", "CRITICAL", "HIGH", "MEDIUM"]
    idx = 0
    while True:
        await asyncio.sleep(3)
        if manager.connection_count == 0:
            continue
        try:
            sev = severity_cycle[idx % len(severity_cycle)]
            idx += 1
            rows = await database.fetch_threats(sev, limit=50)
            if rows:
                chosen = random.choice(rows)
                # update timestamp to now for realism
                chosen["timestamp"] = datetime.now(timezone.utc).isoformat()
                await manager.broadcast({"type": "alert", "threat": chosen})
        except Exception as e:
            print(f"[broadcaster] Error: {e}")
