"""Lateral movement detection router."""
from fastapi import APIRouter
from api.config import settings
from api.services.lateral_movement import LATERAL_PORTS, lateral_detector
from api.services.log_store import log_store

router = APIRouter(prefix="/api/v1/lateral", tags=["lateral"])


@router.get("/detections")
async def list_detections():
    return {"detections": [d.to_dict() for d in lateral_detector.detections]}


@router.get("/stats")
async def lateral_stats():
    return lateral_detector.get_stats()


@router.post("/analyze")
def analyze():
    # Only lateral-service ports can produce a detection, so filter before
    # building the detector's dict rows instead of converting every connection.
    detections = lateral_detector.analyze([
        {
            "src_ip": conn.src_ip,
            "dst_ip": conn.dst_ip,
            "dst_port": conn.dst_port,
            "ts": conn.timestamp.isoformat(),
        }
        for conn in log_store.get_connections()
        if conn.dst_port in LATERAL_PORTS
    ])
    if not detections and settings.demo_mode:
        detections = lateral_detector.generate_demo_data()
    return {"status": "ok", "count": len(detections)}
