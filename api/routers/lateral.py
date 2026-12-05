"""Lateral movement detection router."""
from fastapi import APIRouter
from api.config import settings
from api.services.lateral_movement import lateral_detector
from api.services.log_store import log_store

router = APIRouter(prefix="/api/v1/lateral", tags=["lateral"])


@router.get("/detections")
async def list_detections():
    return {"detections": [d.to_dict() for d in lateral_detector.detections]}


@router.get("/stats")
async def lateral_stats():
    return lateral_detector.get_stats()


@router.post("/analyze")
async def analyze():
    detections = lateral_detector.analyze([
        {
            "src_ip": conn.src_ip,
            "dst_ip": conn.dst_ip,
            "dst_port": conn.dst_port,
            "ts": conn.timestamp.isoformat(),
        }
        for conn in log_store.get_connections()
    ])
    if not detections and settings.demo_mode:
        detections = lateral_detector.generate_demo_data()
    return {"status": "ok", "count": len(detections)}
