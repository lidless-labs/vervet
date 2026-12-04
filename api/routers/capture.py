"""
Live Capture Router - Start/stop/manage packet capture sessions.
"""
import time
from typing import Annotated, Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from api.dependencies.auth import api_key_auth
from api.services.live_capture import (
    MAX_CAPTURE_FILTER_LENGTH,
    MAX_CAPTURE_INTERFACE_LENGTH,
    MAX_CAPTURE_PACKETS,
    MAX_CAPTURE_SECONDS,
    LiveCaptureService,
)

router = APIRouter()

_capture_service: Optional[LiveCaptureService] = None


def _get_service() -> LiveCaptureService:
    global _capture_service
    if _capture_service is None:
        _capture_service = LiveCaptureService()
    return _capture_service


class StartCaptureRequest(BaseModel):
    interface: str = Field(default="any", max_length=MAX_CAPTURE_INTERFACE_LENGTH)
    filter: str = Field(default="", max_length=MAX_CAPTURE_FILTER_LENGTH)
    max_packets: int = Field(default=10_000, ge=1, le=MAX_CAPTURE_PACKETS)
    max_seconds: int = Field(default=300, ge=1, le=MAX_CAPTURE_SECONDS)


@router.get("/interfaces")
async def list_interfaces():
    """List available network interfaces for capture."""
    service = _get_service()
    return {"interfaces": await run_in_threadpool(service.get_interfaces)}


@router.post("/start")
async def start_capture(req: StartCaptureRequest, _: Annotated[str, Depends(api_key_auth)] = ""):
    """Start a live packet capture session."""
    service = _get_service()

    interfaces = []
    if req.interface != "any":
        interfaces = await run_in_threadpool(service.get_interfaces)

    # Check the limit after interface discovery so there is no await before starting.
    active = [s for s in service.list_sessions() if s.status == "running"]
    if len(active) >= 3:
        raise HTTPException(status_code=429, detail="Max 3 concurrent captures. Stop one first.")

    if req.interface != "any" and not any(
        interface["name"] == req.interface for interface in interfaces
    ):
        raise HTTPException(status_code=400, detail="Unknown capture interface")

    session = service.start_capture(
        interface=req.interface,
        capture_filter=req.filter,
        max_packets=req.max_packets,
        max_seconds=req.max_seconds,
    )

    return _serialize_session(session)


@router.post("/stop/{session_id}")
async def stop_capture(session_id: str, _: Annotated[str, Depends(api_key_auth)] = ""):
    """Stop a running capture session."""
    service = _get_service()
    session = service.stop_capture(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")
    return _serialize_session(session)


@router.get("/sessions")
async def list_captures():
    """List all capture sessions."""
    service = _get_service()
    sessions = service.list_sessions()
    return {
        "sessions": [_serialize_session(s) for s in sessions],
        "active_count": sum(1 for s in sessions if s.status == "running"),
    }


@router.get("/sessions/{session_id}")
async def get_capture(session_id: str):
    """Get details of a specific capture session."""
    service = _get_service()
    session = service.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")
    return _serialize_session(session)


@router.post("/ingest/{session_id}")
async def ingest_capture(session_id: str, _: Annotated[str, Depends(api_key_auth)] = ""):
    """Ingest a stopped capture into the analysis pipeline (uses existing PCAP ingest)."""
    service = _get_service()
    session = service.get_session(session_id)

    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")
    if session.status == "running":
        raise HTTPException(status_code=400, detail="Stop the capture first")

    pcap_path = service.get_pcap_path(session_id)
    if not pcap_path:
        raise HTTPException(status_code=404, detail="PCAP file not found")

    # Return the path for the frontend to call /api/ingest/pcap
    return {
        "session_id": session_id,
        "pcap_path": pcap_path,
        "file_size_bytes": session.file_size_bytes,
        "packet_count": session.packet_count,
        "message": "Use POST /api/v1/ingest/pcap with this file to analyze",
    }


@router.delete("/sessions/{session_id}")
async def delete_capture(session_id: str, _: Annotated[str, Depends(api_key_auth)] = ""):
    """Delete a capture session and its files."""
    service = _get_service()
    session = service.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")
    if session.status == "running":
        service.stop_capture(session_id)
    service.cleanup(session_id)
    return {"message": "Capture session deleted", "session_id": session_id}


def _serialize_session(session) -> dict:
    return {
        "session_id": session.session_id,
        "interface": session.interface,
        "capture_filter": session.capture_filter,
        "started_at": session.started_at,
        "stopped_at": session.stopped_at,
        "duration_seconds": round(
            (session.stopped_at or time.time()) - session.started_at, 1
        ) if session.started_at else 0,
        "pcap_path": session.pcap_path,
        "packet_count": session.packet_count,
        "file_size_bytes": session.file_size_bytes,
        "status": session.status,
        "pid": session.pid,
        "error": session.error,
    }


