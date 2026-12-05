"""
Ingest router for loading log files into Vervet.
Provides endpoints for loading directories of Zeek and Suricata logs.
"""
from fastapi import APIRouter, HTTPException, status, Depends, UploadFile, File
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from collections import deque
from pathlib import Path
from threading import Event, Timer
from time import monotonic
from typing import Optional, Annotated
import logging
import json
import uuid
import shutil
import subprocess
import tempfile

from api.services.log_store import log_store
from api.dependencies.auth import api_key_auth
from api.config import is_production, settings
from api.parsers.pcap_converter import (
    PacketTreeRequired,
    TSHARK_FIELDS,
    convert_tshark_fields,
    convert_tshark_json_lines,
)

logger = logging.getLogger(__name__)

router = APIRouter()

PCAP_MAX_SIZE_BYTES = 100 * 1024 * 1024
PCAP_TEMP_ROOT = Path(tempfile.gettempdir()) / "bro_hunter_pcaps"
TSHARK_TIMEOUT = 300
TSHARK_STDERR_LIMIT = 64 * 1024


def _stream_tshark(command, convert, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(command, TSHARK_TIMEOUT)

    # Redirect stderr to a file so it cannot fill a pipe while stdout is read.
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=errors, text=True,
    ) as process:
        timed_out = Event()

        def read_errors():
            errors.seek(0)
            return errors.read(TSHARK_STDERR_LIMIT).decode(errors="replace").strip()

        def kill_on_timeout():
            if process.poll() is None:
                timed_out.set()
                process.kill()

        timer = Timer(max(0, deadline - monotonic()), kill_on_timeout)
        timer.start()
        try:
            parse_error = None
            try:
                records = convert(process.stdout)
            except json.JSONDecodeError as exc:
                parse_error = exc
                deque(process.stdout, maxlen=0)

            if process.wait():
                detail = read_errors()
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Failed to parse PCAP with tshark: {detail or 'unknown error'}",
                )
            if parse_error is not None:
                raise parse_error
            return records
        finally:
            timer.cancel()
            timer.join()
            if process.poll() is None:
                process.kill()
            if timed_out.is_set():
                # Keep tshark's diagnostic, which a pending 400 would otherwise carry.
                detail = read_errors()
                if detail:
                    logger.warning("tshark timed out: %s", detail)
                raise subprocess.TimeoutExpired(command, TSHARK_TIMEOUT, stderr=detail)


def _read_pcap(path: Path):
    deadline = monotonic() + TSHARK_TIMEOUT
    tshark = ["tshark", "-r", str(path)]
    fields = ["-T", "fields", "-E", "header=n", "-E", "separator=/t",
              "-E", "occurrence=a", "-E", "aggregator=,"]
    for name in TSHARK_FIELDS:
        fields.extend(("-e", name))

    try:
        return _stream_tshark(tshark + fields, convert_tshark_fields, deadline)
    except PacketTreeRequired:
        pass

    # Preserve legacy top-level layer and duplicate-key handling for nested
    # dissection. Keep only the protocols the converter consumes.
    tree = ["-T", "json", "-j", "frame ip ipv6 tcp udp icmp dns"]
    return _stream_tshark(tshark + tree, convert_tshark_json_lines, deadline)


class IngestDirectoryRequest(BaseModel):
    """Request model for directory ingestion."""

    path: str = Field(..., description="Absolute path to directory containing log files")


class IngestDirectoryResponse(BaseModel):
    """Response model for directory ingestion."""

    success: bool = Field(..., description="Whether ingestion succeeded")
    message: str = Field(..., description="Status message")
    stats: dict = Field(..., description="Ingestion statistics")


class IngestStats(BaseModel):
    """Detailed ingestion statistics."""

    file_count: int = Field(..., description="Number of files processed")
    record_count: int = Field(..., description="Total records loaded")
    time_range: tuple[Optional[str], Optional[str]] = Field(
        ..., description="Time range of loaded logs (min, max)"
    )
    unique_src_ips: int = Field(..., description="Number of unique source IPs")
    unique_dst_ips: int = Field(..., description="Number of unique destination IPs")
    connections: int = Field(..., description="Number of connections loaded")
    dns_queries: int = Field(..., description="Number of DNS queries loaded")
    alerts: int = Field(..., description="Number of alerts loaded")


def _validate_path(path: str) -> Path:
    """
    Validate and normalize path to prevent directory traversal attacks.

    Args:
        path: User-provided path string

    Returns:
        Normalized Path object

    Raises:
        HTTPException: If path is outside allowed root or is a symlink
    """
    if is_production() and not settings.log_root:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Set VERVET_LOG_ROOT before using directory ingestion in production.",
        )

    # Resolve to absolute path, following symlinks
    resolved = Path(path).resolve()

    # Check if it's a symlink (security: could point outside allowed root)
    if Path(path).is_symlink():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Symbolic links are not allowed for security reasons",
        )

    # If log root is configured, enforce it
    if settings.log_root:
        log_root = Path(settings.log_root).resolve()

        # Ensure path is within allowed root
        try:
            resolved.relative_to(log_root)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: path must be within {log_root}",
            )

    return resolved


def _current_store_stats(file_count: int = 1) -> dict:
    """Build ingestion stats payload aligned with /ingest/directory."""
    return {
        "file_count": file_count,
        "record_count": len(log_store.connections) + len(log_store.dns_queries) + len(log_store.alerts),
        "time_range": (
            log_store.min_timestamp.isoformat() if log_store.min_timestamp else None,
            log_store.max_timestamp.isoformat() if log_store.max_timestamp else None,
        ),
        "unique_src_ips": len(log_store._src_ip_index),
        "unique_dst_ips": len(log_store._dst_ip_index),
        "connections": len(log_store.connections),
        "dns_queries": len(log_store.dns_queries),
        "alerts": len(log_store.alerts),
    }


@router.post(
    "/directory",
    response_model=IngestDirectoryResponse,
    summary="Ingest log directory",
    description="Load all Zeek and Suricata log files from a directory into memory for analysis",
)
async def ingest_directory(
    request: IngestDirectoryRequest,
    _: Annotated[str, Depends(api_key_auth)],
) -> IngestDirectoryResponse:
    """
    Load log files from a directory.

    This endpoint:
    1. Clears existing data
    2. Scans directory for Zeek (*.log.json) and Suricata (eve.json) files
    3. Parses and loads all supported log types
    4. Returns summary statistics

    Args:
        request: Directory path to ingest

    Returns:
        Ingestion summary with file count, record count, time range, and unique IPs

    Raises:
        HTTPException: If directory not found or ingestion fails
    """
    try:
        # Validate path to prevent traversal attacks
        validated_path = _validate_path(request.path)
        logger.info(f"Starting directory ingestion: {validated_path}")

        # Load directory
        stats = await run_in_threadpool(log_store.load_directory, str(validated_path))

        logger.info(f"Ingestion complete: {stats}")

        return IngestDirectoryResponse(
            success=True,
            message=f"Successfully loaded {stats['file_count']} files with {stats['record_count']} records",
            stats=stats,
        )

    except HTTPException:
        raise

    except FileNotFoundError as e:
        logger.error(f"Directory not found: {e}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )

    except ValueError as e:
        logger.error(f"Invalid directory path: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    except Exception as e:
        logger.error(f"Ingestion failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Ingestion failed: {str(e)}",
        )


@router.post(
    "/pcap",
    response_model=IngestDirectoryResponse,
    summary="Ingest PCAP file",
    description="Upload a .pcap/.pcapng file, convert via tshark, and load into memory",
)
async def ingest_pcap(
    _: Annotated[str, Depends(api_key_auth)],
    file: UploadFile = File(...),
) -> IngestDirectoryResponse:
    """Upload and ingest a single packet capture file."""
    if shutil.which("tshark") is None:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="tshark is not installed on this server. Install Wireshark/tshark to enable PCAP ingestion.",
        )

    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Only .pcap and .pcapng are supported.",
        )

    ingest_dir = PCAP_TEMP_ROOT / str(uuid.uuid4())
    ingest_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = ingest_dir / f"upload{suffix}"

    try:
        size = 0
        with pcap_path.open("wb") as f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > PCAP_MAX_SIZE_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail="PCAP file exceeds maximum allowed size of 100MB.",
                    )
                f.write(chunk)

        try:
            connections, dns_queries, alerts = await run_in_threadpool(_read_pcap, pcap_path)
        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=status.HTTP_408_REQUEST_TIMEOUT,
                detail="tshark processing timed out after 300 seconds. The PCAP may be too large.",
            )

        log_store.replace_logs(connections, dns_queries, alerts)

        stats = _current_store_stats(file_count=1)
        return IngestDirectoryResponse(
            success=True,
            message=f"Successfully loaded 1 file with {stats['record_count']} records",
            stats=stats,
        )

    except json.JSONDecodeError as e:
        logger.error("Invalid tshark JSON output", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not decode tshark output: {e}",
        ) from e
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"PCAP ingestion failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"PCAP ingestion failed: {e!s}",
        ) from e
    finally:
        await file.close()
        shutil.rmtree(ingest_dir, ignore_errors=True)


@router.post(
    "/clear",
    summary="Clear log store",
    description="Clear all loaded logs from memory",
)
async def clear_logs(
    _: Annotated[str, Depends(api_key_auth)],
) -> dict:
    """
    Clear all loaded logs from the in-memory store.

    Returns:
        Success message
    """
    try:
        log_store.clear()
        logger.info("Log store cleared")

        return {
            "success": True,
            "message": "Log store cleared successfully",
        }

    except Exception as e:
        logger.error(f"Failed to clear log store: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to clear logs: {str(e)}",
        )


@router.get(
    "/status",
    summary="Get ingestion status",
    description="Get current status of the log store (loaded data summary)",
)
async def get_status(
    _: Annotated[str, Depends(api_key_auth)],
) -> dict:
    """
    Get current log store status.

    Returns:
        Dictionary with store statistics
    """
    time_range = log_store.get_time_range()

    return {
        "loaded": log_store.total_records > 0,
        "file_count": log_store.file_count,
        "total_records": log_store.total_records,
        "connections": len(log_store.connections),
        "dns_queries": len(log_store.dns_queries),
        "alerts": len(log_store.alerts),
        "time_range": {
            "start": time_range[0].isoformat() if time_range[0] else None,
            "end": time_range[1].isoformat() if time_range[1] else None,
        },
        "unique_ips": {
            "sources": len(log_store._src_ip_index),
            "destinations": len(log_store._dst_ip_index),
        },
    }
