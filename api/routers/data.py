"""
Data router for querying loaded network logs.
Provides endpoints for connections, DNS queries, alerts, and summaries.
"""
from fastapi import APIRouter, Query, HTTPException, status, Depends
from pydantic import BaseModel, Field
from typing import Optional, Annotated, Literal
from datetime import datetime
from collections import Counter
import heapq
import logging

from api.services.log_store import log_store
from api.services.unified_threat_engine import UnifiedThreatEngine
from api.services.timeline_builder import build_timeline
from api.models.threat import ThreatLevel
from api.parsers.unified import Connection
from api.dependencies.auth import api_key_auth

logger = logging.getLogger(__name__)

router = APIRouter()
# Higher is more severe, so a descending sort lists critical first.
SEVERITY_RANK = {level: len(ThreatLevel) - index for index, level in enumerate(ThreatLevel)}


class ConnectionsResponse(BaseModel):
    """Response model for connections query."""

    total: int = Field(..., description="Total matching connections")
    limit: int = Field(..., description="Page size")
    offset: int = Field(..., description="Page offset")
    connections: list[Connection] = Field(..., description="Connection data")


class ConnectionHostThreat(BaseModel):
    level: ThreatLevel
    score: float
    indicators: list[str]
    mitre_techniques: list[str]
    detection_count: int


class CorrelatedConnectionsResponse(ConnectionsResponse):
    host_threats: dict[str, ConnectionHostThreat]


def _correlate_connections(
    connections: list[Connection],
    search: str,
    severity: ThreatLevel | None,
    sort: str,
    direction: str,
    limit: int,
    offset: int,
) -> CorrelatedConnectionsResponse:
    """Filter and sort using source-host evidence before selecting a page."""
    profiles = UnifiedThreatEngine(log_store).analyze_all()
    threats = {
        ip: ConnectionHostThreat(
            level=profile.threat_level,
            score=profile.score,
            indicators=list(dict.fromkeys(indicator.value for indicator in profile.all_indicators)),
            mitre_techniques=sorted(profile.mitre_techniques),
            detection_count=(
                profile.alert_count + profile.beacon_count
                + profile.dns_threat_count + profile.long_connection_count
            ),
        )
        for ip, profile in profiles.items()
    }
    unmatched = ConnectionHostThreat(
        level=ThreatLevel.INFO, score=0.0, indicators=[], mitre_techniques=[], detection_count=0,
    )
    rows = [(connection, threats.get(connection.src_ip, unmatched)) for connection in connections]
    if severity:
        rows = [(connection, threat) for connection, threat in rows if threat.level == severity]

    query = search.strip().casefold()
    if query:
        rows = [
            (connection, threat) for connection, threat in rows
            if any(query in value.casefold() for value in (
                connection.src_ip, connection.dst_ip, *threat.indicators, *threat.mitre_techniques,
            ))
        ]

    sort_keys = {
        "level": lambda row: SEVERITY_RANK[row[1].level],
        "entity": lambda row: (row[0].src_ip, row[0].dst_ip),
        "score": lambda row: row[1].score,
        "occurrences": lambda row: row[1].detection_count,
        "last_seen": lambda row: row[0].timestamp.timestamp(),
    }
    rows.sort(key=sort_keys[sort], reverse=direction == "desc")
    page = rows[offset:offset + limit]
    return CorrelatedConnectionsResponse(
        connections=[connection for connection, _ in page],
        host_threats={
            connection.src_ip: threat
            for connection, threat in page if connection.src_ip in threats
        },
        total=len(rows),
        limit=limit,
        offset=offset,
    )


class SummaryResponse(BaseModel):
    """Response model for summary statistics."""

    total_connections: int = Field(..., description="Total connections in store")
    unique_src_ips: int = Field(..., description="Unique source IP addresses")
    unique_dst_ips: int = Field(..., description="Unique destination IP addresses")
    time_range: dict = Field(..., description="Time range of data")
    protocol_breakdown: dict[str, int] = Field(..., description="Protocol distribution")
    service_breakdown: dict[str, int] = Field(..., description="Service distribution")
    top_sources: list[dict] = Field(..., description="Top source IPs by connection count")
    top_destinations: list[dict] = Field(..., description="Top destination IPs by connection count")


@router.get(
    "/connections",
    response_model=CorrelatedConnectionsResponse | ConnectionsResponse,
    summary="Get connections",
    description="Query network connections with optional filters and pagination",
)
async def get_connections(
    _: Annotated[str, Depends(api_key_auth)],
    src_ip: Optional[str] = Query(None, description="Filter by source IP address"),
    dst_ip: Optional[str] = Query(None, description="Filter by destination IP address"),
    port: Optional[int] = Query(None, ge=1, le=65535, description="Filter by source or destination port"),
    proto: Optional[str] = Query(None, description="Filter by protocol (tcp/udp/icmp)"),
    service: Optional[str] = Query(None, description="Filter by detected service"),
    min_duration: Optional[float] = Query(None, ge=0, description="Filter by minimum duration (seconds)"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum results per page"),
    offset: int = Query(0, ge=0, le=100000, description="Number of results to skip"),
    correlate: bool = Query(False, description="Join source-host threat context"),
    search: str = Query("", max_length=256),
    severity: ThreatLevel | None = None,
    sort: Literal["level", "entity", "score", "occurrences", "last_seen"] = "score",
    direction: Literal["asc", "desc"] = "desc",
) -> ConnectionsResponse:
    """
    Get network connections with optional filters.

    Supports filtering by:
    - Source/destination IP
    - Port (source or destination)
    - Protocol (tcp/udp/icmp)
    - Service name
    - Minimum duration

    Results are paginated with configurable limit and offset.

    Args:
        src_ip: Source IP address filter
        dst_ip: Destination IP address filter
        port: Port number filter
        proto: Protocol filter
        service: Service name filter
        min_duration: Minimum duration filter
        limit: Page size (1-1000)
        offset: Page offset

    Returns:
        Paginated list of connections
    """
    # Most of these parameters rank by source-host threat context, which only
    # the correlated path computes. Reject them instead of ignoring them.
    # Sorting by last_seen needs only the connection timestamp, so it is also
    # allowed without correlation.
    uncorrelated_sort = sort == "last_seen" or (sort == "score" and direction == "desc")
    if not correlate and (search or severity or not uncorrelated_sort):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="search, severity, sort and direction require correlate=true "
            "(except sort=last_seen)",
        )

    try:
        if correlate:
            matches = log_store.get_connections(
                src_ip=src_ip, dst_ip=dst_ip, port=port, proto=proto,
                service=service, min_duration=min_duration,
            )
            return _correlate_connections(matches, search, severity, sort, direction, limit, offset)

        if sort == "last_seen":
            matches = log_store.get_connections(
                src_ip=src_ip, dst_ip=dst_ip, port=port, proto=proto,
                service=service, min_duration=min_duration,
            )
            # Select only the requested page instead of sorting every match.
            pick = heapq.nlargest if direction == "desc" else heapq.nsmallest
            page = pick(offset + limit, matches, key=lambda c: c.timestamp)[offset:]
            return ConnectionsResponse(
                total=len(matches), limit=limit, offset=offset, connections=page,
            )

        connections = log_store.get_connections(
            src_ip=src_ip,
            dst_ip=dst_ip,
            port=port,
            proto=proto,
            service=service,
            min_duration=min_duration,
            limit=limit,
            offset=offset,
        )

        # Get total count (without pagination)
        total = len(
            log_store.get_connections(
                src_ip=src_ip,
                dst_ip=dst_ip,
                port=port,
                proto=proto,
                service=service,
                min_duration=min_duration,
            )
        )

        return ConnectionsResponse(
            total=total,
            limit=limit,
            offset=offset,
            connections=connections,
        )

    except Exception as e:
        logger.error(f"Error querying connections: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Query failed: {str(e)}",
        )


@router.get(
    "/summary",
    response_model=SummaryResponse,
    summary="Get data summary",
    description="Get summary statistics for all loaded network data",
)
async def get_summary(
    _: Annotated[str, Depends(api_key_auth)],
) -> SummaryResponse:
    """
    Get summary statistics for loaded data.

    Returns aggregate statistics including:
    - Total connections
    - Unique source/destination IPs
    - Time range
    - Protocol breakdown
    - Service breakdown
    - Top talkers (sources and destinations)

    Returns:
        Summary statistics dictionary
    """
    try:
        snap = log_store.snapshot()
        connections = snap.connections_view

        # Calculate protocol breakdown
        proto_counter = Counter(conn.proto for conn in connections)
        protocol_breakdown = dict(proto_counter)

        # Calculate service breakdown
        service_counter = Counter(
            conn.service for conn in connections if conn.service
        )
        service_breakdown = dict(service_counter.most_common(10))

        # Calculate top sources
        src_counter = Counter(conn.src_ip for conn in connections)
        top_sources = [
            {"ip": ip, "count": count}
            for ip, count in src_counter.most_common(10)
        ]

        # Calculate top destinations
        dst_counter = Counter(conn.dst_ip for conn in connections)
        top_destinations = [
            {"ip": ip, "count": count}
            for ip, count in dst_counter.most_common(10)
        ]

        return SummaryResponse(
            total_connections=snap.connection_count,
            unique_src_ips=snap.unique_src_ips,
            unique_dst_ips=snap.unique_dst_ips,
            time_range={
                "start": snap.min_timestamp.isoformat() if snap.min_timestamp else None,
                "end": snap.max_timestamp.isoformat() if snap.max_timestamp else None,
            },
            protocol_breakdown=protocol_breakdown,
            service_breakdown=service_breakdown,
            top_sources=top_sources,
            top_destinations=top_destinations,
        )

    except Exception as e:
        logger.error(f"Error generating summary: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Summary generation failed: {str(e)}",
        )


@router.get(
    "/dns",
    summary="Get DNS queries",
    description="Query DNS queries with optional filters",
)
async def get_dns_queries(
    _: Annotated[str, Depends(api_key_auth)],
    src_ip: Optional[str] = Query(None, description="Filter by source IP address"),
    query: Optional[str] = Query(None, description="Filter by domain name (substring)"),
    qtype: Optional[str] = Query(None, description="Filter by query type (A, AAAA, etc.)"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum results per page"),
    offset: int = Query(0, ge=0, le=100000, description="Number of results to skip"),
) -> dict:
    """
    Get DNS queries with optional filters.

    Args:
        src_ip: Source IP address filter
        query: Domain name substring filter
        qtype: Query type filter
        limit: Page size
        offset: Page offset

    Returns:
        Paginated list of DNS queries
    """
    try:
        dns_queries = log_store.get_dns_queries(
            src_ip=src_ip,
            query=query,
            qtype=qtype,
            limit=limit,
            offset=offset,
        )

        # Get total count
        total = len(
            log_store.get_dns_queries(
                src_ip=src_ip,
                query=query,
                qtype=qtype,
            )
        )

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "queries": [q.dict() for q in dns_queries],
        }

    except Exception as e:
        logger.error(f"Error querying DNS: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Query failed: {str(e)}",
        )


@router.get(
    "/alerts",
    summary="Get security alerts",
    description="Query Suricata IDS alerts with optional filters",
)
async def get_alerts(
    _: Annotated[str, Depends(api_key_auth)],
    severity: Optional[int] = Query(None, ge=1, le=3, description="Filter by severity (1=high, 3=low)"),
    category: Optional[str] = Query(None, description="Filter by alert category"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum results per page"),
    offset: int = Query(0, ge=0, le=100000, description="Number of results to skip"),
) -> dict:
    """
    Get IDS alerts with optional filters.

    Args:
        severity: Severity level filter (1=high, 2=medium, 3=low)
        category: Alert category filter
        limit: Page size
        offset: Page offset

    Returns:
        Paginated list of alerts
    """
    try:
        alerts = log_store.get_alerts(
            severity=severity,
            category=category,
            limit=limit,
            offset=offset,
        )

        # Get total count
        total = len(
            log_store.get_alerts(
                severity=severity,
                category=category,
            )
        )

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "alerts": [a.dict() for a in alerts],
        }

    except Exception as e:
        logger.error(f"Error querying alerts: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Query failed: {str(e)}",
        )


@router.get(
    "/timeline",
    summary="Get timeline data",
    description="Get unified chronological timeline for network and threat events",
)
async def get_timeline(
    _: Annotated[str, Depends(api_key_auth)],
    limit: int = Query(100, ge=1, le=500, description="Maximum events"),
    offset: int = Query(0, ge=0, le=100000, description="Pagination offset"),
    severity_min: Optional[str] = Query(None, description="Minimum severity: info|low|medium|high|critical"),
    src_ip: Optional[str] = Query(None, description="Filter by source IP"),
    dst_ip: Optional[str] = Query(None, description="Filter by destination IP"),
    time_start: Optional[datetime] = Query(None, description="Start time (ISO-8601)"),
    time_end: Optional[datetime] = Query(None, description="End time (ISO-8601)"),
) -> dict:
    """Get merged connection/DNS/alert/threat narrative timeline."""
    try:
        threat_engine = UnifiedThreatEngine(log_store)
        events, total_count = build_timeline(
            log_store,
            threat_engine,
            {
                "limit": limit,
                "offset": offset,
                "severity_min": severity_min,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "time_start": time_start,
                "time_end": time_end,
            },
        )

        return {
            "total": total_count,
            "limit": limit,
            "offset": offset,
            "events": [event.model_dump() for event in events],
        }

    except Exception as e:
        logger.error(f"Error generating timeline: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Timeline generation failed: {str(e)}",
        )
