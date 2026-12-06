"""
In-memory log store service for Vervet.
Provides efficient querying and filtering of parsed network logs.
"""
from __future__ import annotations

from pathlib import Path
from threading import RLock
from typing import TYPE_CHECKING, Optional, Union
from datetime import datetime
from collections import defaultdict
from dataclasses import dataclass, replace
from itertools import chain
import logging

from api.parsers.zeek_parser import ZeekParser
from api.parsers.suricata_parser import SuricataParser
from api.parsers.unified import (
    Connection,
    DnsQuery,
    Alert,
    normalize_zeek_conn,
    normalize_zeek_dns,
    normalize_suricata_flow,
    normalize_suricata_dns,
    normalize_suricata_alert,
)
from api.models.suricata import SuricataAlert, SuricataFlow, SuricataDns

if TYPE_CHECKING:
    from api.services.unified_threat_engine import HostThreatProfile

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LogSnapshot:
    """Store state captured under one lock.

    Live ingest can append to the published lists after the snapshot is
    taken, so use the counts (or ``*_view``) rather than ``len()`` of the lists.
    """

    connections: list[Connection]
    dns_queries: list[DnsQuery]
    alerts: list[Alert]
    connection_count: int
    dns_query_count: int
    alert_count: int
    file_count: int
    total_records: int
    min_timestamp: Optional[datetime]
    max_timestamp: Optional[datetime]
    unique_src_ips: int
    unique_dst_ips: int

    @property
    def connections_view(self) -> list[Connection]:
        return self.connections[: self.connection_count]

    @property
    def dns_queries_view(self) -> list[DnsQuery]:
        return self.dns_queries[: self.dns_query_count]

    @property
    def alerts_view(self) -> list[Alert]:
        return self.alerts[: self.alert_count]

    def bounded(self) -> "LogSnapshot":
        """Copy of this snapshot whose lists stop at the captured counts.

        Pass this to code that reads ``.connections``, ``.dns_queries`` and
        ``.alerts`` directly, so later live appends stay out of its results.
        """
        return replace(
            self,
            connections=self.connections_view,
            dns_queries=self.dns_queries_view,
            alerts=self.alerts_view,
        )

    def stats(self) -> dict:
        """Ingestion stats in the shape /ingest endpoints return."""
        return {
            "file_count": self.file_count,
            "record_count": self.connection_count + self.dns_query_count + self.alert_count,
            "time_range": (
                self.min_timestamp.isoformat() if self.min_timestamp else None,
                self.max_timestamp.isoformat() if self.max_timestamp else None,
            ),
            "unique_src_ips": self.unique_src_ips,
            "unique_dst_ips": self.unique_dst_ips,
            "connections": self.connection_count,
            "dns_queries": self.dns_query_count,
            "alerts": self.alert_count,
        }


class LogStore:
    """
    In-memory store for parsed network logs.
    Stores connections, DNS queries, and alerts with efficient filtering.
    """

    def __init__(self):
        """Initialize empty log store."""
        self.connections: list[Connection] = []
        self.dns_queries: list[DnsQuery] = []
        self.alerts: list[Alert] = []

        self._data_lock = RLock()
        self._generation = 0
        self._threat_analysis: tuple[int, dict[str, HostThreatProfile]] | None = None
        # One buffer per reload in flight. Live appends made while a reload
        # parses are recorded here and carried into the dataset it publishes.
        self._reload_buffers: list[list[tuple[str, object]]] = []

        # Metadata
        self.file_count = 0
        self.total_records = 0
        self.min_timestamp: Optional[datetime] = None
        self.max_timestamp: Optional[datetime] = None

        # Index for fast IP lookups
        self._src_ip_index: dict[str, list[int]] = defaultdict(list)
        self._dst_ip_index: dict[str, list[int]] = defaultdict(list)

    @property
    def generation(self) -> int:
        """Version of the records used for analysis."""
        return self._generation

    def clear(self):
        """Clear all stored logs."""
        self._publish_logs([], [], [], file_count=0)
        logger.info("Log store cleared")

    def load_directory(self, directory_path: Union[str, Path]) -> dict:
        """
        Load all log files from a directory.

        Args:
            directory_path: Path to directory containing log files

        Returns:
            Dictionary with summary statistics:
            - file_count: Number of files processed
            - record_count: Total records loaded
            - time_range: (min_timestamp, max_timestamp)
            - unique_src_ips: Number of unique source IPs
            - unique_dst_ips: Number of unique destination IPs
        """
        directory_path = Path(directory_path)
        if not directory_path.exists():
            raise FileNotFoundError(f"Directory not found: {directory_path}")

        if not directory_path.is_dir():
            raise ValueError(f"Not a directory: {directory_path}")

        logger.info(f"Loading logs from directory: {directory_path}")
        pending = self.begin_reload()
        try:
            return self._load_directory_files(directory_path, pending)
        finally:
            self.cancel_reload(pending)

    def _load_directory_files(self, directory_path: Path, pending: list) -> dict:
        """Parse every supported log file, then publish the result."""
        connections: list[Connection] = []
        dns_queries: list[DnsQuery] = []
        alerts: list[Alert] = []
        files_processed = 0

        # Find all log files
        zeek_files = list(directory_path.glob("*.log.json")) + list(directory_path.glob("*.log"))
        suricata_files = list(directory_path.glob("eve.json"))

        # Process Zeek logs
        for file_path in zeek_files:
            try:
                log_type = ZeekParser.detect_log_type(file_path.name)

                if log_type == "conn":
                    for entry in ZeekParser.parse_file(file_path, log_type="conn"):
                        conn = normalize_zeek_conn(entry)
                        connections.append(conn)

                elif log_type == "dns":
                    for entry in ZeekParser.parse_file(file_path, log_type="dns"):
                        query = normalize_zeek_dns(entry)
                        dns_queries.append(query)

                # Other Zeek log types can be added here as needed
                else:
                    logger.debug(f"Skipping non-core Zeek log type: {log_type}")
                    continue

                files_processed += 1
                logger.info(f"Loaded {file_path.name}: {log_type}")

            except Exception as e:
                logger.error(f"Error loading {file_path}: {e}")
                continue

        # Process Suricata logs
        for file_path in suricata_files:
            try:
                for entry in SuricataParser.parse_file(file_path):
                    if isinstance(entry, SuricataFlow):
                        conn = normalize_suricata_flow(entry)
                        connections.append(conn)

                    elif isinstance(entry, SuricataDns):
                        query = normalize_suricata_dns(entry)
                        dns_queries.append(query)

                    elif isinstance(entry, SuricataAlert):
                        alert = normalize_suricata_alert(entry)
                        alerts.append(alert)

                files_processed += 1
                logger.info(f"Loaded {file_path.name}: suricata")

            except Exception as e:
                logger.error(f"Error loading {file_path}: {e}")
                continue

        stats = self._publish_logs(
            connections, dns_queries, alerts, file_count=files_processed, pending=pending
        )
        logger.info(
            "Loaded %s files, %s records. Time range: %s to %s",
            files_processed, stats["record_count"], *stats["time_range"],
        )
        return stats

    def replace_logs(
        self,
        connections: list[Connection],
        dns_queries: list[DnsQuery],
        alerts: list[Alert],
        *,
        file_count: int = 1,
        pending: Optional[list] = None,
    ) -> dict:
        """Replace stored records with parsed logs and return ingestion stats.

        Pass the buffer from ``begin_reload()`` (taken before parsing started)
        to keep records that live ingest appended while the logs were parsed.
        """
        return self._publish_logs(
            list(connections), list(dns_queries), list(alerts),
            file_count=file_count, pending=pending,
        )

    def begin_reload(self) -> list:
        """Start recording live appends for a reload that is about to parse."""
        pending: list[tuple[str, object]] = []
        with self._data_lock:
            self._reload_buffers.append(pending)
        return pending

    def cancel_reload(self, pending: list) -> None:
        """Stop recording for a reload. Safe to call after it published."""
        with self._data_lock:
            self._reload_buffers = [b for b in self._reload_buffers if b is not pending]

    def _publish_logs(
        self,
        connections: list[Connection],
        dns_queries: list[DnsQuery],
        alerts: list[Alert],
        *,
        file_count: int,
        pending: Optional[list] = None,
    ) -> dict:
        """Index a fresh dataset and publish it in one locked update."""
        src_ip_index: dict[str, list[int]] = defaultdict(list)
        dst_ip_index: dict[str, list[int]] = defaultdict(list)
        for index, conn in enumerate(connections):
            src_ip_index[conn.src_ip].append(index)
            dst_ip_index[conn.dst_ip].append(index)

        min_timestamp = max_timestamp = None
        for record in chain(connections, dns_queries, alerts):
            timestamp = record.timestamp
            if min_timestamp is None or timestamp < min_timestamp:
                min_timestamp = timestamp
            if max_timestamp is None or timestamp > max_timestamp:
                max_timestamp = timestamp

        with self._data_lock:
            if pending is not None:
                # Carry over live appends made while this dataset was parsed.
                self._reload_buffers = [b for b in self._reload_buffers if b is not pending]
                for kind, record in pending:
                    if kind == "conn":
                        index = len(connections)
                        connections.append(record)
                        src_ip_index[record.src_ip].append(index)
                        dst_ip_index[record.dst_ip].append(index)
                    elif kind == "dns":
                        dns_queries.append(record)
                    else:
                        alerts.append(record)
                    timestamp = record.timestamp
                    if min_timestamp is None or timestamp < min_timestamp:
                        min_timestamp = timestamp
                    if max_timestamp is None or timestamp > max_timestamp:
                        max_timestamp = timestamp
            record_count = len(connections) + len(dns_queries) + len(alerts)
            self.connections = connections
            self.dns_queries = dns_queries
            self.alerts = alerts
            self._src_ip_index = src_ip_index
            self._dst_ip_index = dst_ip_index
            self.file_count = file_count
            self.total_records = record_count
            self.min_timestamp = min_timestamp
            self.max_timestamp = max_timestamp
            self._generation += 1
            self._threat_analysis = None

        return {
            "file_count": file_count,
            "record_count": record_count,
            "time_range": (
                min_timestamp.isoformat() if min_timestamp else None,
                max_timestamp.isoformat() if max_timestamp else None,
            ),
            "unique_src_ips": len(src_ip_index),
            "unique_dst_ips": len(dst_ip_index),
            "connections": len(connections),
            "dns_queries": len(dns_queries),
            "alerts": len(alerts),
        }

    def _add_connection(self, conn: Connection):
        """Append one connection to the published dataset.

        Appending in place is safe for readers holding a snapshot: existing
        indices stay valid. Full reloads go through _publish_logs instead.
        """
        with self._data_lock:
            index = len(self.connections)
            self.connections.append(conn)
            for pending in self._reload_buffers:
                pending.append(("conn", conn))
            self._src_ip_index.setdefault(conn.src_ip, []).append(index)
            self._dst_ip_index.setdefault(conn.dst_ip, []).append(index)
            self._update_time_range(conn.timestamp)
            self.total_records += 1
            self._generation += 1
            self._threat_analysis = None

    def _add_dns_query(self, query: DnsQuery):
        """Append one DNS query to the published dataset."""
        with self._data_lock:
            self.dns_queries.append(query)
            for pending in self._reload_buffers:
                pending.append(("dns", query))
            self._update_time_range(query.timestamp)
            self.total_records += 1
            self._generation += 1
            self._threat_analysis = None

    def _add_alert(self, alert: Alert):
        """Append one alert to the published dataset."""
        with self._data_lock:
            self.alerts.append(alert)
            for pending in self._reload_buffers:
                pending.append(("alert", alert))
            self._update_time_range(alert.timestamp)
            self.total_records += 1
            self._generation += 1
            self._threat_analysis = None

    def _update_time_range(self, timestamp: datetime):
        """Update min/max timestamp range."""
        if self.min_timestamp is None or timestamp < self.min_timestamp:
            self.min_timestamp = timestamp
        if self.max_timestamp is None or timestamp > self.max_timestamp:
            self.max_timestamp = timestamp

    def get_connections(
        self,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        port: Optional[int] = None,
        proto: Optional[str] = None,
        service: Optional[str] = None,
        min_duration: Optional[float] = None,
        time_start: Optional[datetime] = None,
        time_end: Optional[datetime] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> list[Connection]:
        """
        Get connections with optional filters.

        Args:
            src_ip: Filter by source IP
            dst_ip: Filter by destination IP
            port: Filter by source or destination port
            proto: Filter by protocol
            service: Filter by service
            min_duration: Filter by minimum duration
            time_start: Filter by start time
            time_end: Filter by end time
            limit: Maximum number of results
            offset: Skip first N results

        Returns:
            List of matching connections
        """
        with self._data_lock:
            connections = self.connections
            src_ip_index = self._src_ip_index
            dst_ip_index = self._dst_ip_index

        # Use IP index for fast lookup if available
        if src_ip and not any([dst_ip, port, proto, service, min_duration, time_start, time_end]):
            indices = src_ip_index.get(src_ip, [])
            results = [connections[i] for i in indices]
        elif dst_ip and not any([src_ip, port, proto, service, min_duration, time_start, time_end]):
            indices = dst_ip_index.get(dst_ip, [])
            results = [connections[i] for i in indices]
        else:
            # Full scan with filters
            results = connections

            if src_ip:
                results = [c for c in results if c.src_ip == src_ip]
            if dst_ip:
                results = [c for c in results if c.dst_ip == dst_ip]
            if port:
                results = [c for c in results if c.src_port == port or c.dst_port == port]
            if proto:
                results = [c for c in results if c.proto == proto.lower()]
            if service:
                results = [c for c in results if c.service == service]
            if min_duration is not None:
                results = [c for c in results if c.duration and c.duration >= min_duration]
            if time_start:
                results = [c for c in results if c.timestamp >= time_start]
            if time_end:
                results = [c for c in results if c.timestamp <= time_end]

        # Apply pagination
        if offset:
            results = results[offset:]
        if limit:
            results = results[:limit]

        return results

    def get_dns_queries(
        self,
        src_ip: Optional[str] = None,
        query: Optional[str] = None,
        qtype: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> list[DnsQuery]:
        """
        Get DNS queries with optional filters.

        Args:
            src_ip: Filter by source IP
            query: Filter by query domain (substring match)
            qtype: Filter by query type
            limit: Maximum number of results
            offset: Skip first N results

        Returns:
            List of matching DNS queries
        """
        with self._data_lock:
            results = self.dns_queries

        if src_ip:
            results = [q for q in results if q.src_ip == src_ip]
        if query:
            results = [q for q in results if query.lower() in q.query.lower()]
        if qtype:
            results = [q for q in results if q.qtype == qtype]

        # Apply pagination
        if offset:
            results = results[offset:]
        if limit:
            results = results[:limit]

        return results

    def get_alerts(
        self,
        severity: Optional[int] = None,
        category: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> list[Alert]:
        """
        Get alerts with optional filters.

        Args:
            severity: Filter by severity level
            category: Filter by category
            limit: Maximum number of results
            offset: Skip first N results

        Returns:
            List of matching alerts
        """
        with self._data_lock:
            results = self.alerts

        if severity is not None:
            results = [a for a in results if a.severity == severity]
        if category:
            results = [a for a in results if category.lower() in a.category.lower()]

        # Apply pagination
        if offset:
            results = results[offset:]
        if limit:
            results = results[:limit]

        return results

    def get_time_range(self) -> tuple[Optional[datetime], Optional[datetime]]:
        """
        Get time range of loaded logs.

        Returns:
            Tuple of (min_timestamp, max_timestamp)
        """
        with self._data_lock:
            return (self.min_timestamp, self.max_timestamp)

    def get_unique_ips(self) -> dict[str, list[str]]:
        """
        Get lists of unique source and destination IPs.

        Returns:
            Dictionary with 'sources' and 'destinations' lists
        """
        with self._data_lock:
            return {
                "sources": list(self._src_ip_index),
                "destinations": list(self._dst_ip_index),
            }

    def snapshot(self) -> LogSnapshot:
        """Capture lists, counts and time range under one lock."""
        with self._data_lock:
            return LogSnapshot(
                connections=self.connections,
                dns_queries=self.dns_queries,
                alerts=self.alerts,
                connection_count=len(self.connections),
                dns_query_count=len(self.dns_queries),
                alert_count=len(self.alerts),
                file_count=self.file_count,
                total_records=self.total_records,
                min_timestamp=self.min_timestamp,
                max_timestamp=self.max_timestamp,
                unique_src_ips=len(self._src_ip_index),
                unique_dst_ips=len(self._dst_ip_index),
            )


# Global instance
log_store = LogStore()
