"""SQLite persistence for metadata-only SecureWork AI security events."""
from __future__ import annotations

import logging
import os
import uuid
from pathlib import Path

from app.security.ids_service import SecurityEvent
from app.database.manager import database_connection, initialize_database
from app.security.test_isolation import assert_safe_in_tests

logger = logging.getLogger(__name__)

DEFAULT_EVENT_DB_PATH = (
    Path(os.environ.get(
        "SECUREWORK_EVENT_DB_PATH",
        str(Path(__file__).resolve().parents[2] / "data" / "security_events.db"),
    ))
)


class SecurityEventStore:
    """Persist and retrieve security events without storing packet payloads."""

    def __init__(self, database_path: str | Path = DEFAULT_EVENT_DB_PATH) -> None:
        self.database_path = assert_safe_in_tests(database_path, purpose="event database")

    def initialize(self) -> None:
        """Create or migrate the database using the centralized schema manager."""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        initialize_database(self.database_path)

    def save_event(self, event: SecurityEvent) -> int:
        """Save one event and return its database ID."""
        if not isinstance(event, SecurityEvent):
            raise TypeError("event must be a SecurityEvent instance.")

        self.initialize()

        with database_connection(self.database_path) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO security_events (
                        timestamp, severity, prediction, attack_probability,
                        source_ip, destination_ip, source_port, destination_port,
                        protocol, flow_duration, packet_count, byte_count,
                        flow_id, message, event_uid, category, event_source, detection_method
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'network', 'legacy', 'legacy')
                    """,
                    (
                        event.timestamp,
                        event.severity,
                        event.prediction,
                        event.attack_probability,
                        event.source_ip,
                        event.destination_ip,
                        event.source_port,
                        event.destination_port,
                        event.protocol,
                        event.flow_duration,
                        event.packet_count,
                        event.byte_count,
                        event.flow_id,
                        event.message,
                        uuid.uuid4().hex,
                    ),
                )
                return int(cursor.lastrowid)

    def save_detection_event(self, event: SecurityEvent) -> int:
        """Save an IDS result with provenance and transactionally open an alert."""
        if not isinstance(event, SecurityEvent):
            raise TypeError("event must be a SecurityEvent instance.")
        if event.attack_probability is not None and not 0.0 <= event.attack_probability <= 1.0:
            raise ValueError("attack_probability must be between zero and one")
        self.initialize()
        with database_connection(self.database_path) as connection, connection:
            existing = connection.execute(
                "SELECT id FROM security_events WHERE flow_id=? AND prediction=? AND detection_method='ml_qualified'",
                (event.flow_id, event.prediction),
            ).fetchone()
            if existing:
                return int(existing[0])
            cursor = connection.execute(
                """INSERT INTO security_events(timestamp,severity,prediction,attack_probability,
                source_ip,destination_ip,source_port,destination_port,protocol,flow_duration,
                packet_count,byte_count,flow_id,message,event_uid,category,event_source,detection_method)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'network','ids','ml_qualified')""",
                (event.timestamp,event.severity,event.prediction,event.attack_probability,event.source_ip,
                 event.destination_ip,event.source_port,event.destination_port,event.protocol,event.flow_duration,
                 event.packet_count,event.byte_count,event.flow_id,event.message,uuid.uuid4().hex),
            )
            event_id = int(cursor.lastrowid)
            if event.severity == "SUSPICIOUS":
                severity = "high" if (event.attack_probability or 0) >= .9 else "medium"
                now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
                alert = connection.execute(
                    "INSERT INTO intrusion_alerts(event_id,dedupe_key,severity,title,created_at_utc,updated_at_utc) VALUES(?,?,?,?,?,?)",
                    (event_id,f"event:{event_id}",severity,"Intrusion signal detected",now,now),
                )
                connection.execute("INSERT INTO alert_status_history(alert_id,new_status,occurred_at_utc) VALUES(?,'new',?)",(alert.lastrowid,now))
            return event_id

    def get_recent_events(self, limit: int = 100) -> tuple[SecurityEvent, ...]:
        """Return recent events, newest first."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")

        self.initialize()

        with database_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT timestamp, severity, prediction, attack_probability,
                       source_ip, destination_ip, source_port, destination_port,
                       protocol, flow_duration, packet_count, byte_count,
                       flow_id, message
                FROM security_events
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return tuple(SecurityEvent(*row) for row in rows)
