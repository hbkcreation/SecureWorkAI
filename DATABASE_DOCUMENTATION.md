# Desktop SQLite design

Schema 5 uses 26 application tables. The diagram and SQL below came from an empty migrated database. SQLite internal objects and optional obsolete migration markers are excluded. Each line represents a declared foreign key. An optional reference can be null. The definitions below specify the exact uniqueness and deletion constraints.

- db_migration_history records the sequence. PRAGMA user_version selects the current version. db_audit mirrors operations into audit_records through a trigger. Historical summaries can have incomplete attribution.
- identity_state selects the credential authority. users, roles, permissions, user_roles and role_permissions define access. sessions and authentication_history separate current bearer digests from login evidence.
- devices and device_identifiers link to device_activity, device_policies and device_policy_decisions. monitoring_sessions and network_flows store metadata.
- security_events and intrusion_alerts retain detection evidence. alert_assignments, alert_status_history, alert_notes and alert_notifications capture incident response and delivery state.
- maintenance_settings and maintenance_history store policy, deadlines and outcomes. Snapshot files and manifests live separately under data/db_backups.

## Relationships

```mermaid
erDiagram
    alert_assignments {
        INTEGER assignment_id PK
        INTEGER alert_id FK
        INTEGER assigned_to FK
        INTEGER actor_user_id FK
        TEXT occurred_at_utc
    }
    alert_notes {
        INTEGER note_id PK
        INTEGER alert_id FK
        INTEGER actor_user_id FK
        TEXT occurred_at_utc
        TEXT note
    }
    alert_notifications {
        INTEGER notification_id PK
        INTEGER alert_id FK
        TEXT channel
        TEXT requested_at_utc
        TEXT attempted_at_utc
        TEXT delivery_status
        INTEGER attempt_count
        TEXT diagnostic_code
        TEXT dedupe_key
    }
    alert_status_history {
        INTEGER history_id PK
        INTEGER alert_id FK
        TEXT old_status
        TEXT new_status
        INTEGER actor_user_id FK
        TEXT occurred_at_utc
        TEXT reason
    }
    audit_records {
        INTEGER audit_id PK
        TEXT occurred_at_utc
        INTEGER actor_user_id FK
        TEXT action
        TEXT object_type
        TEXT object_id
        TEXT outcome
        TEXT details_json
    }
    authentication_history {
        INTEGER authentication_id PK
        INTEGER user_id FK
        TEXT normalized_username
        TEXT occurred_at_utc
        TEXT outcome
        TEXT reason_code
    }
    db_audit {
        INTEGER id PK
        TEXT timestamp
        TEXT action
        INTEGER affected
        TEXT details
    }
    db_migration_history {
        INTEGER version PK
        TEXT name
        TEXT applied_at_utc
        TEXT checksum
    }
    device_activity {
        INTEGER activity_id PK
        INTEGER device_id FK
        TEXT activity_type
        TEXT occurred_at_utc
        INTEGER actor_user_id FK
        TEXT details_json
    }
    device_identifiers {
        INTEGER identifier_id PK
        INTEGER device_id FK
        TEXT identifier_type
        TEXT identifier_hash
        TEXT first_seen_at_utc
        TEXT last_seen_at_utc
    }
    device_policies {
        INTEGER policy_id PK
        TEXT policy_key
        TEXT target_type
        TEXT target_value
        TEXT decision
        INTEGER priority
        INTEGER active
        TEXT created_at_utc
        TEXT updated_at_utc
        INTEGER created_by FK
        INTEGER updated_by FK
    }
    device_policy_decisions {
        INTEGER decision_id PK
        INTEGER device_id FK
        INTEGER policy_id FK
        TEXT result
        TEXT reason_code
        TEXT enforcement_status
        TEXT decided_at_utc
        INTEGER actor_user_id FK
    }
    devices {
        INTEGER device_id PK
        TEXT classification
        TEXT display_name
        TEXT trust_status
        TEXT restriction_status
        TEXT connection_status
        TEXT first_seen_at_utc
        TEXT last_seen_at_utc
        TEXT created_at_utc
        TEXT updated_at_utc
        INTEGER created_by FK
    }
    identity_state {
        INTEGER singleton PK
        TEXT active_source
        TEXT activated_at_utc
        TEXT credential_backup_name
    }
    intrusion_alerts {
        INTEGER alert_id PK
        INTEGER event_id FK
        TEXT dedupe_key
        TEXT source_type
        TEXT rule_id
        TEXT severity
        TEXT title
        TEXT description
        TEXT status
        INTEGER assigned_to FK
        TEXT created_at_utc
        TEXT updated_at_utc
        TEXT resolution_reason
        TEXT source_ip
        TEXT destination_ip
    }
    maintenance_history {
        INTEGER id PK
        TEXT occurred_at_utc
        INTEGER actor_id FK
        TEXT operation
        TEXT outcome
        TEXT details
    }
    maintenance_settings {
        INTEGER id PK
        INTEGER backup_enabled
        INTEGER interval_hours
        TEXT last_success
        TEXT next_backup
        TEXT last_failure
        TEXT retention_days
        INTEGER auto_cleanup
        TEXT next_cleanup
    }
    monitoring_sessions {
        TEXT monitoring_session_id PK
        INTEGER device_id FK
        TEXT interface_hash
        TEXT interface_label
        TEXT started_at_utc
        TEXT ended_at_utc
        TEXT status
        TEXT stop_reason
        INTEGER packet_count
        INTEGER flow_count
        INTEGER dropped_flow_count
        TEXT error_code
        INTEGER started_by FK
    }
    network_flows {
        TEXT flow_id PK
        TEXT monitoring_session_id FK
        TEXT source_ip
        TEXT destination_ip
        INTEGER source_port
        INTEGER destination_port
        TEXT protocol
        INTEGER packet_count
        INTEGER byte_count
        TEXT first_seen_at_utc
        TEXT last_seen_at_utc
        REAL duration_seconds
        INTEGER event_id FK
    }
    permissions {
        INTEGER permission_id PK
        TEXT permission_key
        TEXT description
    }
    role_permissions {
        INTEGER role_id PK, FK
        INTEGER permission_id PK, FK
    }
    roles {
        INTEGER role_id PK
        TEXT role_key
        TEXT description
    }
    security_events {
        INTEGER id PK
        TEXT timestamp
        TEXT severity
        TEXT prediction
        REAL attack_probability
        TEXT source_ip
        TEXT destination_ip
        INTEGER source_port
        INTEGER destination_port
        TEXT protocol
        REAL flow_duration
        INTEGER packet_count
        INTEGER byte_count
        TEXT flow_id
        TEXT message
        TEXT event_uid
        TEXT category
        TEXT event_source
        TEXT rule_id
        INTEGER device_id FK
        TEXT monitoring_session_id FK
        TEXT network_flow_id FK
        TEXT detection_method
    }
    sessions {
        INTEGER session_id PK
        INTEGER user_id FK
        TEXT token_hash
        TEXT created_at_utc
        TEXT last_activity_at_utc
        TEXT expires_at_utc
        TEXT reauthenticated_at_utc
        TEXT revoked_at_utc
        INTEGER user_session_version
    }
    user_roles {
        INTEGER user_id PK, FK
        INTEGER role_id PK, FK
        TEXT granted_at_utc
        INTEGER granted_by FK
    }
    users {
        INTEGER user_id PK
        TEXT username
        TEXT normalized_username
        TEXT password_hash
        TEXT status
        TEXT created_at_utc
        TEXT updated_at_utc
        TEXT last_login_at_utc
        TEXT password_changed_at_utc
        INTEGER failed_login_count
        TEXT locked_until_utc
        INTEGER session_version
    }
    users |o--o{ alert_assignments : "actor_user_id"
    users |o--o{ alert_assignments : "assigned_to"
    intrusion_alerts ||--o{ alert_assignments : "alert_id"
    users |o--o{ alert_notes : "actor_user_id"
    intrusion_alerts ||--o{ alert_notes : "alert_id"
    intrusion_alerts ||--o{ alert_notifications : "alert_id"
    users |o--o{ alert_status_history : "actor_user_id"
    intrusion_alerts ||--o{ alert_status_history : "alert_id"
    users |o--o{ audit_records : "actor_user_id"
    users |o--o{ authentication_history : "user_id"
    users |o--o{ device_activity : "actor_user_id"
    devices |o--o{ device_activity : "device_id"
    devices ||--o{ device_identifiers : "device_id"
    users |o--o{ device_policies : "updated_by"
    users |o--o{ device_policies : "created_by"
    users |o--o{ device_policy_decisions : "actor_user_id"
    device_policies |o--o{ device_policy_decisions : "policy_id"
    devices |o--o{ device_policy_decisions : "device_id"
    users |o--o{ devices : "created_by"
    users |o--o{ intrusion_alerts : "assigned_to"
    security_events |o--o{ intrusion_alerts : "event_id"
    users |o--o{ maintenance_history : "actor_id"
    users |o--o{ monitoring_sessions : "started_by"
    devices |o--o{ monitoring_sessions : "device_id"
    security_events |o--o{ network_flows : "event_id"
    monitoring_sessions ||--o{ network_flows : "monitoring_session_id"
    permissions ||--o{ role_permissions : "permission_id"
    roles ||--o{ role_permissions : "role_id"
    network_flows |o--o{ security_events : "network_flow_id"
    monitoring_sessions |o--o{ security_events : "monitoring_session_id"
    devices |o--o{ security_events : "device_id"
    users ||--o{ sessions : "user_id"
    users |o--o{ user_roles : "granted_by"
    roles ||--o{ user_roles : "role_id"
    users ||--o{ user_roles : "user_id"
```

## Exact definitions

The migration manager also inserts the initial roles, permission grants, default policies, authentication authority and disabled maintenance settings. The SQL below is a reference. Use the setup command for initialization.

```sql
CREATE TABLE alert_assignments (
            assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            assigned_to INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL
        );

CREATE TABLE alert_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL,
            note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 4000)
        );

CREATE TABLE alert_notifications (
            notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            channel TEXT NOT NULL CHECK(channel IN ('email','in_app')),
            requested_at_utc TEXT NOT NULL,
            attempted_at_utc TEXT,
            delivery_status TEXT NOT NULL CHECK(delivery_status IN ('queued','attempted','accepted','confirmed','failed','skipped')),
            attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count BETWEEN 0 AND 3),
            diagnostic_code TEXT,
            dedupe_key TEXT NOT NULL UNIQUE
        );

CREATE TABLE alert_status_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            old_status TEXT,
            new_status TEXT NOT NULL CHECK(new_status IN ('new','acknowledged','investigation','resolved','false_positive')),
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL,
            reason TEXT
        );

CREATE TABLE audit_records (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 100),
            object_type TEXT NOT NULL CHECK(length(object_type) BETWEEN 1 AND 80),
            object_id TEXT,
            outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure')),
            details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json))
        );

CREATE TABLE authentication_history (
            authentication_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            normalized_username TEXT NOT NULL,
            occurred_at_utc TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','locked')),
            reason_code TEXT NOT NULL
        );

CREATE TABLE db_audit (
        id INTEGER PRIMARY KEY,
        timestamp TEXT NOT NULL,
        action TEXT NOT NULL CHECK(length(action) > 0),
        affected INTEGER NOT NULL CHECK(affected >= 0),
        details TEXT);

CREATE TABLE db_migration_history (
        version INTEGER PRIMARY KEY CHECK(version > 0),
        name TEXT NOT NULL,
        applied_at_utc TEXT NOT NULL,
        checksum TEXT NOT NULL);

CREATE TABLE device_activity (
            activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            activity_type TEXT NOT NULL CHECK(activity_type IN ('registered','connected','disconnected','trust_changed','restriction_changed','policy_decision')),
            occurred_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json))
        );

CREATE TABLE device_identifiers (
            identifier_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
            identifier_type TEXT NOT NULL CHECK(identifier_type IN ('windows_pnp','interface_guid','mac_address','application_id')),
            identifier_hash TEXT NOT NULL CHECK(length(identifier_hash)=64),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            UNIQUE(identifier_type, identifier_hash)
        );

CREATE TABLE device_policies (
            policy_id INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_key TEXT NOT NULL UNIQUE CHECK(length(policy_key) BETWEEN 1 AND 100),
            target_type TEXT NOT NULL CHECK(target_type IN ('default','device','classification')),
            target_value TEXT NOT NULL CHECK(length(target_value) BETWEEN 1 AND 200),
            decision TEXT NOT NULL CHECK(decision IN ('allow','restrict','block')),
            priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 0 AND 1000000),
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            created_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            updated_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        );

CREATE TABLE device_policy_decisions (
            decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            policy_id INTEGER REFERENCES device_policies(policy_id) ON DELETE SET NULL,
            result TEXT NOT NULL CHECK(result IN ('allow','restrict','block')),
            reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 100),
            enforcement_status TEXT NOT NULL DEFAULT 'application_recorded' CHECK(enforcement_status IN ('application_recorded','os_enforced','not_enforced')),
            decided_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        );

CREATE TABLE devices (
            device_id INTEGER PRIMARY KEY AUTOINCREMENT,
            classification TEXT NOT NULL DEFAULT 'unknown' CHECK(classification IN ('unknown','network_adapter','removable_storage','workstation','mobile','other')),
            display_name TEXT,
            trust_status TEXT NOT NULL DEFAULT 'untrusted' CHECK(trust_status IN ('untrusted','trusted')),
            restriction_status TEXT NOT NULL DEFAULT 'restricted' CHECK(restriction_status IN ('unrestricted','restricted','blocked')),
            connection_status TEXT NOT NULL DEFAULT 'disconnected' CHECK(connection_status IN ('connected','disconnected','unknown')),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            created_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        );

CREATE TABLE identity_state (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            active_source TEXT NOT NULL CHECK(active_source IN ('legacy','database')),
            activated_at_utc TEXT,
            credential_backup_name TEXT
        );

CREATE TABLE intrusion_alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER REFERENCES security_events(id) ON DELETE RESTRICT,
            dedupe_key TEXT NOT NULL UNIQUE CHECK(length(dedupe_key) BETWEEN 1 AND 200),
            source_type TEXT NOT NULL DEFAULT 'event' CHECK(source_type IN ('event','rule','manual')),
            rule_id TEXT,
            severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
            title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','acknowledged','investigation','resolved','false_positive')),
            assigned_to INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            resolution_reason TEXT
        , source_ip TEXT, destination_ip TEXT);

CREATE TABLE maintenance_history(
        id INTEGER PRIMARY KEY, occurred_at_utc TEXT NOT NULL, actor_id INTEGER REFERENCES users(user_id),
        operation TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL CHECK(json_valid(details)));

CREATE TABLE maintenance_settings(
        id INTEGER PRIMARY KEY CHECK(id=1), backup_enabled INTEGER NOT NULL DEFAULT 0 CHECK(backup_enabled IN (0,1)),
        interval_hours INTEGER NOT NULL DEFAULT 24 CHECK(interval_hours BETWEEN 1 AND 8760),
        last_success TEXT, next_backup TEXT, last_failure TEXT,
        retention_days TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(retention_days)),
        auto_cleanup INTEGER NOT NULL DEFAULT 0 CHECK(auto_cleanup IN (0,1)), next_cleanup TEXT);

CREATE TABLE monitoring_sessions (
            monitoring_session_id TEXT PRIMARY KEY CHECK(length(monitoring_session_id) BETWEEN 1 AND 64),
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            interface_hash TEXT CHECK(interface_hash IS NULL OR length(interface_hash)=64),
            interface_label TEXT,
            started_at_utc TEXT NOT NULL,
            ended_at_utc TEXT,
            status TEXT NOT NULL CHECK(status IN ('starting','running','stopped','failed')),
            stop_reason TEXT,
            packet_count INTEGER NOT NULL DEFAULT 0 CHECK(packet_count >= 0),
            flow_count INTEGER NOT NULL DEFAULT 0 CHECK(flow_count >= 0),
            dropped_flow_count INTEGER NOT NULL DEFAULT 0 CHECK(dropped_flow_count >= 0),
            error_code TEXT,
            started_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            CHECK(ended_at_utc IS NULL OR ended_at_utc >= started_at_utc)
        );

CREATE TABLE network_flows (
            flow_id TEXT PRIMARY KEY CHECK(length(flow_id) BETWEEN 1 AND 64),
            monitoring_session_id TEXT NOT NULL REFERENCES monitoring_sessions(monitoring_session_id) ON DELETE CASCADE,
            source_ip TEXT NOT NULL CHECK(length(source_ip) BETWEEN 1 AND 45),
            destination_ip TEXT NOT NULL CHECK(length(destination_ip) BETWEEN 1 AND 45),
            source_port INTEGER CHECK(source_port IS NULL OR source_port BETWEEN 0 AND 65535),
            destination_port INTEGER CHECK(destination_port IS NULL OR destination_port BETWEEN 0 AND 65535),
            protocol TEXT NOT NULL CHECK(length(protocol) BETWEEN 1 AND 32),
            packet_count INTEGER NOT NULL CHECK(packet_count > 0),
            byte_count INTEGER NOT NULL CHECK(byte_count >= 0),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            duration_seconds REAL NOT NULL CHECK(duration_seconds >= 0),
            event_id INTEGER REFERENCES security_events(id) ON DELETE SET NULL,
            CHECK(last_seen_at_utc >= first_seen_at_utc)
        );

CREATE TABLE permissions (
            permission_id INTEGER PRIMARY KEY,
            permission_key TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL
        );

CREATE TABLE role_permissions (
            role_id INTEGER NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
            permission_id INTEGER NOT NULL REFERENCES permissions(permission_id) ON DELETE CASCADE,
            PRIMARY KEY(role_id, permission_id)
        );

CREATE TABLE roles (
            role_id INTEGER PRIMARY KEY,
            role_key TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL
        );

CREATE TABLE security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL, severity TEXT NOT NULL, prediction TEXT NOT NULL,
        attack_probability REAL, source_ip TEXT NOT NULL, destination_ip TEXT NOT NULL,
        source_port INTEGER, destination_port INTEGER, protocol TEXT NOT NULL,
        flow_duration REAL NOT NULL, packet_count INTEGER NOT NULL, byte_count INTEGER NOT NULL,
        flow_id TEXT NOT NULL, message TEXT NOT NULL, "event_uid" TEXT, "category" TEXT NOT NULL DEFAULT 'network', "event_source" TEXT NOT NULL DEFAULT 'legacy', "rule_id" TEXT, "device_id" INTEGER REFERENCES devices(device_id) ON DELETE SET NULL, "monitoring_session_id" TEXT REFERENCES monitoring_sessions(monitoring_session_id) ON DELETE SET NULL, "network_flow_id" TEXT REFERENCES network_flows(flow_id) ON DELETE SET NULL, "detection_method" TEXT NOT NULL DEFAULT 'legacy');

CREATE TABLE sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            created_at_utc TEXT NOT NULL,
            last_activity_at_utc TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            reauthenticated_at_utc TEXT NOT NULL,
            revoked_at_utc TEXT,
            user_session_version INTEGER NOT NULL CHECK(user_session_version >= 0),
            CHECK(expires_at_utc > created_at_utc)
        );

CREATE TABLE user_roles (
            user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            role_id INTEGER NOT NULL REFERENCES roles(role_id) ON DELETE RESTRICT,
            granted_at_utc TEXT NOT NULL,
            granted_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            PRIMARY KEY(user_id, role_id)
        );

CREATE TABLE users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            normalized_username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','inactive','locked')),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            last_login_at_utc TEXT,
            password_changed_at_utc TEXT NOT NULL,
            failed_login_count INTEGER NOT NULL DEFAULT 0 CHECK(failed_login_count >= 0),
            locked_until_utc TEXT,
            session_version INTEGER NOT NULL DEFAULT 0 CHECK(session_version >= 0)
        );

CREATE INDEX alert_event ON intrusion_alerts(event_id);

CREATE INDEX flow_event ON network_flows(event_id);

CREATE INDEX idx_alert_assignment_alert_time ON alert_assignments(alert_id,occurred_at_utc DESC);

CREATE INDEX idx_alert_history_alert_time ON alert_status_history(alert_id,occurred_at_utc DESC);

CREATE INDEX idx_alert_notes_alert_time ON alert_notes(alert_id,occurred_at_utc DESC);

CREATE INDEX idx_alert_notifications_alert_time ON alert_notifications(alert_id,requested_at_utc DESC);

CREATE INDEX idx_audit_actor_time ON audit_records(actor_user_id,occurred_at_utc DESC);

CREATE INDEX idx_audit_object ON audit_records(object_type,object_id,occurred_at_utc DESC);

CREATE INDEX idx_audit_time ON audit_records(occurred_at_utc DESC,audit_id DESC);

CREATE INDEX idx_auth_history_time ON authentication_history(occurred_at_utc DESC);

CREATE INDEX idx_auth_history_user_time ON authentication_history(user_id, occurred_at_utc DESC);

CREATE INDEX idx_device_activity_device_time ON device_activity(device_id, occurred_at_utc DESC);

CREATE INDEX idx_device_activity_time ON device_activity(occurred_at_utc DESC);

CREATE INDEX idx_device_identifiers_device ON device_identifiers(device_id);

CREATE INDEX idx_device_policies_match ON device_policies(active, target_type, target_value, priority DESC);

CREATE INDEX idx_device_policy_decisions_device_time ON device_policy_decisions(device_id, decided_at_utc DESC);

CREATE INDEX idx_device_policy_decisions_policy_time ON device_policy_decisions(policy_id, decided_at_utc DESC);

CREATE INDEX idx_devices_classification ON devices(classification, trust_status, restriction_status);

CREATE INDEX idx_devices_state_seen ON devices(connection_status, last_seen_at_utc DESC);

CREATE INDEX idx_intrusion_alert_severity_time ON intrusion_alerts(severity,created_at_utc DESC);

CREATE INDEX idx_intrusion_alert_status_time ON intrusion_alerts(status,created_at_utc DESC);

CREATE INDEX idx_monitoring_sessions_started ON monitoring_sessions(started_at_utc DESC);

CREATE INDEX idx_monitoring_sessions_status ON monitoring_sessions(status, started_at_utc DESC);

CREATE INDEX idx_network_flows_destination_first ON network_flows(destination_ip, first_seen_at_utc DESC);

CREATE INDEX idx_network_flows_protocol_first ON network_flows(protocol, first_seen_at_utc DESC);

CREATE INDEX idx_network_flows_session_first ON network_flows(monitoring_session_id, first_seen_at_utc DESC);

CREATE INDEX idx_network_flows_source_first ON network_flows(source_ip, first_seen_at_utc DESC);

CREATE INDEX idx_security_events_category_time ON security_events(category,timestamp DESC,id DESC);

CREATE INDEX idx_security_events_severity_time ON security_events(severity,timestamp DESC,id DESC);

CREATE INDEX idx_security_events_timestamp ON security_events(timestamp DESC, id DESC);

CREATE UNIQUE INDEX idx_security_events_uid ON security_events(event_uid);

CREATE INDEX idx_sessions_user_active ON sessions(user_id, revoked_at_utc, expires_at_utc);

CREATE INDEX idx_user_roles_role ON user_roles(role_id);

CREATE INDEX idx_users_status ON users(status, normalized_username);

CREATE INDEX maintenance_time ON maintenance_history(occurred_at_utc DESC);

CREATE TRIGGER trg_db_audit_to_audit_records AFTER INSERT ON db_audit BEGIN
        INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,object_id,outcome,details_json)
        SELECT NEW.timestamp,(SELECT user_id FROM users WHERE user_id=coalesce(
                   json_extract(d,'$.actor_user_id'),json_extract(d,'$.user_id'))),
               substr(NEW.action,1,100),coalesce(json_extract(d,'$.object_type'),
                   CASE WHEN json_extract(d,'$.target_user_id') IS NOT NULL THEN 'user' ELSE 'application_operation' END),
               CAST(coalesce(json_extract(d,'$.object_id'),json_extract(d,'$.target_user_id'),
                   json_extract(d,'$.backup_id')) AS TEXT),
               CASE WHEN NEW.action LIKE '%denied%' OR json_extract(d,'$.outcome')='denied' THEN 'denied'
                    WHEN NEW.action LIKE '%fail%' OR NEW.action='authentication_locked'
                         OR json_extract(d,'$.outcome')='failure' THEN 'failure' ELSE 'success' END,'{}'
        FROM (SELECT CASE WHEN json_valid(NEW.details) THEN NEW.details ELSE '{}' END AS d);
    END;

CREATE TRIGGER trg_security_event_audit AFTER INSERT ON security_events BEGIN
        INSERT INTO audit_records(occurred_at_utc,action,object_type,object_id,outcome,details_json)
        VALUES(NEW.timestamp,'security_event.record','security_event',CAST(NEW.id AS TEXT),'success',
               json_object('category',NEW.category,'source',NEW.event_source,'method',NEW.detection_method,'rule_id',NEW.rule_id));
    END;
```

See [administration](docs/DATABASE_ADMINISTRATION.md), [retention](docs/DATA_RETENTION.md) and [migration](docs/PRODUCTION_MIGRATION_GUIDE.md).
