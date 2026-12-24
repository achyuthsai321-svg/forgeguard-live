"""initial schema
Revision ID: 0001
Revises:
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
def upgrade() -> None:
     role = sa.Enum("admin", "analyst", "viewer", name="role")
     agent_status = sa.Enum("healthy", "stale", "offline", "revoked", name="agentstatus")
     incident_status = sa.Enum("open", "investigating", "resolved", "false_positive", name="incidentstatus")
     op.create_table(
          "users",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("email", sa.String(255), nullable=False, unique=True),
          sa.Column("password_hash", sa.String(255), nullable=False),
          sa.Column("role", role, nullable=False),
          sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.true()),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "enrollment_tokens",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
          sa.Column("label", sa.String(255), nullable=False, server_default=""),
          sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
          sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
          sa.Column("used_at", sa.DateTime(timezone=True)),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "agents",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("hostname", sa.String(255), nullable=False, index=True),
          sa.Column("os_name", sa.String(100), nullable=False),
          sa.Column("os_version", sa.String(100), nullable=False),
          sa.Column("agent_version", sa.String(50), nullable=False),
          sa.Column("status", agent_status, nullable=False),
          sa.Column("last_heartbeat_at", sa.DateTime(timezone=True)),
          sa.Column("last_queue_depth", sa.Integer, nullable=False, server_default="0"),
          sa.Column("revoked_at", sa.DateTime(timezone=True)),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "agent_tokens",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("agents.id"), nullable=False, index=True),
          sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
          sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
          sa.Column("revoked_at", sa.DateTime(timezone=True)),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "seen_events",
          sa.Column("event_id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False, index=True),
          sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False, index=True),
     )
     op.create_table(
          "incidents",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("agents.id"), nullable=False, index=True),
          sa.Column("title", sa.String(255), nullable=False),
          sa.Column("description", sa.Text, nullable=False),
          sa.Column("rule_id", sa.String(100), nullable=False, index=True),
          sa.Column("severity", sa.String(20), nullable=False, index=True),
          sa.Column("status", incident_status, nullable=False),
          sa.Column("event_count", sa.Integer, nullable=False, server_default="1"),
          sa.Column("first_event_at", sa.DateTime(timezone=True), nullable=False),
          sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=False),
          sa.Column("assigned_to", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
          sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_index("ix_incident_group", "incidents", ["agent_id", "rule_id", "status"])
     op.create_table(
          "response_actions",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("incident_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("incidents.id"), nullable=False, index=True),
          sa.Column("requested_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
          sa.Column("action_type", sa.String(50), nullable=False),
          sa.Column("mode", sa.String(20), nullable=False, server_default="simulated"),
          sa.Column("output", sa.Text, nullable=False, server_default=""),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "notifications",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("incident_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("incidents.id"), nullable=False),
          sa.Column("channel", sa.String(30), nullable=False),
          sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
          sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
          sa.Column("last_error", sa.Text, nullable=False, server_default=""),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "anomaly_scores",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("agents.id"), nullable=False, index=True),
          sa.Column("score", sa.Float, nullable=False),
          sa.Column("features", sa.JSON, nullable=False),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
     op.create_table(
          "audit_log",
          sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
          sa.Column("actor", sa.String(255), nullable=False),
          sa.Column("action", sa.String(100), nullable=False),
          sa.Column("target", sa.String(255), nullable=False, server_default=""),
          sa.Column("detail", sa.JSON, nullable=False),
          sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
     )
def downgrade() -> None:
     for table in (
          "audit_log", "anomaly_scores", "notifications", "response_actions", "incidents",
          "seen_events", "agent_tokens", "agents", "enrollment_tokens", "users",
     ):
          op.drop_table(table)
     for enum_name in ("incidentstatus", "agentstatus", "role"):
          sa.Enum(name=enum_name).drop(op.get_bind(), checkfirst=True)
