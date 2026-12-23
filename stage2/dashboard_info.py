"""
dashboard_info.py: read only facts the dashboard shows about the running
Stage 2: the recent audit trail and the limits in force.
"""

from fastapi import APIRouter

import auth
import config
import db

router = APIRouter()


def audit_trail():
    """Recent operator actions, newest first. Kept in memory, so it covers the
    time since Stage 2 last started; the log holds the full history."""
    return {"entries": list(reversed(auth.AUDIT_TRAIL))}


def limits():
    return {
        "logs_retention_days": db.log_retention_days(),
        "csv_export_max_rows": config.CSV_EXPORT_MAX_ROWS,
        "session_max_age_hours": config.SESSION_MAX_AGE_SECS // 3600,
        "bind_host": config.BIND_HOST,
        "private_alert_targets_allowed": config.allow_private_alert_targets(),
        "sensor_protocol_version": config.WIRE_VERSION,
    }


@router.get("/api/audit")
def get_audit_trail():
    return audit_trail()


@router.get("/api/limits")
def get_limits():
    return limits()
