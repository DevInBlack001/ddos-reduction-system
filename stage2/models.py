"""
models.py: Pydantic request payloads and the shared IP-address validator.

Deliberately leaf-level: only needs the stdlib and fastapi/pydantic, so
every route module can import from here without risking a cycle.
"""

import ipaddress
from typing import Dict, List, Optional

from fastapi import HTTPException
from pydantic import BaseModel, field_validator


def _validate_host_ip(ip: str) -> str:
    """Reject anything that isn't a single valid IPv4/IPv6 host address,
    no CIDR ranges, no garbage strings. Without this, an unvalidated value
    reaches ipset (a hash:ip set, which accepts CIDR shorthand and expands
    it to every host in the range) or gets rendered back into the
    dashboard, so this is both a correctness and an XSS-defense-in-depth
    gate. Raises plain ValueError so pydantic field_validators can call it
    directly; query-param endpoints go through _validate_host_ip_or_400.
    """
    ipaddress.ip_address(ip)  # raises ValueError on anything invalid
    return ip


def _validate_host_ip_or_400(ip: str) -> str:
    try:
        return _validate_host_ip(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"'{ip}' is not a valid IP address.")


class FirewallChoicePayload(BaseModel):
    """The operator's firewall backend choice: auto, all, or a list of names."""
    mode: str
    backends: List[str] = []

    @field_validator("mode")
    @classmethod
    def _check_mode(cls, v):
        if v not in ("auto", "all", "list"):
            raise ValueError("mode must be auto, all or list")
        return v

    @field_validator("backends")
    @classmethod
    def _check_backends(cls, v):
        if len(v) > 8:
            raise ValueError("too many backends")
        return v


class IpPayload(BaseModel):
    ip: str
    victim_ip: Optional[str] = None

    @field_validator("ip")
    @classmethod
    def _check_ip(cls, v):
        return _validate_host_ip(v)

    @field_validator("victim_ip")
    @classmethod
    def _check_victim_ip(cls, v):
        return _validate_host_ip(v) if v else v


class VictimPayload(BaseModel):
    ip: str
    description: str

    @field_validator("ip")
    @classmethod
    def _check_ip(cls, v):
        return _validate_host_ip(v)

    @field_validator("description")
    @classmethod
    def _check_description(cls, v):
        if len(v) > 200:
            raise ValueError("Description too long (max 200 characters).")
        return v


class EnforcementConfigPayload(BaseModel):
    dominant_ip_ratio_block_threshold: Optional[float] = None
    dominant_ip_ratio_extreme_threshold: Optional[float] = None
    block_rate_floor_pps: Optional[float] = None
    block_rate_ceiling_pps: Optional[float] = None
    block_rate_ceiling_multiplier: Optional[float] = None
    block_rate_source_multiplier: Optional[float] = None
    block_bar_max_rise_ratio: Optional[float] = None
    calm_rate_weight: Optional[float] = None
    calm_rate_update_ratio: Optional[float] = None
    ratelimit_rate_floor_pps: Optional[float] = None
    block_sigma_multiplier: Optional[float] = None
    block_hysteresis_windows: Optional[int] = None
    block_duration_seconds: Optional[int] = None
    ratelimit_duration_seconds: Optional[int] = None
    ratelimit_hashlimit_pps: Optional[int] = None
    victim_limit_windows: Optional[int] = None
    victim_limit_multiplier: Optional[float] = None
    victim_limit_floor_pps: Optional[float] = None
    victim_limit_duration_seconds: Optional[int] = None


def _check_username(v: str) -> str:
    if not (1 <= len(v) <= 64):
        raise ValueError("Username must be 1-64 characters.")
    return v

def _check_password_strength(v: str) -> str:
    if len(v) < 8:
        raise ValueError("Password must be at least 8 characters.")
    return v


class DeleteUserPayload(BaseModel):
    username: str
    admin_password: str

    @field_validator("username")
    @classmethod
    def _v_username(cls, v):
        return _check_username(v)


class CreateUserPayload(BaseModel):
    username: str
    password: str
    # The caller's own current password, re-checked server-side. No length
    # validator here, it's checked against an existing bcrypt hash, not a
    # new password, so it must accept whatever that account's password
    # already is.
    admin_password: str

    @field_validator("username")
    @classmethod
    def _v_username(cls, v):
        return _check_username(v)

    @field_validator("password")
    @classmethod
    def _v_password(cls, v):
        return _check_password_strength(v)


class SetPasswordPayload(BaseModel):
    username: str
    new_password: str
    admin_password: str

    @field_validator("username")
    @classmethod
    def _v_username(cls, v):
        return _check_username(v)

    @field_validator("new_password")
    @classmethod
    def _v_password(cls, v):
        return _check_password_strength(v)


_PLAYBOOK_SCOPE_TYPES = {"host", "subnet", "all"}


class PlaybookPayload(BaseModel):
    """A playbook's editable fields. `definition` is validated by
    playbooks.validate_definition() at the route, not here: that
    validator is the one gate both the form builder and the raw
    JSON/YAML editor go through, duplicating its rules into a second
    pydantic schema would let the two drift apart."""
    name: str
    target_scope_type: str
    target_scope_value: Optional[str] = None
    enabled: bool = True
    definition: dict

    @field_validator("name")
    @classmethod
    def _v_name(cls, v):
        if not (1 <= len(v) <= 200):
            raise ValueError("Playbook name must be 1-200 characters.")
        return v

    @field_validator("target_scope_type")
    @classmethod
    def _v_scope_type(cls, v):
        if v not in _PLAYBOOK_SCOPE_TYPES:
            raise ValueError(f"target_scope_type must be one of {sorted(_PLAYBOOK_SCOPE_TYPES)}.")
        return v

    @field_validator("target_scope_value")
    @classmethod
    def _v_scope_value(cls, v):
        # Full cross-field check (host needs a value, subnet needs a
        # valid CIDR) happens in the route, once target_scope_type is
        # known; pydantic v2 field_validators run per field, not with
        # access to sibling fields already validated, by default.
        if v is not None and len(v) > 64:
            raise ValueError("target_scope_value is too long.")
        return v


class AlertsConfigPayload(BaseModel):
    discord_enabled: Optional[bool] = None
    discord_webhook_url: Optional[str] = None
    email_enabled: Optional[bool] = None
    smtp_host: Optional[str] = None
    smtp_port: Optional[int] = None
    smtp_username: Optional[str] = None
    smtp_app_password: Optional[str] = None
    email_recipients: Optional[List[str]] = None
    telegram_enabled: Optional[bool] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    # A generic outgoing webhook, for any platform without its own named
    # integration (Slack, ntfy, a custom receiver, ...): a URL plus
    # optional extra headers for an API key or bearer token, rather than
    # a dedicated panel per platform.
    webhook_enabled: Optional[bool] = None
    webhook_url: Optional[str] = None
    webhook_headers: Optional[Dict[str, str]] = None
