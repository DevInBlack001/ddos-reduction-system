"""
alerts.py: Discord webhook, SMTP email, Telegram, and a generic outgoing
webhook for any other platform.

Real-time alerts (from ipc_receiver.py) are dispatched through a bounded
background queue/worker thread so a slow or hanging SMTP connection can
never stall the IPC receive hot path, ipc_receiver.py only ever enqueues,
never sends synchronously. The one exception is /api/alerts/test, which
sends synchronously and reports per-channel success/failure, since the
entire point of a "test" button is immediate feedback on misconfiguration.

Telegram is a named integration (a bot token plus a chat ID, one HTTP
call) because it needs nothing beyond creating a bot through Telegram's
own BotFather. WhatsApp deliberately is not: its official Business
Platform needs Meta business verification, a permanent access token, and
operator-side approval of message templates before it can send anything
unprompted, none of which this codebase can set up on an operator's
behalf. The generic webhook below reaches WhatsApp, Slack, ntfy,
PagerDuty-style receivers, or anything else that takes an HTTP POST,
without this codebase taking on a named integration for each one.
"""

import re
import ipaddress
import socket
import threading
from urllib.parse import urlparse
import smtplib
import urllib3.util.connection as _urllib3_connection
import ssl
import logging
import queue
import threading
from email.mime.text import MIMEText

import requests
from fastapi import APIRouter, HTTPException

import auth
import config
from storage import save_json_file
from models import AlertsConfigPayload

router = APIRouter()

_alert_queue = queue.Queue(maxsize=100)

_WEBHOOK_PATH_RE = re.compile(r"/api/webhooks/\d+/[A-Za-z0-9_-]+")

# Whether each channel's last attempt already reported a failure. A gateway
# with no route out fails on every alert, and an identical error per attempt
# buries everything else in the journal.
_reported_down = {"discord": False, "email": False, "telegram": False, "webhook": False}

_TELEGRAM_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")


def _resolve_host(host: str):
    """Every address the host name resolves to, as strings."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({info[4][0] for info in infos})


def _address_is_blocked(text: str) -> bool:
    """True for loopback, link local, private, reserved and metadata addresses."""
    try:
        addr = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return not addr.is_global


def host_error(host: str):
    """A reason the host is not an acceptable alert target, or None."""
    if not host:
        return "A host is required."
    if config.allow_private_alert_targets():
        return None
    addresses = _resolve_host(host)
    if not addresses:
        return "The host does not resolve."
    if any(_address_is_blocked(a) for a in addresses):
        return "The host resolves to a loopback, link local, private or reserved address."
    return None


_guard = threading.local()
_real_create_connection = _urllib3_connection.create_connection


def _pinned_address(host: str):
    """The one address to connect to for host, resolved and checked now.
    Raises OSError when the host resolves to nothing or to any blocked
    address, so a name that changed its answer after the save time check
    still cannot reach a private address. None when private targets are
    allowed."""
    if config.allow_private_alert_targets():
        return None
    addresses = _resolve_host(host)
    if not addresses or any(_address_is_blocked(a) for a in addresses):
        raise OSError("The host resolves to a loopback, link local, private or reserved address.")
    return addresses[0]


def _guarded_create_connection(address, *args, **kwargs):
    if getattr(_guard, "active", False):
        host, port = address
        ip = _pinned_address(host)
        if ip:
            address = (ip, port)
    return _real_create_connection(address, *args, **kwargs)


_urllib3_connection.create_connection = _guarded_create_connection


def _guarded_post(url: str, **kwargs):
    """requests.post with the destination address checked and pinned at
    connect time, redirects included. Skipped when a proxy applies, since the
    connection then goes to the proxy."""
    _guard.active = not requests.utils.get_environ_proxies(url)
    try:
        return requests.post(url, **kwargs)
    finally:
        _guard.active = False


class _GuardedSMTP(smtplib.SMTP):
    """SMTP that connects to the address it just checked. The host name is
    kept for the TLS certificate check."""

    def _get_socket(self, host, port, timeout):
        ip = _pinned_address(host)
        return socket.create_connection((ip or host, port), timeout, self.source_address)


def webhook_url_error(url: str):
    """A reason the URL is not an acceptable webhook target, or None."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
    except ValueError:
        return "The URL is not valid."
    if parsed.scheme != "https":
        return "The URL must use https."
    return host_error(host or "")


def smtp_host_error(host: str):
    return host_error(host)


def _report_failure(channel: str, message: str):
    """Log a channel failure the first time, then stay quiet until it works."""
    if not _reported_down[channel]:
        logging.error(f"[-] {message}")
        _reported_down[channel] = True


def _report_recovered(channel: str):
    if _reported_down[channel]:
        logging.info(f"[+] {channel.capitalize()} alerts are working again.")
        _reported_down[channel] = False


def _redact_secrets(text: str, cfg: dict) -> str:
    """Strip credentials from an error string before it is logged or
    returned to the dashboard.

    A network exception does not necessarily contain the webhook URL as one
    contiguous substring; requests/urllib3 often format the host and the
    path into separate parts of the message. Matching the path pattern
    itself, rather than the full URL, catches it either way. The SMTP
    username and password are matched as literal substrings since those are
    not reformatted by smtplib.
    """
    text = _WEBHOOK_PATH_RE.sub("/api/webhooks/REDACTED", text)
    text = _TELEGRAM_TOKEN_RE.sub("botREDACTED", text)
    password = cfg.get("smtp_app_password") or ""
    username = cfg.get("smtp_username") or ""
    if password:
        text = text.replace(password, "REDACTED")
    if username:
        text = text.replace(username, "REDACTED")
    # The generic webhook's own URL (some services encode an API key or
    # token in the query string, the same reason the Discord webhook path
    # above is matched by pattern rather than left unredacted) and any
    # header value an operator configured for it, typically an
    # Authorization or API-key header.
    webhook_url = cfg.get("webhook_url") or ""
    if webhook_url:
        text = text.replace(webhook_url, "REDACTED")
    for header_value in (cfg.get("webhook_headers") or {}).values():
        if header_value:
            text = text.replace(header_value, "REDACTED")
    return text


def send_discord_alert(message: str):
    """Returns (success, error_message)."""
    cfg = config.get_alerts_config()
    if not cfg["discord_enabled"] or not cfg["discord_webhook_url"]:
        return False, "Discord alerts are not enabled/configured."
    if webhook_url_error(cfg["discord_webhook_url"]):
        logging.error("[-] Discord webhook target refused: not https or not a public address.")
        return False, "Discord webhook target is not allowed."
    try:
        resp = _guarded_post(cfg["discord_webhook_url"], json={"content": message}, timeout=10)
        if resp.status_code >= 300:
            body = _redact_secrets(resp.text[:200], cfg)
            err = f"Discord webhook returned HTTP {resp.status_code}"
            _report_failure("discord", f"{err}: {body}")
            return False, err
        _report_recovered("discord")
        return True, ""
    except Exception as e:
        err = _redact_secrets(str(e), cfg)
        _report_failure("discord", f"Failed to send Discord alert: {err}")
        return False, err


def send_email_alert(subject: str, body: str):
    """Returns (success, error_message)."""
    cfg = config.get_alerts_config()
    if not cfg["email_enabled"] or not cfg["smtp_username"] or not cfg["smtp_app_password"] or not cfg["email_recipients"]:
        return False, "Email alerts are not enabled/fully configured."
    if smtp_host_error(cfg["smtp_host"]):
        logging.error("[-] SMTP host refused: it does not resolve to a public address.")
        return False, "SMTP host is not allowed."
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = cfg["smtp_username"]
        msg["To"] = ", ".join(cfg["email_recipients"])
        with _GuardedSMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=10) as server:
            server.starttls(context=ssl.create_default_context())
            server.login(cfg["smtp_username"], cfg["smtp_app_password"])
            server.sendmail(cfg["smtp_username"], cfg["email_recipients"], msg.as_string())
        _report_recovered("email")
        return True, ""
    except Exception as e:
        err = _redact_secrets(str(e), cfg)
        _report_failure("email", f"Failed to send email alert: {err}")
        return False, err


def send_telegram_alert(message: str):
    """Returns (success, error_message). One HTTP POST to a bot's own
    sendMessage endpoint, no third-party account setup beyond creating a
    bot through Telegram's BotFather and adding it to the target chat,
    unlike WhatsApp's official Business API which needs Meta business
    verification and pre-approved message templates before it can send
    anything unprompted; that's why only Telegram gets a named
    integration here, and WhatsApp (or anything else) goes through the
    generic webhook below instead."""
    cfg = config.get_alerts_config()
    token = cfg["telegram_bot_token"]
    chat_id = cfg["telegram_chat_id"]
    if not cfg["telegram_enabled"] or not token or not chat_id:
        return False, "Telegram alerts are not enabled/configured."
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = _guarded_post(url, json={"chat_id": chat_id, "text": message}, timeout=10)
        if resp.status_code >= 300:
            body = _redact_secrets(resp.text[:200], cfg)
            err = f"Telegram API returned HTTP {resp.status_code}"
            _report_failure("telegram", f"{err}: {body}")
            return False, err
        _report_recovered("telegram")
        return True, ""
    except Exception as e:
        err = _redact_secrets(str(e), cfg)
        _report_failure("telegram", f"Failed to send Telegram alert: {err}")
        return False, err


def send_webhook_alert(subject: str, message: str):
    """Returns (success, error_message). Posts one fixed JSON body to an
    operator-supplied URL, for any platform without its own named
    integration: subject/message for a custom receiver, text for a
    Slack- or Teams-compatible incoming webhook, title alongside message
    for ntfy. Extra headers (an Authorization or API-key header, most
    commonly) are entirely operator-configured, since what a given
    receiver needs for auth isn't something this codebase can know in
    advance."""
    cfg = config.get_alerts_config()
    url = cfg["webhook_url"]
    if not cfg["webhook_enabled"] or not url:
        return False, "Webhook alerts are not enabled/configured."
    if webhook_url_error(url):
        logging.error("[-] Webhook target refused: not https or not a public address.")
        return False, "Webhook target is not allowed."
    body = {"subject": subject, "message": message, "text": f"{subject}: {message}", "title": subject}
    try:
        resp = _guarded_post(url, json=body, headers=cfg.get("webhook_headers") or {}, timeout=10)
        if resp.status_code >= 300:
            resp_body = _redact_secrets(resp.text[:200], cfg)
            err = f"Webhook returned HTTP {resp.status_code}"
            _report_failure("webhook", f"{err}: {resp_body}")
            return False, err
        _report_recovered("webhook")
        return True, ""
    except Exception as e:
        err = _redact_secrets(str(e), cfg)
        _report_failure("webhook", f"Failed to send webhook alert: {err}")
        return False, err


ALERT_CHANNELS = ("discord", "email", "telegram", "webhook", "all")


def dispatch_alert(subject: str, message: str, channel: str = "all"):
    """Non-blocking: enqueue for the background worker. Drops the alert
    (logged) rather than blocking the caller if the queue is full, a
    slow-draining queue during a severe incident shouldn't back-pressure
    the IPC receive loop.

    `channel` restricts delivery to exactly one of "discord", "email",
    "telegram", or "webhook"; anything else, including an unrecognised
    value, falls back to "all" rather than silently dropping the alert,
    so a bad value here still fails safe toward "definitely delivered"
    instead of "definitely not"."""
    if channel not in ALERT_CHANNELS:
        channel = "all"
    try:
        _alert_queue.put_nowait((subject, message, channel))
    except queue.Full:
        logging.warning(f"[!] Alert queue full, dropping alert: {subject}")


def _process_alert(subject: str, message: str, channel: str):
    """The per-item work run_alert_worker()'s loop does, pulled out so it
    can be exercised directly without going through the queue or the
    infinite loop."""
    if channel in ("discord", "all"):
        send_discord_alert(f"**{subject}**\n{message}")
    if channel in ("email", "all"):
        send_email_alert(subject, message)
    if channel in ("telegram", "all"):
        send_telegram_alert(f"{subject}\n\n{message}")
    if channel in ("webhook", "all"):
        send_webhook_alert(subject, message)


def run_alert_worker():
    """Background thread entry point (started from stage2.py main(),
    alongside the existing IPC/ipset threads)."""
    logging.info("[+] Starting alert dispatch worker thread...")
    while True:
        subject, message, channel = _alert_queue.get()
        _process_alert(subject, message, channel)


# Config + test routes

def _redact(cfg: dict) -> dict:
    safe = dict(cfg)
    safe["smtp_app_password_set"] = bool(safe.pop("smtp_app_password", ""))
    # The webhook URL is itself a credential, so it's redacted the same way.
    safe["discord_webhook_url_set"] = bool(safe.pop("discord_webhook_url", ""))
    safe["telegram_bot_token_set"] = bool(safe.pop("telegram_bot_token", ""))
    safe["webhook_url_set"] = bool(safe.pop("webhook_url", ""))
    # Header values can carry an API key or bearer token; only the header
    # names are safe to show back, the same reasoning as every other
    # credential field here.
    safe["webhook_header_names"] = sorted((safe.pop("webhook_headers", None) or {}).keys())
    return safe


@router.get("/api/config/alerts")
def get_alerts_config_api():
    return _redact(config.get_alerts_config())


@router.post("/api/config/alerts")
def update_alerts_config(payload: AlertsConfigPayload):
    updates = {k: v for k, v in payload.dict().items() if v is not None}
    problem = None
    for key in ("discord_webhook_url", "webhook_url"):
        if updates.get(key):
            problem = problem or webhook_url_error(updates[key])
    if updates.get("smtp_host"):
        problem = problem or smtp_host_error(updates["smtp_host"])
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    current = config.get_alerts_config()
    new_config = {**current, **updates}
    save_json_file(config.ALERTS_CONFIG_PATH, new_config)
    auth.audit("alerts_config_update", ",".join(sorted(updates.keys())))
    return _redact(new_config)


@router.post("/api/alerts/test")
def send_test_alert(channel: str = "all"):
    """`channel` is "discord", "email", "telegram", "webhook", or "all"
    (default, tests every enabled channel). Scoped per-channel so each
    panel's own "Send Test Alert" button doesn't also fire the other
    configured channels."""
    if channel not in ("discord", "email", "telegram", "webhook", "all"):
        raise HTTPException(
            status_code=400,
            detail="channel must be 'discord', 'email', 'telegram', 'webhook', or 'all'.",
        )

    cfg = config.get_alerts_config()
    test_discord = channel in ("discord", "all") and cfg["discord_enabled"]
    test_email = channel in ("email", "all") and cfg["email_enabled"]
    test_telegram = channel in ("telegram", "all") and cfg["telegram_enabled"]
    test_webhook = channel in ("webhook", "all") and cfg["webhook_enabled"]
    if not any((test_discord, test_email, test_telegram, test_webhook)):
        raise HTTPException(status_code=400, detail="That channel is not enabled.")

    results = {}

    def verdict(name, outcome):
        ok, err = outcome
        if not ok:
            logging.warning(f"[-] Test alert on {name} failed: {err}")
        return "ok" if ok else "failed, see the server log"

    if test_discord:
        ok, err = send_discord_alert(
            "**FLOD System Test Alert**\nThis is a test message, if you're reading this, Discord alerting is working."
        )
        results["discord"] = verdict("discord", (ok, err))
    if test_email:
        ok, err = send_email_alert(
            "FLOD System Test Alert",
            "This is a test message from the FLOD System dashboard. If you're reading this, email alerting is working."
        )
        results["email"] = verdict("email", (ok, err))
    if test_telegram:
        ok, err = send_telegram_alert(
            "FLOD System Test Alert\n\nThis is a test message, if you're reading this, Telegram alerting is working."
        )
        results["telegram"] = verdict("telegram", (ok, err))
    if test_webhook:
        ok, err = send_webhook_alert(
            "FLOD System Test Alert",
            "This is a test message from the FLOD System dashboard. If you're reading this, the webhook is working."
        )
        results["webhook"] = verdict("webhook", (ok, err))
    return results
