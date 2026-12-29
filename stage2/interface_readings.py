"""
interface_readings.py: per interface readings from the sensor.

Detection runs on the merged traffic of every interface. The sensor also
reports each interface's own figures once a second, so the dashboard can show
where traffic arrived and left next to the merged reading. This module parses
those reports and keeps the latest one.
"""

import math
import struct
import time

import config
import state


def header_problem(header):
    """A short description of what is wrong with a report header, or None."""
    magic, version, length = struct.unpack(config.FRAME_HEADER_FORMAT, header)
    if magic != config.READINGS_MAGIC:
        return "not an interface report"
    if version != config.READINGS_VERSION:
        return (f"the sensor sends interface report version {version} and this service reads "
                f"version {config.READINGS_VERSION}. Update both to the same release.")
    if length % config.READINGS_RECORD_SIZE != 0:
        return f"the report length {length} is not a whole number of {config.READINGS_RECORD_SIZE} byte records."
    if length // config.READINGS_RECORD_SIZE > config.READINGS_MAX_RECORDS:
        return f"the report lists more than {config.READINGS_MAX_RECORDS} interfaces."
    return None


# SQLite integers are signed 64 bit.
MAX_PACKETS = 2 ** 63 - 1
_NAME_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:@-")


def _clean_name(raw):
    """An interface name with every byte outside the usual name characters
    replaced by '?', so a name is safe to store and to show."""
    return "".join(chr(b) if b in _NAME_BYTES else "?" for b in raw)


def parse_report(payload):
    """The readings in one report payload, as a list of dicts. Raises
    ValueError for a payload of the wrong size or a bad value."""
    size = config.READINGS_RECORD_SIZE
    if len(payload) % size != 0:
        raise ValueError("the report is not a whole number of records")
    readings = []
    for offset in range(0, len(payload), size):
        raw_name, direction, flags, packets, rate, loss, base_mean, base_bound = struct.unpack(
            config.READINGS_RECORD_FORMAT, payload[offset:offset + size])
        if direction not in (0, 1):
            raise ValueError(f"unknown direction {direction}")
        if not all(math.isfinite(v) for v in (rate, loss, base_mean, base_bound)) or rate < 0:
            raise ValueError("a rate or loss value is not a usable number")
        if base_mean < 0 or base_bound < 0:
            raise ValueError("a baseline value is negative")
        name = _clean_name(raw_name.split(b"\0", 1)[0])
        readings.append({
            "name": name,
            "direction": "ingress" if direction == 0 else "egress",
            "packets": min(packets, MAX_PACKETS),
            "rate": rate,
            # -1.0 means the sensor does not measure loss on this interface.
            "loss": loss if loss >= 0 else None,
            # The ingress interface's own baseline: whether it is above its
            # boundary, whether the baseline has finished learning, and the
            # mean and boundary rates.
            "unusual": bool(flags & 1),
            "baseline_ready": bool(flags & 2),
            "baseline_mean": base_mean,
            "baseline_boundary": base_bound,
        })
    return readings


def store(readings, now=None):
    """Replace the stored readings. The interface set can change when the
    sensor restarts, so nothing from an earlier report is kept."""
    state.interface_readings = {(r["direction"], r["name"]): r for r in readings}
    state.interface_readings_updated = time.time() if now is None else now


def _merged_loss(side, side_readings, total_rate):
    """Receive loss for one side's merged reading, or None when unknown.

    Ingress uses the loss ratio of the merged window the detection works on,
    which both capture backends measure. Otherwise the per interface figures
    are combined, weighted by rate, when every interface on the side has one."""
    if side == "ingress":
        loss = state.last_metrics.get("loss_ratio")
        if isinstance(loss, (int, float)) and loss >= 0:
            return float(loss)
    if not side_readings or any(r["loss"] is None for r in side_readings):
        return None
    if total_rate <= 0:
        return 0.0
    return sum(r["loss"] * r["rate"] for r in side_readings) / total_rate


def merge_reported(ingress, egress, snap):
    """The configured interface lists plus every interface the sensor reports
    on, so an interface given to the sensor by a flag outside the unit file is
    still labelled. A stale report adds nothing."""
    ingress, egress = list(ingress), list(egress)
    if not snap["stale"]:
        for r in snap["interfaces"]:
            target = ingress if r["direction"] == "ingress" else egress
            if r["name"] not in target:
                target.append(r["name"])
    return ingress, egress


def snapshot(now=None):
    """The stored readings with each interface's share of its side's rate,
    and the merged totals the detection works from."""
    now = time.time() if now is None else now
    readings = [dict(r) for r in state.interface_readings.values()]
    age = now - state.interface_readings_updated if state.interface_readings_updated else None
    stale = age is None or age > config.READINGS_STALE_SECS

    merged = {}
    for side in ("ingress", "egress"):
        side_readings = [r for r in readings if r["direction"] == side]
        total_rate = sum(r["rate"] for r in side_readings)
        total_packets = sum(r["packets"] for r in side_readings)
        for r in side_readings:
            r["share"] = (r["rate"] / total_rate) if total_rate > 0 else 0.0
        merged[side] = {
            "interfaces": len(side_readings),
            "rate": total_rate,
            "packets": total_packets,
            "loss": _merged_loss(side, side_readings, total_rate),
            "unusual": sum(1 for r in side_readings if r["unusual"]),
        }
    readings.sort(key=lambda r: (r["direction"] != "ingress", r["name"]))
    return {
        "interfaces": readings,
        "merged": merged,
        "age_seconds": age,
        "stale": stale,
    }
