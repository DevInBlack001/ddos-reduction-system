"""Baseline-relative features for FLOD_FEATURE_SET=portable.

Shared by train.py, train_isolation_forest.py and train_second_model.py so the
three models see identical values.
"""

import os

FEATURE_SETS = ("local", "portable")
PORTABLE_COLS = [
    "proto_ratio",
    "dominant_ip_ratio",
    "source_port_entropy",
    "ttl_variance",
    "fingerprint_diversity",
    "rate_z",
    "rate_ratio",
    "entropy_z",
]
# V16: protocol shares and flow state values, taken straight from the capture.
# A trainer adds them to the feature list when the CSV has all of them, so a
# pre-V16 capture still trains the earlier set.
PROTOCOL_COLS = ["proto_tcp", "proto_udp", "proto_icmp", "proto_sctp", "proto_gre", "proto_esp"]
FLOW_COLS = [
    "syn_ratio", "teardown_ratio", "flow_count", "flow_density",
    "flow_persistence", "flow_long_lived_share",
]
V16_COLS = PROTOCOL_COLS + FLOW_COLS
DERIVED_COLS = {"delta_rate", "delta_entropy", "dominant_rate", "rate_z", "rate_ratio", "entropy_z"}
BASE_RAW_COLS = {"ewma_rate", "mean_r", "sigma_r", "mean_h", "sigma_h"}
# Floor on sigma_r as a share of mean_r. A starting point, not a proven value.
DEFAULT_RATE_Z_FLOOR_FRACTION = 0.05
# Absolute floor on mean_r itself (pps), used as the denominator for rate_ratio
# and inside rate_z's own floor. A starting point, matching the 1.0 pps idle
# threshold train.py already uses elsewhere to mean "not meaningfully nonzero."
# Without this, a target whose own baseline mean_r is itself near zero (seen
# in about 18% of rows in this project's own merged training set, across all
# three labels, not just DDoS) makes rate_ratio explode into the millions on
# an otherwise unremarkable row: floor_fraction * mean_r shrinks to nothing
# right when mean_r itself is the problem, so that floor alone doesn't catch
# this case. An Isolation Forest isolates extreme values fastest by design,
# so these label-independent outliers consumed its contamination budget ahead
# of DDoS rows, which is why its held-out recall under the portable
# feature set was lower than under the local one (see docs/known-gaps.md).
DEFAULT_RATE_FLOOR_PPS = 1.0
# Portable models are the starting point on any network and the set every
# retrain uses. FLOD_FEATURE_SET=local selects the raw rate and entropy set.
DEFAULT_FEATURE_SET = "portable"


def feature_set_from_env():
    """The FLOD_FEATURE_SET value (portable when unset), or raises ValueError
    if it is not recognised."""
    value = os.environ.get("FLOD_FEATURE_SET", DEFAULT_FEATURE_SET).lower()
    if value not in FEATURE_SETS:
        raise ValueError(f"FLOD_FEATURE_SET must be 'local' or 'portable', got '{value}'")
    return value


def rate_z_floor_fraction_from_env():
    return float(os.environ.get("FLOD_RATE_Z_FLOOR_FRACTION", str(DEFAULT_RATE_Z_FLOOR_FRACTION)))


def rate_floor_pps_from_env():
    return float(os.environ.get("FLOD_RATE_FLOOR_PPS", str(DEFAULT_RATE_FLOOR_PPS)))


def required_raw_cols(feature_cols):
    """Raw CSV columns needed to build feature_cols. The baseline columns are always needed."""
    return sorted(BASE_RAW_COLS | {c for c in feature_cols if c not in DERIVED_COLS})


def portable_values(ewma_rate, mean_r, sigma_r, entropy, mean_h, sigma_h,
                    floor_fraction=None, rate_floor_pps=None):
    """(rate_z, rate_ratio, entropy_z) for one window, or None when mean_r,
    sigma_r or sigma_h is not positive. Same arithmetic as add_portable_features,
    so a live window and a training row with the same inputs give the same values."""
    if mean_r <= 0 or sigma_r <= 0 or sigma_h <= 0:
        return None
    if floor_fraction is None:
        floor_fraction = rate_z_floor_fraction_from_env()
    if rate_floor_pps is None:
        rate_floor_pps = rate_floor_pps_from_env()
    mean_r_eff = max(mean_r, rate_floor_pps)
    sigma_eff = max(sigma_r, floor_fraction * mean_r_eff)
    return ((ewma_rate - mean_r) / sigma_eff, ewma_rate / mean_r_eff, (entropy - mean_h) / sigma_h)


def add_portable_features(df, floor_fraction, rate_floor_pps=DEFAULT_RATE_FLOOR_PPS):
    """Adds rate_z, rate_ratio and entropy_z. Returns (frame, rows dropped).

    Rows with a non-positive mean_r, sigma_r or sigma_h are dropped, since the
    features divide by them. mean_r is then floored at rate_floor_pps before
    it is used as a denominator anywhere below, since a target whose own
    baseline mean rate is near zero (not merely low) makes both rate_ratio
    and rate_z explode regardless of label, see DEFAULT_RATE_FLOOR_PPS above.
    """
    unsafe = (df["sigma_r"] <= 0) | (df["sigma_h"] <= 0) | (df["mean_r"] <= 0)
    df = df[~unsafe].reset_index(drop=True)
    mean_r_eff = df["mean_r"].clip(lower=rate_floor_pps)
    sigma_eff = df["sigma_r"].clip(lower=floor_fraction * mean_r_eff)
    df["rate_z"] = (df["ewma_rate"] - df["mean_r"]) / sigma_eff
    df["rate_ratio"] = df["ewma_rate"] / mean_r_eff
    df["entropy_z"] = (df["entropy"] - df["mean_h"]) / df["sigma_h"]
    return df, int(unsafe.sum())


def with_v16_columns(feature_cols, columns):
    """feature_cols plus the V16 columns when the CSV has all of them, the same
    list when it has none. A CSV with only some of them is refused, since
    training on part of the set would silently change what a model reads."""
    present = [c for c in V16_COLS if c in columns]
    if not present:
        return list(feature_cols)
    if len(present) != len(V16_COLS):
        missing = [c for c in V16_COLS if c not in columns]
        raise ValueError("the CSV has some of the V16 columns but is missing: " + ", ".join(missing))
    return list(feature_cols) + [c for c in V16_COLS if c not in feature_cols]
