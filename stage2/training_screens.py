"""Poisoning screens for a batch about to join the trusted training set.

A staged batch is a candidate. These checks look for the two cheapest ways to
bend a model through the data: rows that repeat trusted feature values under a
different label, and one pattern copied many times to outweigh real sessions.
A "reject" finding stops the merge unless the operator forces it; a "warn"
finding is recorded and shown.
"""
import os

# Columns of the 13 column capture format: features, then timestamp, then label.
FEATURE_COLS = range(0, 11)
LABEL_COL = 12
KEY_DECIMALS = 4

# Starting points, not proven values: override with the environment.
DEFAULT_MAX_CONFLICT_SHARE = 0.05
DEFAULT_MAX_DUPLICATE_SHARE = 0.5
MIN_ROWS_FOR_DUPLICATE_CHECK = 20
DEFAULT_MAX_DISAGREEMENT = 0.5
DEFAULT_DRIFT_Z = 3.0
DEFAULT_DRIFT_MIN_COLUMNS = 5
MIN_TRUSTED_FOR_MODEL = 200
MODEL_SAMPLE_ROWS = 20000


def _env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _key(row):
    try:
        return tuple(round(float(row[c]), KEY_DECIMALS) for c in FEATURE_COLS)
    except (IndexError, ValueError):
        return None


def label_conflicts(trusted_rows, batch_rows):
    """How many batch rows repeat the feature values of a trusted row that
    carries a different label."""
    seen = {}
    for r in trusted_rows:
        k = _key(r)
        if k is not None and len(r) > LABEL_COL:
            seen.setdefault(k, set()).add(r[LABEL_COL])
    count = 0
    for r in batch_rows:
        k = _key(r)
        if k is None or len(r) <= LABEL_COL or k not in seen:
            continue
        if r[LABEL_COL] not in seen[k]:
            count += 1
    return count


def duplicate_share(batch_rows):
    """The share of batch rows that copy the feature values of an earlier row."""
    if not batch_rows:
        return 0.0
    seen = set()
    copies = 0
    for r in batch_rows:
        k = _key(r)
        if k is None:
            continue
        if k in seen:
            copies += 1
        seen.add(k)
    return copies / len(batch_rows)


def duplicate_finding(batch_rows):
    if len(batch_rows) < MIN_ROWS_FOR_DUPLICATE_CHECK:
        return None
    limit = _env_float("FLOD_SCREEN_MAX_DUPLICATE_SHARE", DEFAULT_MAX_DUPLICATE_SHARE)
    share = duplicate_share(batch_rows)
    if share <= limit:
        return None
    return {
        "name": "duplicate_concentration",
        "severity": "warn",
        "message": f"{share:.0%} of the batch repeats feature values already in the batch "
                   f"(limit {limit:.0%}). One pattern may be outweighing real sessions.",
    }


def conflict_finding(trusted_rows, batch_rows):
    if not trusted_rows or not batch_rows:
        return None
    limit = _env_float("FLOD_SCREEN_MAX_CONFLICT_SHARE", DEFAULT_MAX_CONFLICT_SHARE)
    n = label_conflicts(trusted_rows, batch_rows)
    share = n / len(batch_rows)
    if share <= limit:
        return None
    return {
        "name": "label_conflict",
        "severity": "reject",
        "message": f"{n} staged rows ({share:.0%}) match trusted rows on every feature "
                   f"but carry a different label (limit {limit:.0%}).",
    }


def _matrix(rows):
    out, labels = [], []
    for r in rows:
        try:
            out.append([float(r[c]) for c in FEATURE_COLS])
            labels.append(r[LABEL_COL])
        except (IndexError, ValueError):
            continue
    return out, labels


def label_disagreement(trusted_rows, batch_rows):
    """The share of batch rows whose label a small forest trained on the
    trusted rows contradicts. None when there is too little to judge."""
    if len(trusted_rows) < MIN_TRUSTED_FOR_MODEL or len(batch_rows) < MIN_ROWS_FOR_DUPLICATE_CHECK:
        return None
    from sklearn.ensemble import RandomForestClassifier
    step = max(1, len(trusted_rows) // MODEL_SAMPLE_ROWS)
    x_t, y_t = _matrix(trusted_rows[::step])
    x_b, y_b = _matrix(batch_rows)
    if len(set(y_t)) < 2 or not y_b:
        return None
    forest = RandomForestClassifier(n_estimators=50, max_depth=8, n_jobs=1, random_state=0)
    forest.fit(x_t, y_t)
    predicted = forest.predict(x_b)
    return sum(1 for p, y in zip(predicted, y_b) if p != y) / len(y_b)


def disagreement_finding(trusted_rows, batch_rows):
    share = label_disagreement(trusted_rows, batch_rows)
    limit = _env_float("FLOD_SCREEN_MAX_DISAGREEMENT", DEFAULT_MAX_DISAGREEMENT)
    if share is None or share <= limit:
        return None
    return {
        "name": "label_disagreement",
        "severity": "reject",
        "message": f"A model trained on the trusted set contradicts {share:.0%} of the "
                   f"staged labels (limit {limit:.0%}).",
    }


def drift_columns(trusted_rows, batch_rows):
    """Feature columns whose batch median sits more than FLOD_SCREEN_DRIFT_Z
    robust deviations from the trusted median. The deviation is the
    interquartile range over 1.349, floored at a tenth of the median so a
    feature that is constant in the trusted set does not flag any change."""
    import statistics
    z_limit = _env_float("FLOD_SCREEN_DRIFT_Z", DEFAULT_DRIFT_Z)
    x_t, _ = _matrix(trusted_rows)
    x_b, _ = _matrix(batch_rows)
    if not x_t or not x_b:
        return []
    flagged = []
    for c in range(len(x_t[0])):
        col_t = [r[c] for r in x_t]
        col_b = [r[c] for r in x_b]
        q = statistics.quantiles(col_t, n=4)
        med_t = statistics.median(col_t)
        scale = max((q[2] - q[0]) / 1.349, 0.1 * abs(med_t), 1e-3)
        if abs(statistics.median(col_b) - med_t) / scale > z_limit:
            flagged.append(c)
    return flagged


def drift_finding(trusted_rows, batch_rows):
    if len(trusted_rows) < MIN_TRUSTED_FOR_MODEL or len(batch_rows) < MIN_ROWS_FOR_DUPLICATE_CHECK:
        return None
    need = int(_env_float("FLOD_SCREEN_DRIFT_MIN_COLUMNS", DEFAULT_DRIFT_MIN_COLUMNS))
    flagged = drift_columns(trusted_rows, batch_rows)
    if len(flagged) < need:
        return None
    return {
        "name": "distribution_drift",
        "severity": "warn",
        "message": f"{len(flagged)} of 11 features in the batch sit far from the trusted "
                   f"set's typical values (columns {flagged}). Check the capture conditions.",
    }


def screen_batch(trusted_rows, batch_rows):
    findings = [f for f in (conflict_finding(trusted_rows, batch_rows),
                            disagreement_finding(trusted_rows, batch_rows),
                            drift_finding(trusted_rows, batch_rows),
                            duplicate_finding(batch_rows)) if f]
    return findings
