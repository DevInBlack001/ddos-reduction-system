#!/usr/bin/env python3
"""Replay a --train-csv capture through the deployed RandomForest and print how
many windows in a time span each class received, as one JSON line.

Run on the gateway with the Stage 2 interpreter:
  /opt/flod/stage2/venv/bin/python replay_window_verdicts.py rows.csv FROM TO

FROM and TO are epoch seconds. Rows outside [FROM, TO) are ignored.
"""
import json
import os
import sys
import warnings

warnings.filterwarnings("ignore")
STAGE2_DIR = os.environ.get("FLOD_STAGE2_DIR", "/opt/flod/stage2")
MODEL_PATH = os.environ.get("FLOD_RF_MODEL", "/var/lib/flod/ddos_rf_model.joblib")
MAX_ROWS = 200000


def main(argv):
    if len(argv) != 4:
        print("usage: replay_window_verdicts.py rows.csv FROM TO", file=sys.stderr)
        return 2
    path, t_from, t_to = argv[1], float(argv[2]), float(argv[3])
    sys.path.insert(0, STAGE2_DIR)
    import joblib
    import pandas as pd
    from portable_features import (DEFAULT_RATE_Z_FLOOR_FRACTION, PORTABLE_COLS,
                                   add_portable_features)

    df = pd.read_csv(path, nrows=MAX_ROWS)
    df = df[(df["timestamp"] >= t_from) & (df["timestamp"] < t_to)]
    df, _ = add_portable_features(df, DEFAULT_RATE_Z_FLOOR_FRACTION)
    out = {"windows": int(len(df)), "ddos": 0, "flash_crowd": 0, "normal": 0,
           "rate_ratio_median": None, "ttl_variance_median": None}
    if len(df):
        model = joblib.load(MODEL_PATH)
        cols = list(getattr(model, "feature_names_in_", PORTABLE_COLS))
        pred = model.predict(df[cols])
        out["ddos"] = int((pred == 2).sum())
        out["flash_crowd"] = int((pred == 1).sum())
        out["normal"] = int((pred == 0).sum())
        out["rate_ratio_median"] = round(float(df["rate_ratio"].median()), 3)
        out["ttl_variance_median"] = round(float(df["ttl_variance"].median()), 3)
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
