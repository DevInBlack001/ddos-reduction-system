import unittest

import numpy as np
import pandas as pd

import _support  # noqa: F401
import train_isolation_forest as tif


def synthetic(sessions=10, rows=60, seed=1):
    rng = np.random.default_rng(seed)
    frames = []
    for s in range(sessions):
        ddos = s % 5 == 4
        centre = 8.0 if ddos else 0.0
        data = rng.normal(centre, 1.0, size=(rows, len(tif.FEATURE_COLS)))
        frame = pd.DataFrame(data, columns=tif.FEATURE_COLS)
        frame[tif.LABEL_COL] = 2 if ddos else (s % 2)
        frame["session_id"] = s
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)


class HeldOutFoldTests(unittest.TestCase):
    def test_a_session_is_never_in_both_the_training_and_the_held_out_part(self):
        df = synthetic()
        for train_idx, test_idx in tif.held_out_folds(df):
            train_sessions = set(df.iloc[train_idx]["session_id"])
            test_sessions = set(df.iloc[test_idx]["session_id"])
            self.assertFalse(train_sessions & test_sessions)

    def test_one_session_gives_no_folds(self):
        df = synthetic(sessions=1)
        self.assertEqual(tif.held_out_folds(df), [])


class HeldOutRateTests(unittest.TestCase):
    def test_traffic_far_from_the_benign_fit_is_flagged_and_benign_traffic_mostly_is_not(self):
        df = synthetic()
        ddos_rate, benign_rate = tif.held_out_rates(df, tif.held_out_folds(df), 0.05)
        self.assertGreater(ddos_rate, 0.9)
        self.assertLess(benign_rate, 0.15)

    def test_no_folds_gives_zero_rates(self):
        self.assertEqual(tif.held_out_rates(synthetic(), [], 0.05), (0.0, 0.0))

    def test_ddos_rows_are_never_part_of_the_fit(self):
        df = synthetic()
        fitted = []
        original = tif.IsolationForest

        class Spy(original):
            def fit(self, X, *a, **k):
                fitted.append(X.copy())
                return super().fit(X, *a, **k)

        tif.IsolationForest = Spy
        try:
            tif.held_out_rates(df, tif.held_out_folds(df), 0.05)
        finally:
            tif.IsolationForest = original
        far = [(x.to_numpy() > 5).all(axis=1).sum() for x in fitted]
        self.assertEqual(sum(far), 0)


if __name__ == "__main__":
    unittest.main()
