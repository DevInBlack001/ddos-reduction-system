import csv
import hashlib
import json
import unittest

from fastapi import HTTPException

import _support
from _support import temp_path, unlink

import auto_label
import auto_label_review
import config
import training_ledger
import training_screens


def _row(f0="0.9", label="0", ts="1000000.0"):
    return [f0, "20.0", "0.9", "20.0", "0.1", "7.1", "1.0", "0.1",
            "0.9", "0.1", "0.1", ts, label]


def _write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(auto_label.BASE_CSV_HEADER)
        w.writerows(rows)


class ScreenTests(unittest.TestCase):
    def test_a_staged_row_matching_trusted_rows_with_another_label_is_a_conflict(self):
        trusted = [_row(label="0")] * 5
        batch = [_row(label="2")] * 3
        found = training_screens.label_conflicts(trusted, batch)
        self.assertEqual(found, 3)

    def test_rows_that_differ_in_features_are_not_a_conflict(self):
        trusted = [_row(f0="0.9", label="0")] * 5
        batch = [_row(f0="0.2", label="2")] * 3
        self.assertEqual(training_screens.label_conflicts(trusted, batch), 0)

    def test_a_batch_of_one_repeated_row_is_a_duplicate_concentration(self):
        batch = [_row()] * 50 + [_row(f0=str(i / 100)) for i in range(50)]
        share = training_screens.duplicate_share(batch)
        self.assertAlmostEqual(share, 0.5, places=1)

    def test_varied_rows_have_no_duplicate_concentration(self):
        batch = [_row(f0=str(i / 100)) for i in range(60)]
        self.assertEqual(training_screens.duplicate_share(batch), 0.0)

    def test_a_conflicting_batch_is_rejected_and_a_clean_one_is_not(self):
        trusted = [_row(label="0")] * 40
        bad = training_screens.screen_batch(trusted, [_row(label="2")] * 20)
        self.assertTrue(any(f["severity"] == "reject" for f in bad))
        good = training_screens.screen_batch(
            trusted, [_row(f0=str(i / 100), label="0") for i in range(20)])
        self.assertFalse(any(f["severity"] == "reject" for f in good))

    def test_a_batch_with_labels_swapped_against_a_separable_set_is_rejected(self):
        trusted = ([_row(f0=str(0.1 + i / 10000), label="0") for i in range(150)]
                   + [_row(f0=str(0.9 + i / 10000), label="2") for i in range(150)])
        fresh = [_row(f0=str(0.15 + i / 10000), label="2") for i in range(30)]
        found = training_screens.screen_batch(trusted, fresh)
        self.assertTrue(any(f["name"] == "label_disagreement" for f in found))
        honest = [_row(f0=str(0.15 + i / 10000), label="0") for i in range(30)]
        self.assertFalse(any(f["severity"] == "reject"
                             for f in training_screens.screen_batch(trusted, honest)))

    def test_a_small_batch_is_not_screened_for_duplicates(self):
        self.assertIsNone(training_screens.duplicate_finding([_row()] * 5))


class MergeProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.staged = temp_path(".csv")
        self.training = temp_path(".csv")
        self._saved = (config.AUTO_LABELED_CSV_PATH, config.TRAINING_CSV_PATH, config.DB_PATH)
        self.db_path = _support.make_logs_db()
        config.DB_PATH = self.db_path
        _support.reset_db_module()
        config.AUTO_LABELED_CSV_PATH = self.staged
        config.TRAINING_CSV_PATH = self.training
        for p in (self.staged, self.training):
            unlink(p)
        self.addCleanup(self._restore)

    def _restore(self):
        config.AUTO_LABELED_CSV_PATH, config.TRAINING_CSV_PATH, config.DB_PATH = self._saved
        _support.reset_db_module()
        for p in (self.staged, self.training, self.db_path,
                  training_ledger.ledger_path_for(self.training)):
            unlink(p)

    def _ledger(self):
        with open(training_ledger.ledger_path_for(self.training)) as f:
            return json.load(f)

    def test_a_merge_records_a_checksum_of_the_batch_and_the_sensor_version(self):
        rows = [_row(f0=str(i / 100)) for i in range(5)]
        _write(self.staged, rows)
        auto_label_review.merge_staged_rows()
        entry = self._ledger()[0]
        self.assertEqual(len(entry["batch_sha256"]), 64)
        self.assertEqual(entry["sensor_version"], config.VERSION)
        self.assertEqual(entry["label_source"], "auto_label_review")

    def test_the_checksum_follows_the_rows(self):
        a = training_ledger.batch_sha256([_row(f0="0.1")])
        b = training_ledger.batch_sha256([_row(f0="0.2")])
        self.assertNotEqual(a, b)
        self.assertEqual(a, training_ledger.batch_sha256([_row(f0="0.1")]))

    def test_a_batch_that_conflicts_with_the_trusted_set_is_refused_and_stays_staged(self):
        _write(self.training, [_row(label="0")] * 40)
        _write(self.staged, [_row(label="2")] * 20)
        with self.assertRaises(HTTPException) as ctx:
            auto_label_review.merge_staged_rows()
        self.assertEqual(ctx.exception.status_code, 409)
        with open(self.staged) as f:
            self.assertEqual(len(list(csv.reader(f))) - 1, 20)

    def test_a_refused_batch_merges_when_the_operator_forces_it(self):
        _write(self.training, [_row(label="0")] * 40)
        _write(self.staged, [_row(label="2")] * 20)
        result = auto_label_review.merge_staged_rows(force=True)
        self.assertEqual(result["merged"], 20)
        self.assertTrue(self._ledger()[0]["forced"])


if __name__ == "__main__":
    unittest.main()
