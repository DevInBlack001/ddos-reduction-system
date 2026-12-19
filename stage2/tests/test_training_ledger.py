import csv
import json
import os
import unittest

from fastapi import HTTPException

import _support
from _support import temp_path, unlink

import auto_label
import auto_label_review
import config
import training_ledger


def _row(ts="1000000.0", label="0", sigma_h="0.1", sigma_r="7.1"):
    return ["0.9", "20.0", "0.9", "20.0", sigma_h, sigma_r, "1.0", "0.1",
            "0.9", "0.1", "0.1", ts, label]


def _write(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


class SummaryAndWarningTests(unittest.TestCase):
    def test_summary_counts_labels_and_takes_sigma_medians(self):
        s = training_ledger.summarize_batch([_row(label="0"), _row(label="2"), _row(label="2")])
        self.assertEqual(s["label_counts"], {"0": 1, "2": 2})
        self.assertEqual(s["sigma_r_median"], 7.1)

    def test_a_different_sigma_regime_is_reported(self):
        old = [_row(sigma_r="50.0") for _ in range(120)]
        new = [_row(sigma_r="7.1") for _ in range(10)]
        self.assertIn("sigma_r", training_ledger.regime_warning(old, new))

    def test_a_matching_regime_is_not_reported(self):
        old = [_row() for _ in range(120)]
        self.assertIsNone(training_ledger.regime_warning(old, [_row()]))

    def test_a_small_existing_set_skips_the_regime_check(self):
        self.assertIsNone(training_ledger.regime_warning([_row(sigma_r="50.0")], [_row()]))

    def test_a_class_under_the_minimum_share_is_reported(self):
        msg = training_ledger.class_share_warning({"0": 90, "1": 5, "2": 5})
        self.assertIn("Flash Crowd", msg)
        self.assertIn("DDoS", msg)

    def test_balanced_classes_are_not_reported(self):
        self.assertIsNone(training_ledger.class_share_warning({"0": 30, "1": 30, "2": 40}))


class MergeLedgerTests(unittest.TestCase):
    def setUp(self):
        self._saved = (config.AUTO_LABELED_CSV_PATH, config.TRAINING_CSV_PATH,
                       config.PRETRAINING_CSV_PATH, config.ANOMALOUS_CSV_PATH,
                       config.DDOS_CAPTURE_CSV_PATH, config.DB_PATH)
        self.db_path = _support.make_logs_db()
        config.DB_PATH = self.db_path
        _support.reset_db_module()
        self.staged = temp_path(".csv")
        self.training = temp_path(".csv")
        self.pre = temp_path(".csv")
        self.anomalous = temp_path(".csv")
        self.ddos = temp_path(".csv")
        for p in (self.staged, self.training, self.pre, self.anomalous, self.ddos):
            unlink(p)
        prior = os.environ.get("FLOD_TUNING_FILE")
        os.environ["FLOD_TUNING_FILE"] = "/nonexistent/tuning.env"
        self.addCleanup(
            lambda: os.environ.pop("FLOD_TUNING_FILE", None) if prior is None
            else os.environ.__setitem__("FLOD_TUNING_FILE", prior))
        config.AUTO_LABELED_CSV_PATH = self.staged
        config.TRAINING_CSV_PATH = self.training
        config.PRETRAINING_CSV_PATH = self.pre
        config.ANOMALOUS_CSV_PATH = self.anomalous
        config.DDOS_CAPTURE_CSV_PATH = self.ddos

    def tearDown(self):
        _support.reset_db_module()
        (config.AUTO_LABELED_CSV_PATH, config.TRAINING_CSV_PATH,
         config.PRETRAINING_CSV_PATH, config.ANOMALOUS_CSV_PATH,
         config.DDOS_CAPTURE_CSV_PATH, config.DB_PATH) = self._saved
        unlink(self.db_path, self.staged, self.training, self.pre, self.anomalous,
               self.ddos, training_ledger.ledger_path_for(self.training),
               training_ledger.operator_counter_path())

    def test_merge_writes_a_ledger_entry(self):
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row(label="2"), _row(label="0")])
        auto_label_review.merge_staged_rows()
        with open(training_ledger.ledger_path_for(self.training)) as f:
            entries = json.load(f)
        self.assertEqual(entries[0]["rows"], 2)
        self.assertEqual(entries[0]["label_counts"], {"2": 1, "0": 1})

    def test_merge_returns_the_class_share_warning(self):
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row(label="2")] * 10)
        result = auto_label_review.merge_staged_rows()
        self.assertTrue(any("under" in w for w in result["warnings"]))

    def test_stage_range_labels_rows_and_counts_them_as_operator_labelled(self):
        _write(self.pre, auto_label.BASE_CSV_HEADER,
               [_row(ts="100.0"), _row(ts="200.0"), _row(ts="900.0")])
        result = auto_label_review.stage_range({"start": 50, "end": 300, "label": "2"})
        self.assertEqual(result["staged"], 2)
        auto_label_review.merge_staged_rows()
        with open(training_ledger.ledger_path_for(self.training)) as f:
            entry = json.load(f)[0]
        self.assertEqual(entry["operator_labelled_rows"], 2)
        self.assertEqual(entry["label_counts"], {"2": 2})

    def test_stage_range_refuses_a_bad_label(self):
        with self.assertRaises(HTTPException) as ctx:
            auto_label_review.stage_range({"start": 1, "end": 2, "label": "9"})
        self.assertEqual(ctx.exception.status_code, 400)

    def test_stage_range_refuses_an_empty_range(self):
        _write(self.pre, auto_label.BASE_CSV_HEADER, [_row(ts="100.0")])
        with self.assertRaises(HTTPException) as ctx:
            auto_label_review.stage_range({"start": 500, "end": 600, "label": "0"})
        self.assertEqual(ctx.exception.status_code, 404)

    def test_stage_range_does_not_stage_the_same_rows_twice(self):
        _write(self.pre, auto_label.BASE_CSV_HEADER, [_row(ts="100.0")])
        auto_label_review.stage_range({"start": 0, "end": 200, "label": "0"})
        with self.assertRaises(HTTPException) as ctx:
            auto_label_review.stage_range({"start": 0, "end": 200, "label": "0"})
        self.assertEqual(ctx.exception.status_code, 409)


class TuningTagTests(MergeLedgerTests):
    def setUp(self):
        super().setUp()
        self.tuning = temp_path(".env")
        unlink(self.tuning)
        self._env = {k: os.environ.get(k) for k in ("FLOD_TUNING_FILE", "FLOD_TUNING_TAG")}
        os.environ["FLOD_TUNING_FILE"] = self.tuning
        os.environ.pop("FLOD_TUNING_TAG", None)

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        unlink(self.tuning)
        super().tearDown()

    def _write_tuning(self, tag):
        with open(self.tuning, "w") as f:
            f.write(f"FLOD_TUNING=--rate-sigma-floor 7.1\nFLOD_TUNING_TAG={tag}\n")

    def test_no_file_and_no_variable_gives_an_empty_tag(self):
        self.assertEqual(training_ledger.current_tuning_tag(), "")

    def test_the_tuning_file_tag_is_used(self):
        self._write_tuning("cal-abc12345")
        self.assertEqual(training_ledger.current_tuning_tag(), "cal-abc12345")

    def test_the_environment_tag_is_used_when_there_is_no_file(self):
        os.environ["FLOD_TUNING_TAG"] = "lab-default"
        self.assertEqual(training_ledger.current_tuning_tag(), "lab-default")

    def test_the_tuning_file_wins_over_the_environment(self):
        os.environ["FLOD_TUNING_TAG"] = "lab-default"
        self._write_tuning("cal-abc12345")
        self.assertEqual(training_ledger.current_tuning_tag(), "cal-abc12345")

    def test_a_tag_with_unsafe_characters_is_ignored(self):
        self._write_tuning("bad tag; rm")
        self.assertEqual(training_ledger.current_tuning_tag(), "")

    def test_a_symlinked_tuning_file_is_not_followed(self):
        real = temp_path(".env")
        with open(real, "w") as f:
            f.write("FLOD_TUNING_TAG=cal-linked00\n")
        os.symlink(real, self.tuning)
        try:
            self.assertEqual(training_ledger.current_tuning_tag(), "")
        finally:
            unlink(real)

    def test_merge_records_the_tag_in_the_ledger(self):
        self._write_tuning("cal-abc12345")
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row()])
        auto_label_review.merge_staged_rows()
        with open(training_ledger.ledger_path_for(self.training)) as f:
            self.assertEqual(json.load(f)[0]["tuning_tag"], "cal-abc12345")

    def test_a_changed_tag_since_the_last_merge_is_warned_about(self):
        self._write_tuning("cal-aaaaaaaa")
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row()])
        auto_label_review.merge_staged_rows()
        self._write_tuning("cal-bbbbbbbb")
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row(ts="2000000.0")])
        result = auto_label_review.merge_staged_rows()
        self.assertTrue(any("cal-bbbbbbbb" in w and "cal-aaaaaaaa" in w for w in result["warnings"]))

    def test_an_unchanged_tag_is_not_warned_about(self):
        self._write_tuning("cal-aaaaaaaa")
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row()])
        auto_label_review.merge_staged_rows()
        _write(self.staged, auto_label.BASE_CSV_HEADER, [_row(ts="2000000.0")])
        result = auto_label_review.merge_staged_rows()
        self.assertFalse(any("tuning tag" in w for w in result["warnings"]))


if __name__ == "__main__":
    unittest.main()
