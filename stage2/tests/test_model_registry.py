import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import joblib

import model_registry


class ModelRegistryTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "m.joblib")

    def tearDown(self):
        self.dir.cleanup()

    def test_first_save_writes_the_model_and_metadata_without_a_previous_copy(self):
        model_registry.promote_model({"v": 1}, self.path, {"rows": 10})
        self.assertEqual(joblib.load(self.path), {"v": 1})
        self.assertEqual(model_registry.read_meta(self.path)["rows"], 10)
        self.assertFalse(os.path.exists(model_registry.prev_path_for(self.path)))

    def test_second_save_keeps_the_old_model_as_previous(self):
        model_registry.promote_model({"v": 1}, self.path)
        model_registry.promote_model({"v": 2}, self.path)
        self.assertEqual(joblib.load(self.path), {"v": 2})
        self.assertEqual(joblib.load(model_registry.prev_path_for(self.path)), {"v": 1})

    def test_rollback_restores_the_previous_model(self):
        model_registry.promote_model({"v": 1}, self.path)
        model_registry.promote_model({"v": 2}, self.path)
        self.assertTrue(model_registry.rollback(self.path))
        self.assertEqual(joblib.load(self.path), {"v": 1})

    def test_promotion_records_the_checksum_of_the_saved_file(self):
        import hashlib
        model_registry.promote_model({"v": 1}, self.path)
        with open(self.path, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(model_registry.read_meta(self.path)["sha256"], want)

    def test_rollback_updates_the_recorded_checksum_to_the_restored_file(self):
        import hashlib
        model_registry.promote_model({"v": 1}, self.path)
        model_registry.promote_model({"v": 2}, self.path)
        model_registry.rollback(self.path)
        with open(self.path, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(model_registry.read_meta(self.path)["sha256"], want)

    def test_rollback_without_a_previous_model_reports_false(self):
        model_registry.promote_model({"v": 1}, self.path)
        self.assertFalse(model_registry.rollback(self.path))

    def test_failed_dump_leaves_the_deployed_model_untouched(self):
        model_registry.promote_model({"v": 1}, self.path)
        with self.assertRaises(Exception):
            model_registry.promote_model(lambda: None, self.path)
        self.assertEqual(joblib.load(self.path), {"v": 1})
        self.assertFalse(os.path.exists(f"{self.path}.tmp"))

    def test_missing_metadata_reads_as_none(self):
        self.assertIsNone(model_registry.read_meta(self.path))


class GateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "m.joblib")
        for name in ("FLOD_SKIP_GATE", "FLOD_GATE_FLOOR", "FLOD_GATE_TOLERANCE"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)

    def tearDown(self):
        self.dir.cleanup()

    def test_candidate_below_the_floor_is_rejected(self):
        model_registry.promote_model({"v": 1}, self.path, {})
        ok, _ = model_registry.gate_decision(self.path, 0.80)
        self.assertFalse(ok)

    def test_first_model_is_accepted_whatever_its_accuracy(self):
        ok, _ = model_registry.gate_decision(self.path, 0.50)
        self.assertTrue(ok)
        self.assertTrue(model_registry.promote_if_passes({"v": 1}, self.path, {"loso_acc": 0.50}))
        self.assertEqual(joblib.load(self.path), {"v": 1})

    def test_candidate_close_to_the_deployed_accuracy_passes(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.97})
        ok, _ = model_registry.gate_decision(self.path, 0.96)
        self.assertTrue(ok)

    def test_candidate_far_below_the_deployed_accuracy_is_rejected(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.99})
        ok, _ = model_registry.gate_decision(self.path, 0.95)
        self.assertFalse(ok)

    def test_a_sampled_score_near_the_floor_needs_a_full_evaluation(self):
        model_registry.promote_model({"v": 1}, self.path, {})
        self.assertTrue(model_registry.needs_full_evaluation(self.path, 0.888))
        self.assertTrue(model_registry.needs_full_evaluation(self.path, 0.93))

    def test_a_sampled_score_clear_of_the_floor_is_decisive(self):
        model_registry.promote_model({"v": 1}, self.path, {})
        self.assertFalse(model_registry.needs_full_evaluation(self.path, 0.97))
        self.assertFalse(model_registry.needs_full_evaluation(self.path, 0.80))

    def test_a_sampled_score_near_the_deployed_limit_needs_a_full_evaluation(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.99})
        self.assertTrue(model_registry.needs_full_evaluation(self.path, 0.95))
        self.assertFalse(model_registry.needs_full_evaluation(self.path, 0.85))

    def test_a_sampled_deployed_accuracy_widens_the_band(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.99, "sampled_folds": 100})
        self.assertTrue(model_registry.needs_full_evaluation(self.path, 0.915))

    def test_nothing_deployed_needs_no_full_evaluation(self):
        self.assertFalse(model_registry.needs_full_evaluation(self.path, 0.90))

    def test_the_gate_applies_no_margin_to_a_borderline_score(self):
        model_registry.promote_model({"v": 1}, self.path, {})
        self.assertFalse(model_registry.gate_decision(self.path, 0.888)[0])

    def test_a_promoted_model_records_its_feature_set(self):
        os.environ["FLOD_FEATURE_SET"] = "portable"
        self.addCleanup(os.environ.pop, "FLOD_FEATURE_SET", None)
        model_registry.promote_model({"v": 1}, self.path, {})
        self.assertEqual(model_registry.read_meta(self.path)["feature_set"], "portable")

    def test_a_model_trained_with_another_feature_set_is_flagged(self):
        model_registry.promote_model({"v": 1}, self.path, {"feature_set": "local"})
        self.assertIn("local", model_registry.feature_set_mismatch(self.path, "portable"))

    def test_a_matching_or_unrecorded_feature_set_is_not_flagged(self):
        model_registry.promote_model({"v": 1}, self.path, {"feature_set": "portable"})
        self.assertIsNone(model_registry.feature_set_mismatch(self.path, "portable"))
        with open(model_registry.meta_path_for(self.path), "w") as f:
            f.write("{}")
        self.assertIsNone(model_registry.feature_set_mismatch(self.path, "portable"))

    def test_unmeasured_candidate_passes(self):
        self.assertTrue(model_registry.gate_decision(self.path, None)[0])
        self.assertTrue(model_registry.gate_decision(self.path, -1.0)[0])

    def test_rejected_candidate_leaves_the_deployed_model_in_place(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.99})
        saved = model_registry.promote_if_passes({"v": 2}, self.path, {"loso_acc": 0.90})
        self.assertFalse(saved)
        self.assertEqual(joblib.load(self.path), {"v": 1})
        self.assertEqual(model_registry.read_meta(self.path)["loso_acc"], 0.99)

    def test_skip_gate_variable_lets_a_weak_candidate_through(self):
        model_registry.promote_model({"v": 1}, self.path, {"loso_acc": 0.99})
        os.environ["FLOD_SKIP_GATE"] = "1"
        try:
            self.assertTrue(model_registry.promote_if_passes({"v": 2}, self.path, {"loso_acc": 0.5}))
        finally:
            os.environ.pop("FLOD_SKIP_GATE", None)


class OutlierGateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "if.joblib")
        for name in ("FLOD_SKIP_GATE", "FLOD_GATE_BENIGN_CAP", "FLOD_GATE_OUTLIER_TOLERANCE"):
            saved = os.environ.pop(name, None)
            if saved is not None:
                self.addCleanup(os.environ.__setitem__, name, saved)

    def tearDown(self):
        self.dir.cleanup()

    def _deploy(self, benign=0.04, ddos=0.30):
        model_registry.promote_model(
            {"v": 1}, self.path, {"benign_outlier_rate": benign, "ddos_outlier_rate": ddos})

    def test_first_isolation_forest_is_accepted_whatever_its_rates(self):
        self.assertTrue(model_registry.promote_if_passes(
            {"v": 1}, self.path, {"benign_outlier_rate": 0.40, "ddos_outlier_rate": 0.5}))

    def test_candidate_over_the_benign_cap_is_rejected(self):
        self._deploy()
        saved = model_registry.promote_if_passes(
            {"v": 2}, self.path, {"benign_outlier_rate": 0.12, "ddos_outlier_rate": 0.4})
        self.assertFalse(saved)
        self.assertEqual(joblib.load(self.path), {"v": 1})

    def test_candidate_whose_ddos_rate_collapses_is_rejected(self):
        self._deploy(ddos=0.30)
        saved = model_registry.promote_if_passes(
            {"v": 2}, self.path, {"benign_outlier_rate": 0.04, "ddos_outlier_rate": 0.10})
        self.assertFalse(saved)

    def test_candidate_with_similar_rates_is_promoted(self):
        self._deploy()
        saved = model_registry.promote_if_passes(
            {"v": 2}, self.path, {"benign_outlier_rate": 0.045, "ddos_outlier_rate": 0.27})
        self.assertTrue(saved)
        self.assertEqual(joblib.load(self.path), {"v": 2})

    def test_unmeasured_rates_pass(self):
        self._deploy()
        self.assertTrue(model_registry.promote_if_passes(
            {"v": 2}, self.path, {"benign_outlier_rate": None, "ddos_outlier_rate": None}))


class RetrainCheckTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.model = os.path.join(self.dir.name, "m.joblib")
        self.csv = os.path.join(self.dir.name, "t.csv")

    def tearDown(self):
        self.dir.cleanup()

    def _write_csv(self, rows):
        with open(self.csv, "w") as f:
            f.write("a,label\n")
            for _ in range(rows):
                f.write("1,0\n")

    def test_no_training_record_means_retrain(self):
        import retrain_check
        self._write_csv(10)
        self.assertTrue(retrain_check.should_retrain(self.csv, self.model, 500)[0])

    def test_few_new_rows_skips_the_retrain(self):
        import retrain_check
        model_registry.promote_model({"v": 1}, self.model, {"csv_rows": 1000})
        self._write_csv(1100)
        self.assertFalse(retrain_check.should_retrain(self.csv, self.model, 500)[0])

    def test_enough_new_rows_triggers_the_retrain(self):
        import retrain_check
        model_registry.promote_model({"v": 1}, self.model, {"csv_rows": 1000})
        self._write_csv(1600)
        self.assertTrue(retrain_check.should_retrain(self.csv, self.model, 500)[0])


if __name__ == "__main__":
    unittest.main()
