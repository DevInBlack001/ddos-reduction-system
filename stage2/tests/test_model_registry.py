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


if __name__ == "__main__":
    unittest.main()
