"""The integrity status the dashboard shows for each deployed model."""

import json
import os
import shutil
import tempfile
import unittest

import _support  # noqa: F401

import model_registry


class IntegrityStatusTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "m.joblib")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_a_promoted_model_is_verified(self):
        model_registry.promote_model({"v": 1}, self.path)
        status = model_registry.integrity_status(self.path)
        self.assertEqual(status["state"], "verified")
        self.assertEqual(len(status["sha256"]), 64)

    def test_a_promoted_model_is_listed_in_the_manifest(self):
        model_registry.promote_model({"v": 1}, self.path)
        self.assertEqual(model_registry.integrity_status(self.path)["manifest"], "listed")

    def test_a_missing_manifest_is_reported_as_absent(self):
        model_registry.promote_model({"v": 1}, self.path)
        os.remove(model_registry.manifest_path_for(self.path))
        self.assertEqual(model_registry.integrity_status(self.path)["manifest"], "no manifest")

    def test_a_model_left_out_of_the_manifest_is_reported(self):
        other = os.path.join(self.dir, "other.joblib")
        model_registry.promote_model({"v": 2}, other)
        model_registry.promote_model({"v": 1}, self.path)
        models = model_registry.read_manifest(self.path)
        models.pop("m.joblib")
        with open(model_registry.manifest_path_for(self.path), "w") as f:
            json.dump({"models": models}, f)
        self.assertEqual(model_registry.integrity_status(self.path)["manifest"], "not listed")

    def test_a_missing_model_is_reported_missing(self):
        self.assertEqual(model_registry.integrity_status(self.path)["state"], "missing")

    def test_a_changed_file_is_reported_as_a_mismatch(self):
        model_registry.promote_model({"v": 1}, self.path)
        with open(self.path, "ab") as f:
            f.write(b"x")
        self.assertEqual(model_registry.integrity_status(self.path)["state"], "mismatch")

    def test_a_model_with_no_recorded_checksum_is_unverified(self):
        model_registry.promote_model({"v": 1}, self.path)
        os.remove(model_registry.meta_path_for(self.path))
        os.remove(model_registry.manifest_path_for(self.path))
        self.assertEqual(model_registry.integrity_status(self.path)["state"], "unverified")

    def test_a_model_changed_with_its_metadata_still_fails_the_manifest(self):
        model_registry.promote_model({"v": 1}, self.path)
        with open(self.path, "ab") as f:
            f.write(b"x")
        meta = model_registry.read_meta(self.path)
        meta["sha256"] = model_registry.file_sha256(self.path)
        with open(model_registry.meta_path_for(self.path), "w") as f:
            json.dump(meta, f)
        self.assertEqual(model_registry.integrity_status(self.path)["state"], "mismatch")


class LoadResultTests(unittest.TestCase):
    def test_a_model_stage_two_never_tried_has_no_load_result(self):
        self.assertIsNone(model_registry.load_result("/nonexistent/untried.joblib"))

    def test_a_loaded_model_is_reported_as_loaded(self):
        model_registry.record_load("/x/loaded.joblib")
        self.assertEqual(model_registry.load_result("/x/loaded.joblib"), {"loaded": True, "error": None})

    def test_a_model_that_failed_to_load_keeps_a_short_reason(self):
        model_registry.record_load("/x/failed.joblib", ValueError("y" * 500))
        result = model_registry.load_result("/x/failed.joblib")
        self.assertFalse(result["loaded"])
        self.assertEqual(len(result["error"]), 200)

    def test_a_later_successful_load_clears_the_failure(self):
        model_registry.record_load("/x/again.joblib", "broken")
        model_registry.record_load("/x/again.joblib")
        self.assertTrue(model_registry.load_result("/x/again.joblib")["loaded"])


if __name__ == "__main__":
    unittest.main()
