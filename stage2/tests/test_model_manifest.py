import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import model_registry
import storage


class ModelManifestTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.chmod(self.dir, 0o755)
        self.rf = os.path.join(self.dir, "ddos_rf_model.joblib")
        self.gb = os.path.join(self.dir, "ddos_gb_model.joblib")
        self.manifest = os.path.join(self.dir, "models.manifest.json")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def promote(self, path, model):
        model_registry.promote_model(model, path)
        os.chmod(path, 0o644)

    def entries(self):
        with open(self.manifest) as f:
            return json.load(f)["models"]

    def test_promoting_a_model_lists_it_in_the_manifest(self):
        self.promote(self.rf, {"v": 1})
        entry = self.entries()["ddos_rf_model.joblib"]
        self.assertEqual(entry["sha256"], model_registry.file_sha256(self.rf))
        self.assertIn("feature_set", entry)
        self.assertIn("trained_at", entry)

    def test_promoting_a_second_model_keeps_the_first_entry(self):
        self.promote(self.rf, {"v": 1})
        self.promote(self.gb, {"v": 2})
        self.assertEqual(set(self.entries()), {"ddos_rf_model.joblib", "ddos_gb_model.joblib"})

    def test_rollback_updates_the_manifest_to_the_restored_file(self):
        self.promote(self.rf, {"v": 1})
        self.promote(self.rf, {"v": 2})
        model_registry.rollback(self.rf)
        self.assertEqual(self.entries()["ddos_rf_model.joblib"]["sha256"],
                         model_registry.file_sha256(self.rf))

    def test_a_model_swapped_together_with_its_metadata_is_refused(self):
        self.promote(self.rf, {"v": 1})
        self.promote(self.gb, {"v": 2})
        shutil.copy(self.gb, self.rf)
        shutil.copy(model_registry.meta_path_for(self.gb), model_registry.meta_path_for(self.rf))
        with self.assertRaises(storage.ModelIntegrityError):
            storage.load_trusted_model(self.rf)

    def test_a_model_loads_when_there_is_no_manifest(self):
        self.promote(self.rf, {"v": 1})
        os.remove(self.manifest)
        self.assertEqual(storage.load_trusted_model(self.rf), {"v": 1})

    def test_a_model_loads_when_the_manifest_has_no_entry_for_it(self):
        self.promote(self.rf, {"v": 1})
        with open(self.manifest, "w") as f:
            json.dump({"models": {}}, f)
        self.assertEqual(storage.load_trusted_model(self.rf), {"v": 1})

    def test_a_listed_model_that_matches_the_manifest_loads(self):
        self.promote(self.rf, {"v": 1})
        self.assertEqual(storage.load_trusted_model(self.rf), {"v": 1})

    def test_a_symlinked_manifest_is_not_followed(self):
        self.promote(self.rf, {"v": 1})
        other = os.path.join(self.dir, "other.json")
        with open(other, "w") as f:
            json.dump({"models": {"ddos_rf_model.joblib": {"sha256": "0" * 64}}}, f)
        os.remove(self.manifest)
        os.symlink(other, self.manifest)
        self.assertEqual(storage.load_trusted_model(self.rf), {"v": 1})


if __name__ == "__main__":
    unittest.main()
