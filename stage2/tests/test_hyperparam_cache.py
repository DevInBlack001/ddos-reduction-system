import json
import os
import tempfile
import unittest

import _support  # noqa: F401

import hyperparam_cache


class HyperparamCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.model_path = os.path.join(self.tmp.name, "model.joblib")
        self._old_force = os.environ.pop("FLOD_FORCE_RESWEEP", None)

    def tearDown(self):
        self.tmp.cleanup()
        if self._old_force is not None:
            os.environ["FLOD_FORCE_RESWEEP"] = self._old_force

    def test_nothing_cached_yet_reads_as_none(self):
        self.assertIsNone(hyperparam_cache.read_cached(self.model_path, "max_depth"))

    def test_a_written_value_round_trips(self):
        hyperparam_cache.write_cached(self.model_path, "max_depth", 5)
        self.assertEqual(hyperparam_cache.read_cached(self.model_path, "max_depth"), 5)

    def test_separate_keys_do_not_clobber_each_other(self):
        hyperparam_cache.write_cached(self.model_path, "max_depth", 5)
        hyperparam_cache.write_cached(self.model_path, "contamination", 0.15)
        self.assertEqual(hyperparam_cache.read_cached(self.model_path, "max_depth"), 5)
        self.assertEqual(hyperparam_cache.read_cached(self.model_path, "contamination"), 0.15)

    def test_force_resweep_ignores_an_existing_cache(self):
        hyperparam_cache.write_cached(self.model_path, "max_depth", 5)
        os.environ["FLOD_FORCE_RESWEEP"] = "1"
        self.assertIsNone(hyperparam_cache.read_cached(self.model_path, "max_depth"))

    def test_a_corrupt_cache_file_reads_as_none_rather_than_raising(self):
        path = hyperparam_cache.cache_path_for(self.model_path)
        with open(path, "w") as f:
            f.write("not json")
        self.assertIsNone(hyperparam_cache.read_cached(self.model_path, "max_depth"))

    def test_writing_again_overwrites_the_stale_value(self):
        hyperparam_cache.write_cached(self.model_path, "max_depth", 5)
        hyperparam_cache.write_cached(self.model_path, "max_depth", 7)
        self.assertEqual(hyperparam_cache.read_cached(self.model_path, "max_depth"), 7)

    def test_cache_file_is_valid_json_on_disk(self):
        hyperparam_cache.write_cached(self.model_path, "max_depth", 5)
        with open(hyperparam_cache.cache_path_for(self.model_path)) as f:
            self.assertEqual(json.load(f), {"max_depth": 5})


if __name__ == "__main__":
    unittest.main()
