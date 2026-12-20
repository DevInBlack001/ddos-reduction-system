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


class SampleFoldsTests(unittest.TestCase):
    def labels(self, n0, n1, n2):
        out, sid = {}, 0
        for label, n in ((0, n0), (1, n1), (2, n2)):
            for _ in range(n):
                out[sid] = label
                sid += 1
        return out

    def test_fewer_sessions_than_the_cap_are_all_kept(self):
        labels = self.labels(5, 5, 5)
        self.assertEqual(hyperparam_cache.sample_folds(labels, 100), sorted(labels))

    def test_zero_cap_keeps_every_session(self):
        labels = self.labels(50, 50, 50)
        self.assertEqual(hyperparam_cache.sample_folds(labels, 0), sorted(labels))

    def test_a_capped_sample_stays_near_the_cap(self):
        picked = hyperparam_cache.sample_folds(self.labels(300, 300, 171), 100)
        self.assertLessEqual(len(picked), 103)
        self.assertGreaterEqual(len(picked), 97)

    def test_each_label_keeps_its_share_and_at_least_one_fold(self):
        labels = self.labels(2, 700, 69)
        picked = hyperparam_cache.sample_folds(labels, 50)
        counts = {l: sum(1 for s in picked if labels[s] == l) for l in (0, 1, 2)}
        self.assertGreaterEqual(counts[0], 1)
        self.assertGreater(counts[1], counts[2])

    def test_a_chosen_session_stays_chosen_when_more_sessions_arrive(self):
        labels = {float(i): i % 3 for i in range(600)}
        before = set(hyperparam_cache.sample_folds(labels, 60))
        grown = dict(labels)
        grown.update({float(i): i % 3 for i in range(600, 660)})
        after = set(hyperparam_cache.sample_folds(grown, 60))
        self.assertGreaterEqual(len(before & after), 50)

    def test_the_same_sessions_give_the_same_sample(self):
        labels = self.labels(40, 80, 40)
        self.assertEqual(hyperparam_cache.sample_folds(labels, 30),
                         hyperparam_cache.sample_folds(dict(labels), 30))

    def test_the_cap_comes_from_the_environment_with_a_default(self):
        old = os.environ.pop("FLOD_LOSO_MAX_FOLDS", None)
        try:
            self.assertEqual(hyperparam_cache.resolve_max_folds(), hyperparam_cache.DEFAULT_MAX_FOLDS)
            os.environ["FLOD_LOSO_MAX_FOLDS"] = "40"
            self.assertEqual(hyperparam_cache.resolve_max_folds(), 40)
            os.environ["FLOD_LOSO_MAX_FOLDS"] = "junk"
            self.assertEqual(hyperparam_cache.resolve_max_folds(), hyperparam_cache.DEFAULT_MAX_FOLDS)
        finally:
            os.environ.pop("FLOD_LOSO_MAX_FOLDS", None)
            if old is not None:
                os.environ["FLOD_LOSO_MAX_FOLDS"] = old


if __name__ == "__main__":
    unittest.main()
