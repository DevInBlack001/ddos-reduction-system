"""Atomic writers must not follow a link planted at a predictable temp name."""

import json
import os
import tempfile
import unittest
from unittest import mock

import _support  # noqa: F401

import hyperparam_cache
import playbooks
import storage


class PlantedTempLinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("FLOD_FORCE_RESWEEP", None)
        self.victim = os.path.join(self.dir, "victim.txt")
        with open(self.victim, "w") as f:
            f.write("original")

    def tearDown(self):
        self.tmp.cleanup()

    def plant(self, target):
        for suffix in (".tmp", f".tmp{os.getpid()}"):
            os.symlink(self.victim, target + suffix)

    def victim_text(self):
        with open(self.victim) as f:
            return f.read()

    def leftovers(self, target):
        base = os.path.basename(target)
        return [n for n in os.listdir(self.dir)
                if n.startswith(base + ".") and not os.path.islink(os.path.join(self.dir, n))]

    def test_storage_write_ignores_a_planted_temp_link(self):
        target = os.path.join(self.dir, "state.json")
        self.plant(target)
        storage._atomic_write(target, lambda f: json.dump({"a": 1}, f))
        self.assertEqual(self.victim_text(), "original")
        with open(target) as f:
            self.assertEqual(json.load(f), {"a": 1})
        self.assertEqual(self.leftovers(target), [])

    def test_playbook_report_write_ignores_a_planted_temp_link(self):
        target = os.path.join(self.dir, "report.pdf")
        self.plant(target)
        playbooks._atomic_write_bytes(target, b"%PDF")
        self.assertEqual(self.victim_text(), "original")
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"%PDF")
        self.assertEqual(self.leftovers(target), [])

    def test_hyperparam_cache_write_ignores_a_planted_temp_link(self):
        model = os.path.join(self.dir, "model.joblib")
        target = hyperparam_cache.cache_path_for(model)
        self.plant(target)
        hyperparam_cache.write_cached(model, "max_depth", 4)
        self.assertEqual(self.victim_text(), "original")
        self.assertEqual(hyperparam_cache.read_cached(model, "max_depth"), 4)
        self.assertEqual(self.leftovers(target), [])

    def test_a_failed_write_leaves_no_temp_file(self):
        target = os.path.join(self.dir, "state.json")

        def boom(f):
            raise RuntimeError("write failed")

        with self.assertRaises(RuntimeError):
            storage._atomic_write(target, boom)
        self.assertEqual(self.leftovers(target), [])


if __name__ == "__main__":
    unittest.main()
