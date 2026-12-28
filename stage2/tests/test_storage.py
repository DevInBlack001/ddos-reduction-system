"""Tests for storage.py, the JSON persistence helpers."""

import json
import os
import stat
import unittest

import _support
from _support import temp_path, unlink

import storage


class LoadJsonFileTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path()
        os.unlink(self.path)  # start from "file does not exist"

    def tearDown(self):
        unlink(self.path)

    def test_creates_the_file_when_missing(self):
        storage.load_json_file(self.path, [])
        self.assertTrue(os.path.exists(self.path))

    def test_returns_the_default_when_missing(self):
        self.assertEqual(storage.load_json_file(self.path, ["seed"]), ["seed"])

    def test_writes_the_default_into_the_new_file(self):
        storage.load_json_file(self.path, {"a": 1})
        with open(self.path) as handle:
            self.assertEqual(json.load(handle), {"a": 1})

    def test_new_file_is_owner_only(self):
        storage.load_json_file(self.path, [])
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600, f"expected 0600, got {oct(mode)}")

    def test_reads_back_existing_content(self):
        with open(self.path, "w") as handle:
            json.dump(["198.51.100.1"], handle)
        self.assertEqual(storage.load_json_file(self.path, []), ["198.51.100.1"])

    def test_malformed_json_falls_back_to_default(self):
        with open(self.path, "w") as handle:
            handle.write("{not json at all")
        self.assertEqual(storage.load_json_file(self.path, ["fallback"]), ["fallback"])

    def test_empty_file_falls_back_to_default(self):
        open(self.path, "w").close()
        self.assertEqual(storage.load_json_file(self.path, {"k": "v"}), {"k": "v"})

    def test_malformed_json_does_not_destroy_the_file(self):
        with open(self.path, "w") as handle:
            handle.write("{still not json")
        storage.load_json_file(self.path, [])
        with open(self.path) as handle:
            self.assertEqual(handle.read(), "{still not json")

    def test_nested_structures_survive(self):
        payload = {"outer": {"inner": [1, 2, {"deep": True}]}}
        with open(self.path, "w") as handle:
            json.dump(payload, handle)
        self.assertEqual(storage.load_json_file(self.path, {}), payload)

    def test_does_not_follow_a_symlink_planted_at_the_path(self):
        real_target = temp_path()
        with open(real_target, "w") as handle:
            json.dump(["should not be read"], handle)
        os.symlink(real_target, self.path)
        try:
            self.assertEqual(storage.load_json_file(self.path, ["default"]), ["default"])
        finally:
            unlink(real_target)

    def test_no_temp_file_is_left_behind_after_creating_a_missing_file(self):
        storage.load_json_file(self.path, [])
        leftovers = [f for f in os.listdir(os.path.dirname(self.path))
                     if f.startswith(os.path.basename(self.path) + ".tmp")]
        self.assertEqual(leftovers, [])


class SaveJsonFileTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path()

    def tearDown(self):
        unlink(self.path)

    def test_writes_readable_json(self):
        storage.save_json_file(self.path, {"ip": "192.0.2.3"})
        with open(self.path) as handle:
            self.assertEqual(json.load(handle), {"ip": "192.0.2.3"})

    def test_saved_file_is_owner_only(self):
        storage.save_json_file(self.path, [])
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600, f"expected 0600, got {oct(mode)}")

    def test_overwrites_previous_content(self):
        storage.save_json_file(self.path, ["first"])
        storage.save_json_file(self.path, ["second"])
        with open(self.path) as handle:
            self.assertEqual(json.load(handle), ["second"])

    def test_unwritable_path_does_not_raise(self):
        # Enforcement calls this on a hot path; a failed write must be
        # logged and swallowed rather than taking the process down.
        storage.save_json_file("/proc/definitely/not/writable.json", {"a": 1})

    def test_round_trip_through_load(self):
        payload = {"victims": [{"ip": "192.0.2.4", "active": True}]}
        storage.save_json_file(self.path, payload)
        self.assertEqual(storage.load_json_file(self.path, {}), payload)

    def test_no_temp_file_is_left_behind_after_a_save(self):
        storage.save_json_file(self.path, ["a"])
        leftovers = [f for f in os.listdir(os.path.dirname(self.path))
                     if f.startswith(os.path.basename(self.path) + ".tmp")]
        self.assertEqual(leftovers, [])

    def test_a_reader_never_sees_a_half_written_file(self):
        # The atomic rename means an existing file is either the old
        # complete content or the new complete content, never a partial
        # write in between. Saving twice and reading after each call
        # exercises the rename path directly.
        storage.save_json_file(self.path, ["first"])
        first_read = storage.load_json_file(self.path, None)
        storage.save_json_file(self.path, ["second"])
        second_read = storage.load_json_file(self.path, None)
        self.assertEqual(first_read, ["first"])
        self.assertEqual(second_read, ["second"])


class LoadTrustedModelTests(unittest.TestCase):
    """A model file is unpickled, which runs code, so a file another account
    could have written must never be loaded."""

    def setUp(self):
        import joblib
        import tempfile
        self.directory = tempfile.mkdtemp()
        os.chmod(self.directory, 0o755)
        self.path = os.path.join(self.directory, "model.joblib")
        joblib.dump({"trees": 3}, self.path)
        os.chmod(self.path, 0o644)
        self._euid = os.geteuid

    def tearDown(self):
        import shutil
        storage.os.geteuid = self._euid
        shutil.rmtree(self.directory, ignore_errors=True)

    def test_a_model_written_by_the_running_account_is_loaded(self):
        self.assertEqual(storage.load_trusted_model(self.path), {"trees": 3})

    def test_a_world_writable_model_is_refused(self):
        os.chmod(self.path, 0o666)
        with self.assertRaises(PermissionError):
            storage.load_trusted_model(self.path)

    def test_a_model_in_a_world_writable_directory_is_refused(self):
        os.chmod(self.directory, 0o777)
        with self.assertRaises(PermissionError):
            storage.load_trusted_model(self.path)

    def test_a_group_writable_model_is_accepted_for_an_operator_but_refused_for_root(self):
        if os.geteuid() == 0:
            self.skipTest("the test account is root")
        os.chmod(self.path, 0o664)
        self.assertEqual(storage.load_trusted_model(self.path), {"trees": 3})
        storage.os.geteuid = lambda: 0
        with self.assertRaises(PermissionError):
            storage.load_trusted_model(self.path)

    def test_a_root_service_refuses_a_model_owned_by_another_account(self):
        if os.geteuid() == 0:
            self.skipTest("the test account is root")
        storage.os.geteuid = lambda: 0
        with self.assertRaises(PermissionError):
            storage.load_trusted_model(self.path)

    def test_a_symlink_in_place_of_the_model_is_refused(self):
        link = os.path.join(self.directory, "link.joblib")
        os.symlink(self.path, link)
        with self.assertRaises(OSError):
            storage.load_trusted_model(link)

    def test_a_directory_in_place_of_the_model_is_refused(self):
        with self.assertRaises(OSError):
            storage.load_trusted_model(self.directory)

    def test_a_missing_model_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            storage.load_trusted_model(os.path.join(self.directory, "absent.joblib"))

    def _record_hash(self, digest):
        import json
        with open(f"{self.path}.meta.json", "w") as f:
            json.dump({"sha256": digest}, f)

    def _digest(self):
        import hashlib
        with open(self.path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def test_a_model_matching_its_recorded_checksum_is_loaded(self):
        self._record_hash(self._digest())
        self.assertEqual(storage.load_trusted_model(self.path), {"trees": 3})

    def test_a_model_that_differs_from_its_recorded_checksum_is_refused(self):
        import joblib
        self._record_hash(self._digest())
        joblib.dump({"trees": 99}, self.path)
        os.chmod(self.path, 0o644)
        with self.assertRaises(storage.ModelIntegrityError):
            storage.load_trusted_model(self.path)

    def test_a_model_with_no_recorded_checksum_is_still_loaded(self):
        self.assertEqual(storage.load_trusted_model(self.path), {"trees": 3})


if __name__ == "__main__":
    unittest.main()
