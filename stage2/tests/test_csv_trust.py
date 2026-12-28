import os
import tempfile
import unittest
from unittest import mock

import _support  # noqa: F401

import csv_trust
import retrain_check


class CsvTrustTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "training.csv")
        with open(self.path, "w") as f:
            f.write("a,b\n1,2\n")
        os.chmod(self.path, 0o600)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_private_file_owned_by_the_running_user_is_accepted(self):
        self.assertIsNone(csv_trust.problem_with(self.path))

    def test_a_symlink_is_refused(self):
        link = os.path.join(self.tmp.name, "link.csv")
        os.symlink(self.path, link)
        self.assertIn("symlink", csv_trust.problem_with(link))

    def test_a_file_owned_by_another_account_is_refused(self):
        if os.geteuid() == 0:
            self.skipTest("the test account is root")
        with mock.patch("os.geteuid", return_value=self_uid() + 1):
            self.assertIn("owned by", csv_trust.problem_with(self.path))

    def test_a_group_writable_file_is_refused_when_running_as_root(self):
        os.chmod(self.path, 0o660)
        with mock.patch("os.geteuid", return_value=0), \
                mock.patch("csv_trust._owner_ok", return_value=True):
            self.assertIn("writable", csv_trust.problem_with(self.path))

    def test_a_group_writable_file_is_accepted_for_an_ordinary_user(self):
        if os.geteuid() == 0:
            self.skipTest("the test account is root")
        os.chmod(self.path, 0o660)
        self.assertIsNone(csv_trust.problem_with(self.path))

    def test_a_missing_file_is_reported(self):
        self.assertIn("cannot", csv_trust.problem_with(self.path + ".none"))

    def test_the_retrain_check_skips_an_untrusted_csv(self):
        link = os.path.join(self.tmp.name, "link.csv")
        os.symlink(self.path, link)
        with mock.patch("sys.argv", ["retrain_check.py", link, "model.joblib"]):
            self.assertEqual(retrain_check.main(), 1)


def self_uid():
    return os.geteuid()


if __name__ == "__main__":
    unittest.main()
