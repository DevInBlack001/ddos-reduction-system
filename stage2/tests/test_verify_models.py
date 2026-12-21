"""scripts/verify_models.sh accepts only a release signed by the project key."""

import os
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "verify_models.sh"))
KEYGEN = shutil.which("ssh-keygen")


def make_key(directory, name):
    path = os.path.join(directory, name)
    subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", path], check=True)
    with open(path + ".pub") as handle:
        return path, handle.read().split()


@unittest.skipIf(KEYGEN is None, "ssh-keygen is not installed")
class VerifyModelsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.release = os.path.join(self.tmp, "release")
        os.mkdir(self.release)
        with open(os.path.join(self.release, "ddos_rf_model.joblib"), "wb") as handle:
            handle.write(b"model bytes")
        self.key, pub = make_key(self.tmp, "good")
        self.allowed = os.path.join(self.tmp, "allowed")
        with open(self.allowed, "w") as handle:
            handle.write(f"flod-models {pub[0]} {pub[1]}\n")
        self.sign(self.key)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sign(self, key):
        sums = os.path.join(self.release, "SHA256SUMS")
        out = subprocess.run(["sha256sum", "ddos_rf_model.joblib"], cwd=self.release,
                             capture_output=True, text=True, check=True).stdout
        with open(sums, "w") as handle:
            handle.write(out)
        sig = sums + ".sig"
        if os.path.exists(sig):
            os.remove(sig)
        subprocess.run([KEYGEN, "-Y", "sign", "-f", key, "-n", "flod-models", sums],
                       check=True, capture_output=True)

    def verify(self, allowed=None):
        return subprocess.run(["bash", SCRIPT, self.release, allowed or self.allowed],
                              capture_output=True, text=True)

    def test_a_release_signed_by_the_project_key_is_accepted(self):
        self.assertEqual(self.verify().returncode, 0)

    def test_a_model_changed_after_signing_is_rejected(self):
        with open(os.path.join(self.release, "ddos_rf_model.joblib"), "wb") as handle:
            handle.write(b"other bytes")
        self.assertNotEqual(self.verify().returncode, 0)

    def test_a_checksum_list_changed_after_signing_is_rejected(self):
        sums = os.path.join(self.release, "SHA256SUMS")
        with open(sums, "a") as handle:
            handle.write("\n")
        self.assertNotEqual(self.verify().returncode, 0)

    def test_a_release_signed_by_another_key_is_rejected(self):
        other, _ = make_key(self.tmp, "other")
        self.sign(other)
        self.assertNotEqual(self.verify().returncode, 0)

    def test_a_release_without_a_signature_is_rejected(self):
        os.remove(os.path.join(self.release, "SHA256SUMS.sig"))
        self.assertNotEqual(self.verify().returncode, 0)

    def test_a_signers_file_without_a_key_rejects_everything(self):
        empty = os.path.join(self.tmp, "empty")
        with open(empty, "w") as handle:
            handle.write("# no key configured\n")
        result = self.verify(empty)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No signing key", result.stderr)


if __name__ == "__main__":
    unittest.main()
