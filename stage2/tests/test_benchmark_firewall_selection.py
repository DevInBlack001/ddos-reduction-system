import os
import stat
import subprocess
import tempfile
import unittest

import _support  # noqa: F401

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "benchmark_mode_switch.sh")

FAKE_PY = """#!/bin/sh
# stands in for the Stage 2 interpreter: python firewall_cli.py <command> [args]
shift
case "$1" in
    select) echo "$2" > "$FAKE_STATE/selected"; printf '{"mode": "%s"}\\n' "$2" > "$FIREWALL_CONFIG_PATH" ;;
    status) echo "mode: $(cat "$FAKE_STATE/selected" 2>/dev/null)"; echo "in use: nftables, firewalld, xdp" ;;
    flush) : ;;
esac
"""


def write_exec(path, body):
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class FirewallSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.state = os.path.join(self.dir, "state")
        os.makedirs(self.state)
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        write_exec(os.path.join(self.bin, "systemctl"), "#!/bin/sh\nexit 0\n")
        write_exec(os.path.join(self.bin, "journalctl"), "#!/bin/sh\nexit 0\n")
        write_exec(os.path.join(self.dir, "fake_python"), FAKE_PY)
        with open(os.path.join(self.dir, "firewall_cli.py"), "w") as f:
            f.write("")
        self.config = os.path.join(self.dir, "firewall_config.json")
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"],
                        FLOD_FIREWALL_CLI=os.path.join(self.dir, "firewall_cli.py"),
                        FLOD_FIREWALL_PYTHON=os.path.join(self.dir, "fake_python"),
                        FIREWALL_CONFIG_PATH=self.config, FAKE_STATE=self.state, READY_TIMEOUT_SECS="1")

    def tearDown(self):
        self.tmp.cleanup()

    def run_helper(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, env=self.env, timeout=60)

    def read_config(self):
        with open(self.config) as f:
            return f.read()

    def test_selecting_all_saves_the_old_choice_and_reports_the_backends_in_use(self):
        with open(self.config, "w") as f:
            f.write('{"mode": "auto"}\n')
        out = self.run_helper("firewall-select", "ddos-stage2.service", "all")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("firewall_in_use=nftables, firewalld, xdp", out.stdout)
        self.assertEqual(self.read_config(), '{"mode": "all"}\n')
        with open(self.config + ".flod-benchmark-backup") as f:
            self.assertEqual(f.read(), '{"mode": "auto"}\n')

    def test_restoring_puts_the_old_choice_back_and_removes_the_backup(self):
        with open(self.config, "w") as f:
            f.write('{"mode": "auto"}\n')
        self.run_helper("firewall-select", "ddos-stage2.service", "all")
        out = self.run_helper("firewall-restore", "ddos-stage2.service")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.read_config(), '{"mode": "auto"}\n')
        self.assertFalse(os.path.exists(self.config + ".flod-benchmark-backup"))

    def test_restoring_removes_a_choice_that_did_not_exist_before(self):
        self.run_helper("firewall-select", "ddos-stage2.service", "all")
        self.assertTrue(os.path.exists(self.config))
        self.run_helper("firewall-restore", "ddos-stage2.service")
        self.assertFalse(os.path.exists(self.config))
        self.assertFalse(os.path.exists(self.config + ".flod-benchmark-absent"))

    def test_a_second_select_keeps_the_first_saved_choice(self):
        with open(self.config, "w") as f:
            f.write('{"mode": "auto"}\n')
        self.run_helper("firewall-select", "ddos-stage2.service", "all")
        self.run_helper("firewall-select", "ddos-stage2.service", "nftables,xdp")
        self.run_helper("firewall-restore", "ddos-stage2.service")
        self.assertEqual(self.read_config(), '{"mode": "auto"}\n')

    def test_a_selection_with_shell_characters_is_refused(self):
        out = self.run_helper("firewall-select", "ddos-stage2.service", "all; touch /tmp/x")
        self.assertEqual(out.returncode, 2)
        self.assertFalse(os.path.exists(self.config))

    def test_the_interactive_selection_is_refused(self):
        out = self.run_helper("firewall-select", "ddos-stage2.service", "ask")
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
