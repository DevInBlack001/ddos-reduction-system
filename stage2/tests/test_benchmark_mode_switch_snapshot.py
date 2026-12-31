import os
import stat
import subprocess
import tempfile
import unittest

import _support  # noqa: F401

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "benchmark_mode_switch.sh")

NFT_TABLE = """table inet flod {
\tchain ratelimit_rules {
\t\tip saddr @ratelimit add @rl_meter { ip saddr limit rate over 50/second burst 20 packets } counter packets 7 bytes 700 drop
\t}
\tchain forward {
\t\ttype filter hook forward priority filter - 10; policy accept;
\t\tip saddr @blocklist counter packets 120 bytes 9000 drop
\t\tip6 saddr @blocklist6 counter packets 3 bytes 300 drop
\t\tjump ratelimit_rules
\t}
}
"""


def fake(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class SnapshotTests(unittest.TestCase):
    def snapshot(self, ethtool_body):
        with tempfile.TemporaryDirectory() as d:
            fake(d, "nft", f"cat <<'EOF'\n{NFT_TABLE}EOF")
            fake(d, "iptables", "exit 0")
            fake(d, "ethtool", ethtool_body)
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"])
            out = subprocess.run(["bash", SCRIPT, "snapshot"], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return [line.split("\t") for line in out.stdout.splitlines()[1:]]

    def test_nftables_drop_counters_are_reported_per_chain_and_set(self):
        rows = self.snapshot("echo '     rx_xdp_drops: 0'")
        self.assertIn(["forward", "ddos_blocklist", "DROP", "120", "9000"], rows)
        self.assertIn(["forward", "ddos_blocklist", "DROP", "3", "300"], rows)
        self.assertIn(["ratelimit_rules", "ddos_ratelimit", "DROP", "7", "700"], rows)

    def test_the_xdp_drop_count_of_an_interface_is_reported(self):
        rows = self.snapshot("echo '     rx_xdp_drops: 4242'")
        xdp = [r for r in rows if r[0] == "xdp"]
        self.assertTrue(xdp)
        self.assertTrue(all(r[2] == "DROP" and r[3] == "4242" for r in xdp))
        self.assertTrue(all(r[1].startswith("xdp_") for r in xdp))

    def test_an_interface_without_the_driver_counter_adds_no_xdp_row(self):
        rows = self.snapshot("echo '     rx_packets: 5'")
        self.assertEqual([r for r in rows if r[0] == "xdp"], [])


if __name__ == "__main__":
    unittest.main()
