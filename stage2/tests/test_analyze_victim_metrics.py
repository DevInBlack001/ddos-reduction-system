import calendar
import importlib.util
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import _support  # noqa: F401

SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
SPEC = importlib.util.spec_from_file_location("analyze_victim_metrics", os.path.join(SCRIPTS, "analyze_victim_metrics.py"))
avm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(avm)

T0 = calendar.timegm((2026, 12, 15, 10, 0, 0))
PHASES = [("session_start", 0), ("normal", 10), ("attacker", 70), ("session_end", 130)]
HOST_COLS = ["epoch", "uptime", "cpu_user", "cpu_idle", "ctxt", "load1", "mem_total_kb", "mem_avail_kb",
             "tcp_OutSegs", "tcp_RetransSegs", "ext_ListenDrops", "ip_InReceives"]


def phase_at(t):
    current = PHASES[0][0]
    for name, start in PHASES:
        if t >= start:
            current = name
    return current


def write_run(root, name, protected, victim_offset=0):
    run = os.path.join(root, name)
    os.makedirs(os.path.join(run, "hosts"))
    with open(os.path.join(run, "phase_boundaries.tsv"), "w") as f:
        for phase, start in PHASES:
            f.write("%s\t%s.000000\n" % (phase, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(T0 + start))))
    with open(os.path.join(run, "run_info.txt"), "w") as f:
        f.write("mode=%s\nprotected=%d\n" % ("pcap" if protected else "off", 1 if protected else 0))
    with open(os.path.join(run, "clock_offsets.tsv"), "w") as f:
        f.write("victim\t%d\nclient_probe\t0\n" % victim_offset)
    with open(os.path.join(run, "client_probe_urls.txt"), "w") as f:
        f.write("http://192.0.2.10/\n")
    cum = dict.fromkeys(HOST_COLS, 0.0)
    with open(os.path.join(run, "hosts", "victim.csv"), "w") as f:
        f.write(",".join(HOST_COLS) + "\n")
        for t in range(0, 131):
            hurt = phase_at(t) == "attacker" and not protected
            cum["cpu_user"] += 90 if hurt else 10
            cum["cpu_idle"] += 10 if hurt else 90
            cum["tcp_OutSegs"] += 1000
            cum["tcp_RetransSegs"] += 200 if hurt else 1
            cum["ext_ListenDrops"] += 50 if hurt else 0
            cum["ip_InReceives"] += 5000 if hurt else 100
            row = dict(cum, epoch=T0 + t + victim_offset, uptime=500 + t, load1=4.0 if hurt else 0.2,
                       mem_total_kb=1000, mem_avail_kb=300 if hurt else 800)
            f.write(",".join(str(row[c]) for c in HOST_COLS) + "\n")
    with open(os.path.join(run, "hosts", "victim.csv.net"), "w") as f:
        f.write("epoch,uptime,iface,rx_bytes,rx_packets,rx_errs,rx_drop,tx_bytes,tx_packets,tx_errs,tx_drop\n")
        rx = 0
        for t in range(0, 131):
            hurt = phase_at(t) == "attacker" and not protected
            rx += 500000 if hurt else 10000
            f.write("%d,%d,eth0,%d,%d,0,0,0,0,0,0\n" % (T0 + t + victim_offset, 500 + t, rx, rx // 100))
    with open(os.path.join(run, "client_probe.csv"), "w") as f:
        f.write("epoch,url_index,curl_rc,http_code,connect_s,ttfb_s,total_s,bytes,speed_bps\n")
        for t in range(0, 131):
            if phase_at(t) == "attacker" and not protected and t % 2 == 0:
                f.write("%d,0,28,000,0,0,3.0,0,0\n" % (T0 + t))
            else:
                f.write("%d,0,0,200,0.001,0.005,0.010,1000,100000\n" % (T0 + t))
    return run


class AnalyzeVictimMetricsTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def phase(self, run, name):
        return next(p for p in run["phases"] if p["phase"] == name)

    def test_client_availability_drops_to_half_when_every_other_request_times_out(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False))
        client = self.phase(run, "attacker")["client"]["http://192.0.2.10/"]
        self.assertAlmostEqual(client["success_pct"], 50.0, delta=3.0)
        self.assertGreater(client["timeout_pct"], 40.0)

    def test_client_availability_stays_full_in_the_normal_phase(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False))
        client = self.phase(run, "normal")["client"]["http://192.0.2.10/"]
        self.assertEqual(client["success_pct"], 100.0)
        self.assertAlmostEqual(client["latency_ms_p95"], 10.0, places=3)

    def test_victim_cpu_busy_percentage_is_derived_from_jiffy_deltas(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False))
        self.assertAlmostEqual(self.phase(run, "attacker")["hosts"]["victim"]["cpu_busy_pct"], 90.0, places=1)
        self.assertAlmostEqual(self.phase(run, "normal")["hosts"]["victim"]["cpu_busy_pct"], 10.0, places=1)

    def test_counter_rates_become_per_second_figures(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False))
        metrics = self.phase(run, "attacker")["hosts"]["victim"]
        self.assertAlmostEqual(metrics["listen_drops_per_s"], 50.0, places=1)
        self.assertAlmostEqual(metrics["tcp_retrans_pct"], 20.0, places=1)

    def test_network_bandwidth_is_reported_in_megabits_per_second(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False))
        eth = self.phase(run, "attacker")["network"]["victim"]["eth0"]
        self.assertAlmostEqual(eth["rx_mbps"], 4.0, places=2)
        self.assertAlmostEqual(eth["rx_pps"], 5000.0, places=0)

    def test_a_host_clock_ahead_of_the_gateway_is_corrected_before_placing_samples_in_phases(self):
        run = avm.load_run(write_run(self.root, "unprotected_run1", False, victim_offset=7))
        self.assertAlmostEqual(self.phase(run, "normal")["hosts"]["victim"]["cpu_busy_pct"], 10.0, places=1)

    def test_a_counter_reset_is_skipped_instead_of_reported_as_a_negative_rate(self):
        rows = [{"epoch": "100", "uptime": "10", "ctxt": "500"}, {"epoch": "101", "uptime": "11", "ctxt": "20"},
                {"epoch": "102", "uptime": "12", "ctxt": "120"}]
        rates = avm.counter_rates(rows, 0, ["ctxt"])
        self.assertEqual(len(rates), 2)
        self.assertEqual(rates[0][2], {})
        self.assertEqual(rates[1][2]["ctxt"], 100.0)

    def test_the_unprotected_attack_phase_is_flagged_degraded_and_the_protected_one_is_not(self):
        unprotected = avm.load_run(write_run(self.root, "unprotected_run1", False))
        protected = avm.load_run(write_run(self.root, "pcap_run1", True))

        class Args:
            availability_drop = 5.0
            latency_factor = 2.0
            cpu_busy = 80.0
        hit = avm.degradation(self.phase(unprotected, "normal"), self.phase(unprotected, "attacker"), Args)
        miss = avm.degradation(self.phase(protected, "normal"), self.phase(protected, "attacker"), Args)
        self.assertTrue(any("availability" in r for r in hit))
        self.assertTrue(any("CPU" in r for r in hit))
        self.assertEqual(miss, [])

    def test_the_full_report_runs_and_names_both_runs(self):
        write_run(self.root, "unprotected_run1", False)
        write_run(self.root, "pcap_run1", True)
        result = subprocess.run(["python3", os.path.join(SCRIPTS, "analyze_victim_metrics.py"), self.root],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UNPROTECTED", result.stdout)
        self.assertIn("PROTECTED (pcap)", result.stdout)
        self.assertIn("attacker: unprotected victim DEGRADED", result.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.root, "victim_results.json")))

    def test_a_session_with_only_an_unprotected_run_says_there_is_nothing_to_compare(self):
        write_run(self.root, "unprotected_run1", False)
        result = subprocess.run(["python3", os.path.join(SCRIPTS, "analyze_victim_metrics.py"), self.root],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nothing to compare", result.stdout)

    def test_the_live_analyzer_skips_an_unprotected_run_directory(self):
        write_run(self.root, "unprotected_run1", False)
        write_run(self.root, "pcap_run1", True)
        spec = importlib.util.spec_from_file_location("analyze_live_benchmark", os.path.join(SCRIPTS, "analyze_live_benchmark.py"))
        live = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(live)
        found = [os.path.basename(p) for p in live.find_runs(self.root)]
        self.assertEqual(found, ["pcap_run1"])


class HostSamplerTests(unittest.TestCase):
    def test_the_sampler_writes_a_header_and_rows_with_matching_column_counts(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        out = os.path.join(directory, "host.csv")
        try:
            subprocess.run(["sh", os.path.join(SCRIPTS, "benchmark_host_sampler.sh"), "0.3", out, "all"],
                           capture_output=True, timeout=2)
        except subprocess.TimeoutExpired:
            pass
        with open(out) as f:
            lines = f.read().splitlines()
        self.assertGreaterEqual(len(lines), 2)
        width = len(lines[0].split(","))
        for line in lines[1:]:
            self.assertEqual(len(line.split(",")), width)
        self.assertTrue(lines[0].startswith("epoch,uptime,cpu_user"))
        with open(out + ".net") as f:
            self.assertEqual(f.readline().strip(), "epoch,uptime,iface,rx_bytes,rx_packets,rx_errs,rx_drop,tx_bytes,tx_packets,tx_errs,tx_drop")

    def test_the_sampler_refuses_an_interface_list_with_shell_characters(self):
        result = subprocess.run(["sh", os.path.join(SCRIPTS, "benchmark_host_sampler.sh"), "1", "/tmp/never.csv", "eth0;id"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)

    def test_the_client_probe_refuses_a_url_with_shell_characters(self):
        result = subprocess.run(["sh", os.path.join(SCRIPTS, "benchmark_client_probe.sh"), "1", "2", "/tmp/never.csv",
                                 "http://192.0.2.10/;id"], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
