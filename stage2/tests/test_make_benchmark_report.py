import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

import _support  # noqa: F401

SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
sys.path.insert(0, SCRIPTS)
import make_benchmark_report as mbr  # noqa: E402

try:
    import weasyprint  # noqa: F401
    HAVE_WEASYPRINT = True
except (ImportError, OSError):
    HAVE_WEASYPRINT = False

LIMITS = dict(mbr.DEFAULT_LIMITS)


def phase(attack, verdicts, windows, **extra):
    p = {"start": "2026-12-29 12:00:00.5", "end": "2026-12-29 12:01:00", "duration_secs": 60.0,
         "is_attack": attack, "is_fresh": attack, "variants": {}, "anomaly_by_victim": {"192.0.2.10": verdicts},
         "anomaly_windows": verdicts, "class2_verdicts": verdicts, "blocks": 2 if attack else 0,
         "ratelimits": 0, "windows_received": windows, "if_flags": 1,
         "network": {"ingress_pps": 1000.0, "ingress_mbps": 3.0, "nic_rx_dropped": 0},
         "captured_pps": 995.0, "firewall_drop_pps": 800.0 if attack else 0.0,
         "stage1": {"restarted": False, "cpu_pct": 10.0, "rss_max_mb": 14.0},
         "stage2": {"restarted": False, "cpu_pct": 20.0, "rss_max_mb": 260.0},
         "system_cpu": {"busy_pct": 18.0, "softirq_pct": 2.0},
         "latency": {"handoff": {"n": 5, "mean_ms": 2.5, "p95_ms": 5.0, "max_ms": 9.0}},
         "probe": {"mean_ms": 1.2, "p95_ms": 2.0, "loss_pct": 0.0}}
    if attack:
        p.update({"first_class2_secs": 4.0, "first_block_secs": 6.0})
    p.update(extra)
    return p


def run(mode, number=1, **kw):
    return {"mode": mode, "run": str(number), "info": {"warmed": "1", "ingress_iface": "eth0"},
            "calibration": {"rate_floor": 5.2, "entropy_floor": 0.39, "info": {}, "apply": {}, "targets": [], "notes": []},
            "limits": {"small": {"payload_bytes": 0, "generators": 1, "peak_pps": 9000.0, "peak_mbps": 5.0,
                                 "loss_free_pps": 8000.0, "loss_free_phase": "limit_small_8000",
                                 "steps": [{"target_pps": 4000, "ingress_pps": 3900.0, "loss_free": True},
                                           {"target_pps": 8000, "ingress_pps": 7900.0, "loss_free": True},
                                           {"target_pps": 16000, "ingress_pps": 9000.0, "loss_free": False}]}},
            "phases": {"normal": phase(False, 0, 100), "flash_crowd": phase(False, 3, 100),
                       "attacker": phase(True, 90, 100), "normal_attacker": phase(True, 80, 100)}, **kw}


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        json.dump(data, fh)


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def full_session(path):
    write_json(os.path.join(path, "results.json"), [run("kernel"), run("pcap")])
    write_json(os.path.join(path, "victim_results.json"), [
        {"mode": "kernel", "protected": True, "phases": [
            {"phase": "attacker", "client": {"http://192.0.2.50/": {"success_pct": 99.0, "p95_ms": 30.0}}}]}])
    write_text(os.path.join(path, "kernel_run1", "phase_boundaries.tsv"), "normal\t2026-12-29 12:00:00\n")


class FixtureCase(unittest.TestCase):
    def setUp(self):
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        err = contextlib.redirect_stderr(io.StringIO())
        err.__enter__()
        self.addCleanup(err.__exit__, None, None, None)
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)


@unittest.skipUnless(HAVE_WEASYPRINT, "WeasyPrint is not installed")
class SingleReportTests(FixtureCase):
    def render(self, directory, name="out.pdf"):
        out = self.path(name)
        code = mbr.main([directory, "--output", out])
        return code, out

    def assertPdf(self, out):
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(5), b"%PDF-")

    def test_a_full_session_writes_a_pdf(self):
        full_session(self.path("session_20261229T122909Z"))
        code, out = self.render(self.path("session_20261229T122909Z"))
        self.assertEqual(code, 0)
        self.assertPdf(out)

    def test_the_default_output_is_benchmark_report_pdf_in_the_run_directory(self):
        d = self.path("session_20261229T122909Z")
        full_session(d)
        self.assertEqual(mbr.main([d]), 0)
        self.assertPdf(os.path.join(d, "benchmark_report.pdf"))

    def test_a_partial_session_with_one_backend_and_no_extras_still_renders(self):
        d = self.path("session_20261229T130000Z")
        bare = run("pcap")
        for key in ("limits", "calibration", "info"):
            bare.pop(key)
        for p in bare["phases"].values():
            for key in ("network", "probe", "latency", "stage1", "stage2", "system_cpu", "captured_pps"):
                p.pop(key, None)
        write_json(os.path.join(d, "results.json"), [bare])
        code, out = self.render(d)
        self.assertEqual(code, 0)
        self.assertPdf(out)

    def test_an_empty_directory_renders_a_report_of_not_recorded_notes(self):
        os.makedirs(self.path("session_20261229T140000Z"))
        code, out = self.render(self.path("session_20261229T140000Z"))
        self.assertEqual(code, 0)
        self.assertPdf(out)

    def test_a_session_with_only_a_text_report_uses_it_for_the_window_figures(self):
        d = self.path("session_20261229T150000Z")
        write_text(os.path.join(d, "report.txt"),
                   "=== Run report: kernel backend, run 1 ===\n--- Phase: attacker (a to b, 60s) ---\n"
                   "  Class-2 (DDoS) verdicts (Stage 2): 90\n  Anomaly-flagged windows (Stage 1): 95\n"
                   "  Isolation Forest flags (Anomalous): 1 of 100 windows (1.0%)\n")
        rep = mbr.Report(d, LIMITS)
        self.assertAlmostEqual(rep.window_summary("kernel")["recall"], 0.9)
        code, out = self.render(d)
        self.assertEqual(code, 0)

    def test_a_repeated_session_folder_gets_a_spread_section(self):
        d = self.path("compare_20261229T160000Z")
        for i, verdicts in ((1, 90), (2, 80), (3, 70)):
            runs = [run("kernel"), run("pcap")]
            for r in runs:
                r["phases"]["attacker"]["class2_verdicts"] = verdicts
            write_json(os.path.join(d, f"s{i}", "session_20261229T16000%dZ" % i, "results.json"), runs)
        write_text(os.path.join(d, "setup.txt"), "sessions=3\nfloors=--rate-sigma-floor 5.2\nstarted=20261229T160000Z\n")
        rep = mbr.Report(d, LIMITS)
        self.assertTrue(rep.repeated)
        page, rendered, degraded = mbr.build_html(rep)
        self.assertIn("Spread across sessions", rendered)
        self.assertIn("--rate-sigma-floor 5.2", page)
        code, out = self.render(d)
        self.assertEqual(code, 0)
        self.assertPdf(out)

    def test_the_output_folder_picks_the_newest_session(self):
        full_session(self.path("results", "session_20261201T000000Z"))
        full_session(self.path("results", "session_20261229T122909Z"))
        rep = mbr.Report(self.path("results"), LIMITS)
        self.assertTrue(rep.target.endswith("session_20261229T122909Z"))

    def test_a_snapshot_file_renders_with_its_charts_degraded_where_data_is_missing(self):
        snap = self.path("live_model_20261224.json")
        write_json(snap, {"runs": {"kernel": {"attacker": {"flagged": 95, "verdicts": 90, "windows": 100, "attack": True}}},
                          "summary": {}})
        rep = mbr.Report(snap, LIMITS, snapshot=mbr.read_json(snap))
        page, rendered, degraded = mbr.build_html(rep)
        self.assertIn("Detection", rendered)
        self.assertTrue(degraded)


class ReportContentTests(FixtureCase):
    def test_missing_sections_are_listed_as_degraded_and_the_rest_as_rendered(self):
        d = self.path("session_20261229T170000Z")
        bare = run("kernel")
        bare.pop("limits")
        write_json(os.path.join(d, "results.json"), [bare])
        page, rendered, degraded = mbr.build_html(mbr.Report(d, LIMITS))
        self.assertIn("Summary", rendered)
        self.assertIn("Detection", rendered)
        self.assertIn("Gateway limits", degraded)
        self.assertIn("Not recorded in this run", page)

    def test_an_empty_run_says_no_data_in_the_summary(self):
        os.makedirs(self.path("session_20261229T171000Z"))
        page, rendered, degraded = mbr.build_html(mbr.Report(self.path("session_20261229T171000Z"), LIMITS))
        self.assertIn("No data", page)
        self.assertIn("simulated lab environment", page)

    def test_a_check_fails_when_the_false_alarm_share_is_above_the_limit(self):
        d = self.path("session_20261229T172000Z")
        bad = run("kernel")
        bad["phases"]["normal"] = phase(False, 50, 100)
        write_json(os.path.join(d, "results.json"), [bad])
        checks = mbr.build_checks(mbr.Report(d, LIMITS))
        by_name = {name: per for name, _, per in checks}
        self.assertEqual(by_name["Benign windows given a DDoS verdict"]["kernel"][0], "fail")

    def test_network_card_drops_are_checked_as_a_share_of_the_interface_packets(self):
        d = self.path("session_20261229T172100Z")
        small, large = run("kernel"), run("pcap")
        small["phases"]["attacker"]["network"]["nic_rx_dropped"] = 50.0
        large["phases"]["attacker"]["network"]["nic_rx_dropped"] = 50000.0
        write_json(os.path.join(d, "results.json"), [small, large])
        checks = mbr.build_checks(mbr.Report(d, LIMITS))
        by_name = {name: per for name, _, per in checks}
        row = by_name["Packets dropped by the network card"]
        self.assertEqual(row["kernel"][0], "pass")
        self.assertEqual(row["pcap"][0], "fail")

    def test_the_check_details_list_phases_over_the_probe_loss_limit_and_differing_floors(self):
        d = self.path("session_20261229T172150Z")
        k, p = run("kernel"), run("pcap")
        k["phases"]["attacker"]["probe"].update({"loss_pct": 40.0, "sent": 80, "mean_ms": 700.0})
        p["calibration"]["entropy_floor"] = 0.11
        write_json(os.path.join(d, "results.json"), [k, p])
        page, rendered, _ = mbr.build_html(mbr.Report(d, LIMITS))
        self.assertIn("Check details", rendered)
        self.assertIn("Phases above the probe loss limit", page)
        self.assertIn("Calibrated floors differ between the backends", page)

    def test_the_firewall_backends_in_use_are_named_in_the_settings(self):
        d = self.path("session_20261229T172200Z")
        r = run("kernel")
        r["info"]["firewall_backends"] = "nftables, iptables-nft, ipset, firewalld, xdp"
        write_json(os.path.join(d, "results.json"), [r])
        page, _, _ = mbr.build_html(mbr.Report(d, LIMITS))
        self.assertIn("Firewall backends", page)
        self.assertIn("nftables, iptables-nft, ipset, firewalld, xdp", page)

    def test_disguised_attacks_are_listed_on_their_own_line_without_a_limit(self):
        d = self.path("session_20261229T172500Z")
        r = run("kernel")
        r["phases"]["attacker"] = phase(True, 98, 100)
        r["phases"]["normal_attacker"] = phase(True, 96, 100)
        r["phases"]["attacker_slowloris"] = phase(True, 0, 100)
        write_json(os.path.join(d, "results.json"), [r])
        checks = mbr.build_checks(mbr.Report(d, LIMITS))
        by_name = {name: (limit, per) for name, limit, per in checks}
        flood = by_name["Flood attack windows given a DDoS verdict"][1]["kernel"]
        self.assertEqual(flood[0], "pass")
        disguised = [v for k, v in by_name.items() if k.startswith("Disguised attack windows")][0]
        self.assertEqual(disguised[0], "no limit until V17")
        self.assertEqual(disguised[1]["kernel"], ("info", "0.0%"))

    def test_text_from_the_run_files_is_escaped_in_the_page(self):
        d = self.path("session_20261229T173000Z")
        r = run("kernel")
        r["info"] = {"ingress_iface": "<script>alert(1)</script>"}
        write_json(os.path.join(d, "results.json"), [r])
        page, _, _ = mbr.build_html(mbr.Report(d, LIMITS))
        self.assertNotIn("<script>alert", page)

    def test_a_symlinked_results_file_is_not_read(self):
        d = self.path("session_20261229T174000Z")
        os.makedirs(d)
        real = self.path("elsewhere.json")
        write_json(real, [run("kernel")])
        os.symlink(real, os.path.join(d, "results.json"))
        self.assertIsNone(mbr.read_json(os.path.join(d, "results.json")))

    def test_a_json_file_over_the_size_cap_is_ignored(self):
        p = self.path("big.json")
        write_text(p, "[" + "1," * 100 + "1]")
        self.assertIsNone(mbr.read_json(p, cap=50))


class ArgumentTests(FixtureCase):
    def test_a_path_with_shell_characters_is_refused(self):
        self.assertEqual(mbr.main(["a;rm -rf x"]), 2)

    def test_a_missing_directory_is_refused(self):
        self.assertEqual(mbr.main([self.path("nothing")]), 2)

    def test_a_symlinked_run_directory_is_refused(self):
        os.makedirs(self.path("real"))
        os.symlink(self.path("real"), self.path("link"))
        self.assertEqual(mbr.main([self.path("link")]), 2)

    def test_no_directory_and_no_backfill_is_a_usage_error(self):
        self.assertEqual(mbr.main([]), 2)


class MissingWeasyPrintTests(FixtureCase):
    def test_a_missing_weasyprint_gives_exit_code_3_and_an_install_hint(self):
        d = self.path("session_20261229T180000Z")
        os.makedirs(d)
        real_import = __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__

        def fake(name, *args, **kw):
            if name.startswith("weasyprint"):
                raise ImportError("no weasyprint")
            return real_import(name, *args, **kw)
        import builtins
        saved = builtins.__import__
        builtins.__import__ = fake
        try:
            with self.assertRaises(mbr.Unavailable) as ctx:
                mbr.render_pdf("<html></html>", self.path("x.pdf"))
        finally:
            builtins.__import__ = saved
        self.assertEqual(ctx.exception.code, 3)
        self.assertIn("pip install weasyprint", str(ctx.exception))


@unittest.skipUnless(HAVE_WEASYPRINT, "WeasyPrint is not installed")
class BackfillTests(FixtureCase):
    def make_source(self):
        src = self.path("results")
        full_session(os.path.join(src, "session_20261001T100000Z"))
        write_json(os.path.join(src, "session_20261002T100000Z", "results.json"), [run("pcap")])
        os.makedirs(os.path.join(src, "session_20261003T100000Z"))
        write_text(os.path.join(src, "clk_tck.txt"), "100\n")
        return src

    def args(self, src, out, force=False):
        argv = ["--backfill", "--source", src, "--out", out]
        return argv + (["--force"] if force else [])

    def test_backfill_writes_one_pdf_per_benchmark_and_skips_a_loose_file(self):
        src, out = self.make_source(), self.path("out")
        self.assertEqual(mbr.main(self.args(src, out)), 0)
        pdfs = sorted(n for n in os.listdir(out) if n.endswith(".pdf"))
        self.assertEqual(pdfs, ["20261001-100000-session_20261001T100000Z.pdf",
                                "20261002-100000-session_20261002T100000Z.pdf",
                                "20261003-100000-session_20261003T100000Z.pdf"])

    def test_backfill_with_a_date_writes_only_the_pdf_of_that_day(self):
        src, out = self.make_source(), self.path("out")
        self.assertEqual(mbr.main(self.args(src, out) + ["--date", "2026-10-02"]), 0)
        pdfs = sorted(n for n in os.listdir(out) if n.endswith(".pdf"))
        self.assertEqual(pdfs, ["20261002-100000-session_20261002T100000Z.pdf"])

    def test_backfill_with_a_date_that_has_no_benchmark_fails_with_a_message(self):
        src, out = self.make_source(), self.path("out")
        self.assertEqual(mbr.main(self.args(src, out) + ["--date", "2026-11-11"]), 1)

    def test_a_date_that_is_not_in_the_year_month_day_form_is_refused(self):
        src, out = self.make_source(), self.path("out")
        with self.assertRaises(SystemExit):
            mbr.main(self.args(src, out) + ["--date", "30/12/2026"])

    def test_backfill_with_two_dates_writes_the_pdfs_of_both_days(self):
        src, out = self.make_source(), self.path("out")
        self.assertEqual(mbr.main(self.args(src, out) + ["--date", "2026-10-01", "--date", "2026-10-03"]), 0)
        pdfs = sorted(n for n in os.listdir(out) if n.endswith(".pdf"))
        self.assertEqual(pdfs, ["20261001-100000-session_20261001T100000Z.pdf",
                                "20261003-100000-session_20261003T100000Z.pdf"])

    def test_the_date_list_names_each_day_with_its_benchmark_count(self):
        src = self.make_source()
        write_json(os.path.join(src, "session_20261002T180000Z", "results.json"), [run("pcap")])
        self.assertEqual(mbr.list_dates([src]), [{"date": "2026-10-03", "count": 1},
                                                {"date": "2026-10-02", "count": 2},
                                                {"date": "2026-10-01", "count": 1}])

    def test_a_tilde_output_folder_is_expanded_and_allowed_when_it_is_the_export_folder(self):
        src, home = self.make_source(), self.path("home")
        downloads = os.path.join(home, "Downloads")
        os.makedirs(downloads)
        old_home, old_export = os.environ.get("HOME"), os.environ.pop("FLOD_REPORT_EXPORT_DIR", None)
        os.environ["HOME"] = home
        try:
            self.assertEqual(mbr.main(["--backfill", "--source", src, "--out", "~/Downloads/reports"]), 0)
        finally:
            os.environ["HOME"] = old_home
            if old_export is not None:
                os.environ["FLOD_REPORT_EXPORT_DIR"] = old_export
        pdfs = [n for n in os.listdir(os.path.join(downloads, "reports")) if n.endswith(".pdf")]
        self.assertEqual(len(pdfs), 3)

    def test_a_results_folder_with_two_dates_writes_one_report_per_day(self):
        src = self.make_source()
        self.assertEqual(mbr.main([src, "--date", "2026-10-01", "--date", "2026-10-02"]), 0)
        self.assertTrue(os.path.exists(os.path.join(src, "session_20261001T100000Z", "benchmark_report.pdf")))
        self.assertTrue(os.path.exists(os.path.join(src, "session_20261002T100000Z", "benchmark_report.pdf")))

    def test_output_with_more_than_one_date_is_refused(self):
        src = self.make_source()
        self.assertEqual(mbr.main([src, "--output", self.path("x.pdf"), "--date", "2026-10-01", "--date", "2026-10-02"]), 2)

    def test_a_results_folder_with_a_date_reports_the_newest_benchmark_of_that_day(self):
        src = self.make_source()
        write_json(os.path.join(src, "session_20261002T180000Z", "results.json"), [run("pcap")])
        target = mbr.find_target(src, "20261002")
        self.assertTrue(target.endswith("session_20261002T180000Z"))

    def test_backfill_lists_the_loose_file_as_skipped_in_the_summary(self):
        src, out = self.make_source(), self.path("out")
        mbr.main(self.args(src, out))
        with open(os.path.join(out, "backfill_summary.md")) as fh:
            text = fh.read()
        self.assertIn("clk_tck.txt", text)
        self.assertIn("|-|-|-|-|-|-|-|", text)
        self.assertIn("session_20261001T100000Z", text)

    def test_an_existing_pdf_is_kept_unless_force_is_given(self):
        src, out = self.make_source(), self.path("out")
        mbr.main(self.args(src, out))
        pdf = os.path.join(out, "20261001-100000-session_20261001T100000Z.pdf")
        with open(pdf, "wb") as fh:
            fh.write(b"%PDF-old")
        mbr.main(self.args(src, out))
        with open(pdf, "rb") as fh:
            self.assertEqual(fh.read(), b"%PDF-old")
        mbr.main(self.args(src, out, force=True))
        self.assertGreater(os.path.getsize(pdf), 1000)

    def test_a_snapshot_json_in_the_source_gets_its_own_pdf(self):
        src, out = self.make_source(), self.path("out")
        write_json(os.path.join(src, "live_model_20261224.json"),
                   {"runs": {"kernel": {"attacker": {"flagged": 9, "verdicts": 8, "windows": 10, "attack": True}}}})
        mbr.main(self.args(src, out))
        self.assertTrue(os.path.exists(os.path.join(out, "20261224-000000-live_model_20261224.pdf")))

    def test_the_exit_code_is_one_when_a_benchmark_fails_to_render(self):
        src, out = self.make_source(), self.path("out")
        saved = mbr.build_html

        def boom(rep):
            raise ValueError("broken fixture")
        mbr.build_html = boom
        try:
            self.assertEqual(mbr.main(self.args(src, out)), 1)
        finally:
            mbr.build_html = saved

    def test_an_output_folder_outside_the_repository_and_temp_is_refused(self):
        self.assertEqual(mbr.main(["--backfill", "--source", self.tmp, "--out", "/var/nowhere"]), 2)

    def test_a_labctl_run_of_another_playbook_is_skipped(self):
        src = self.path("runs")
        write_json(os.path.join(src, "20261219-215621-present", "result.json"), {"entry_id": "present", "status": "done"})
        write_json(os.path.join(src, "20261220-101010-benchmark-live", "result.json"),
                   {"entry_id": "benchmark-live", "status": "failed", "exit_code": 1, "started": 1766000000})
        out = self.path("out")
        mbr.main(self.args(src, out))
        names = os.listdir(out)
        self.assertIn("20261220-101010-20261220-101010-benchmark-live.pdf", names)
        self.assertFalse(any("present" in n and n.endswith(".pdf") for n in names))


if __name__ == "__main__":
    unittest.main()
