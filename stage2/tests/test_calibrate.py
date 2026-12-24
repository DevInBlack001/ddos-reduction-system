import importlib.util
import os
import unittest

import _support  # noqa: F401

PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "calibrate.py"))
spec = importlib.util.spec_from_file_location("calibrate", PATH)
calibrate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(calibrate)


def host(mu_r, spread_r):
    return {"mu_r": mu_r, "spread_r": spread_r}


class RecommendRatioTests(unittest.TestCase):
    def test_ratio_sits_below_the_lowest_relative_spread(self):
        results = {"192.0.2.10": host(1000.0, 300.0), "192.0.2.11": host(100.0, 40.0)}
        ratio, note = calibrate.recommend_ratio(results, 0.25, 0.40)
        self.assertAlmostEqual(ratio, 0.3 * 0.75)
        self.assertEqual(note, "")

    def test_a_single_target_gets_no_ratio_and_a_reason(self):
        ratio, note = calibrate.recommend_ratio({"192.0.2.10": host(500.0, 100.0)}, 0.25, 0.40)
        self.assertIsNone(ratio)
        self.assertIn("at least 2 targets", note)

    def test_zero_spread_gets_no_ratio(self):
        results = {"192.0.2.10": host(500.0, 0.0), "192.0.2.11": host(50.0, 20.0)}
        ratio, note = calibrate.recommend_ratio(results, 0.25, 0.40)
        self.assertIsNone(ratio)
        self.assertIn("zero", note)

    def test_ratio_is_capped_below_the_ceiling_ratio(self):
        results = {"192.0.2.10": host(100.0, 90.0), "192.0.2.11": host(100.0, 95.0)}
        ratio, note = calibrate.recommend_ratio(results, 0.25, 0.40)
        self.assertAlmostEqual(ratio, 0.36)
        self.assertIn("capped", note)

    def test_the_margin_is_configurable(self):
        results = {"192.0.2.10": host(100.0, 20.0), "192.0.2.11": host(100.0, 30.0)}
        ratio, _ = calibrate.recommend_ratio(results, 0.5, 0.40)
        self.assertAlmostEqual(ratio, 0.1)


class BuildFlagsTests(unittest.TestCase):
    def test_ratio_flag_is_added_only_when_given(self):
        self.assertNotIn("--rate-sigma-floor-ratio", calibrate.build_flags(10.0, 0.05))
        flags = calibrate.build_flags(10.0, 0.05, 0.1875)
        self.assertIn("--rate-sigma-floor-ratio 0.1875", flags)
        self.assertIn("--rate-sigma-floor 10.0", flags)

    def test_the_tuning_tag_changes_with_the_ratio(self):
        a = calibrate.tuning_tag(calibrate.build_flags(10.0, 0.05))
        b = calibrate.tuning_tag(calibrate.build_flags(10.0, 0.05, 0.2))
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()


class WindowLineFormatTests(unittest.TestCase):
    TAIL = "μ_r=16736.76 σ_r=1922.18 (active=4016.82) | μ_h=0.9373 σ_h=0.0171 (active=0.3263) | cooldown=0"

    def test_a_window_line_with_a_loss_field_is_read(self):
        line = "Window #60[victim=192.0.2.20]: r=35997.08 pps | h=0.9640 bits | loss=0.016 | " + self.TAIL
        by_ip = calibrate.parse_windows(line)[0]
        self.assertEqual(len(by_ip["192.0.2.20"]), 1)

    def test_a_window_line_without_a_loss_field_is_still_read(self):
        line = "Window #60[victim=192.0.2.20]: r=35997.08 pps | h=0.9640 bits | " + self.TAIL
        by_ip = calibrate.parse_windows(line)[0]
        self.assertEqual(len(by_ip["192.0.2.20"]), 1)


class BiasedSampleIsNotAppliedTests(unittest.TestCase):
    def result(self, flagged):
        return {"windows_clean": 900, "flagged_share": flagged, "mu_r": 30.0, "peak_r": 40.0,
                "rate_floor": 5.0, "entropy_floor": 0.08, "spread_r": 3.0, "learned_mean_r": 30.0}

    def run_main(self, flagged, extra=(), apply=True):
        from unittest import mock
        results = {"192.0.2.10": self.result(0.0), "192.0.2.11": self.result(flagged)}
        argv = ["calibrate.py", *(["--apply"] if apply else []), *extra]
        with mock.patch("sys.argv", argv), mock.patch.object(calibrate, "need_root"), \
                mock.patch.object(calibrate, "collect", return_value=({"a": [1], "b": [1]}, 2.0)), \
                mock.patch.object(calibrate, "recommend", side_effect=list(results.values())), \
                mock.patch.object(calibrate, "ensure_unit_reads_tuning"), \
                mock.patch.object(calibrate, "write_tuning") as write, \
                mock.patch.object(calibrate, "run"), mock.patch("builtins.print"):
            code = calibrate.main()
        return code, write

    def test_a_target_flagged_most_of_the_sample_blocks_the_apply(self):
        code, write = self.run_main(0.4)
        self.assertEqual(code, 3)
        write.assert_not_called()

    def test_strict_refuses_a_biased_sample_without_apply(self):
        code, write = self.run_main(0.4, ("--strict",), apply=False)
        self.assertEqual(code, 3)
        write.assert_not_called()

    def test_strict_passes_a_clean_sample_without_apply(self):
        code, write = self.run_main(0.05, ("--strict",), apply=False)
        self.assertEqual(code, 0)
        write.assert_not_called()

    def test_without_strict_a_measure_only_run_never_refuses(self):
        code, write = self.run_main(0.4, apply=False)
        self.assertEqual(code, 0)
        write.assert_not_called()

    def test_a_clean_sample_is_applied(self):
        code, write = self.run_main(0.05)
        self.assertEqual(code, 0)
        write.assert_called_once()

    def test_accept_flagged_applies_a_biased_sample_anyway(self):
        code, write = self.run_main(0.4, ("--accept-flagged",))
        self.assertEqual(code, 0)
        write.assert_called_once()

    def test_the_flagged_limit_can_be_raised(self):
        code, write = self.run_main(0.4, ("--max-flagged-share", "0.5"))
        self.assertEqual(code, 0)
