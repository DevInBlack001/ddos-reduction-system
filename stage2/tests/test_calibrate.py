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
