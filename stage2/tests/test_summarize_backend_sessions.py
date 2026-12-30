import os
import sys
import unittest

import _support  # noqa: F401

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "..", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import summarize_backend_sessions as summ  # noqa: E402


def figures(recall, fpr):
    return {"recall": recall, "false_positive_rate": fpr, "precision": 0.9, "accuracy": 0.9, "windows": 100}


class AggregateTests(unittest.TestCase):
    def test_the_mean_and_sample_spread_are_taken_per_backend(self):
        sessions = [{"kernel": figures(0.8, 0.10), "pcap": figures(0.9, 0.02)},
                    {"kernel": figures(0.6, 0.20), "pcap": figures(0.9, 0.04)}]
        agg = summ.aggregate(sessions)
        self.assertAlmostEqual(agg["backends"]["kernel"]["recall"]["mean"], 0.7)
        self.assertAlmostEqual(agg["backends"]["kernel"]["recall"]["sd"], 0.1414, places=3)
        self.assertAlmostEqual(agg["backends"]["pcap"]["false_positive_rate"]["mean"], 0.03)

    def test_the_paired_difference_is_kernel_minus_libpcap_per_session(self):
        sessions = [{"kernel": figures(0.8, 0.10), "pcap": figures(0.9, 0.02)},
                    {"kernel": figures(0.6, 0.20), "pcap": figures(0.9, 0.04)}]
        paired = summ.aggregate(sessions)["paired"]["recall"]
        self.assertEqual([round(v, 3) for v in paired["values"]], [-0.1, -0.3])

    def test_one_session_has_no_spread(self):
        agg = summ.aggregate([{"kernel": figures(0.8, 0.1), "pcap": figures(0.9, 0.02)}])
        self.assertIsNone(agg["backends"]["kernel"]["recall"]["sd"])
        self.assertAlmostEqual(agg["backends"]["kernel"]["recall"]["mean"], 0.8)

    def test_a_backend_missing_from_a_session_is_left_out_of_that_mean(self):
        agg = summ.aggregate([{"kernel": figures(0.8, 0.1)}, {"kernel": figures(0.6, 0.1), "pcap": figures(0.9, 0.02)}])
        self.assertEqual(len(agg["backends"]["pcap"]["recall"]["values"]), 1)
        self.assertEqual(len(agg["paired"]["recall"]["values"]), 1)

    def test_the_rendering_names_every_session_and_the_paired_difference(self):
        sessions = [{"kernel": figures(0.8, 0.10), "pcap": figures(0.9, 0.02)}]
        text = summ.render(sessions, summ.aggregate(sessions))
        self.assertIn("session 1 kernel", text)
        self.assertIn("session 1 pcap", text)
        self.assertIn("Paired difference", text)


class ReportParsingTests(unittest.TestCase):
    REPORT = "\n".join([
        "=== Run report: kernel backend (run 1) ===",
        "--- Phase: normal (120s) ---",
        "  Anomaly-flagged windows (Stage 1): 10",
        "  Class-2 (DDoS) verdicts (Stage 2): 1",
        "  Isolation Forest flags (Anomalous): 0 of 100 windows",
        "--- Phase: attacker (180s) ---",
        "  Anomaly-flagged windows (Stage 1): 90",
        "  Class-2 (DDoS) verdicts (Stage 2): 80",
        "  Isolation Forest flags (Anomalous): 0 of 90 windows",
    ])

    def test_a_report_gives_window_level_figures_for_its_backend(self):
        f = summ.session_figures(self.REPORT)["kernel"]
        self.assertAlmostEqual(f["recall"], 80 / 90)
        self.assertAlmostEqual(f["false_positive_rate"], 1 / 100)


if __name__ == "__main__":
    unittest.main()
