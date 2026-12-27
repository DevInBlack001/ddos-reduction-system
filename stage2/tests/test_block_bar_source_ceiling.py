"""The per-source block bar also follows the calm rate of the busiest source,
so crowd traffic that lifts the aggregate calm rate cannot lift the bar above
real attack sources."""

import unittest

import _support  # noqa: F401  (puts stage2 on the path)

import config
import ipc_receiver


def cfg(**changes):
    c = dict(config.DEFAULT_ENFORCEMENT_CONFIG)
    c.update(changes)
    return c


class SourceCeilingTests(unittest.TestCase):
    def test_a_high_aggregate_calm_rate_does_not_lift_the_bar_above_attack_sources(self):
        # Crowd traffic raised the aggregate calm rate to 105 pps, so the
        # aggregate ceiling is 2,100 pps. The busiest source sends 30 pps in
        # Normal windows, so the source ceiling is 300 pps.
        c = cfg()
        bar = ipc_receiver.block_rate_bar(c, mean_r=50000.0, sigma_r=2000.0,
                                          calm_rate=105.0, calm_source_rate=30.0)
        self.assertLess(bar, 680.0)

    def test_the_floor_still_holds_under_the_source_ceiling(self):
        c = cfg()
        bar = ipc_receiver.block_rate_bar(c, mean_r=50000.0, sigma_r=2000.0,
                                          calm_rate=105.0, calm_source_rate=1.0)
        self.assertEqual(bar, c["block_rate_floor_pps"])

    def test_without_a_source_calm_rate_the_aggregate_ceiling_applies(self):
        c = cfg()
        bar = ipc_receiver.block_rate_bar(c, mean_r=50000.0, sigma_r=2000.0,
                                          calm_rate=105.0, calm_source_rate=None)
        self.assertEqual(bar, c["block_rate_ceiling_multiplier"] * 105.0)

    def test_a_zero_multiplier_turns_the_source_ceiling_off(self):
        c = cfg(block_rate_source_multiplier=0.0)
        bar = ipc_receiver.block_rate_bar(c, mean_r=50000.0, sigma_r=2000.0,
                                          calm_rate=105.0, calm_source_rate=30.0)
        self.assertEqual(bar, c["block_rate_ceiling_multiplier"] * 105.0)

    def test_the_source_calm_rate_moves_only_toward_normal_windows(self):
        calm = {}
        c = cfg()
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 30.0, c)
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 30.0 * c["calm_rate_update_ratio"] + 1.0, c)
        self.assertEqual(calm["192.0.2.10"], 30.0)


if __name__ == "__main__":
    unittest.main()
