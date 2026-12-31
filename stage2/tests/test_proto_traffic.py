"""Tests for traffic-gen/scenarios/proto_traffic, the protocol example generator."""

import importlib.machinery
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile
import unittest

import _support  # noqa: F401

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "traffic-gen", "scenarios", "proto_traffic")


def load():
    loader = importlib.machinery.SourceFileLoader("proto_traffic", SCRIPT)
    spec = importlib.util.spec_from_loader("proto_traffic", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


pt = load()


class PacketTests(unittest.TestCase):
    def test_every_protocol_carries_its_ip_protocol_number(self):
        for name, number in pt.PROTOCOLS.items():
            pkt = pt.packet(name, "198.51.100.7", "192.0.2.10", 80, 64)
            self.assertEqual(pkt[9], number, name)
            self.assertEqual(struct.unpack("!H", pkt[2:4])[0], len(pkt), name)

    def test_the_ip_header_checksum_verifies(self):
        for name in pt.PROTOCOLS:
            pkt = pt.packet(name, "198.51.100.7", "192.0.2.10", 80, 64)
            self.assertEqual(pt.checksum(pkt[:20]), 0, name)

    def test_the_icmp_echo_checksum_verifies(self):
        pkt = pt.packet("icmp", "198.51.100.7", "192.0.2.10", 80, 64)
        self.assertEqual(pkt[20], 8)
        self.assertEqual(pt.checksum(pkt[20:]), 0)

    def test_source_destination_and_ttl_are_set(self):
        pkt = pt.packet("gre", "198.51.100.9", "192.0.2.20", 80, 77)
        self.assertEqual(pkt[8], 77)
        self.assertEqual(pkt[12:16], bytes([198, 51, 100, 9]))
        self.assertEqual(pkt[16:20], bytes([192, 0, 2, 20]))

    def test_udp_and_sctp_use_the_target_port(self):
        for name in ("udp", "sctp"):
            pkt = pt.packet(name, "198.51.100.7", "192.0.2.10", 8080, 64)
            self.assertEqual(struct.unpack("!H", pkt[22:24])[0], 8080, name)


class ShapeTests(unittest.TestCase):
    def test_the_crowd_rate_climbs_over_the_first_fifth_then_holds(self):
        base = (10.0, 110.0)
        self.assertEqual(pt.rate_at("crowd", 0, 100, base), 10.0)
        self.assertAlmostEqual(pt.rate_at("crowd", 10, 100, base), 60.0)
        self.assertEqual(pt.rate_at("crowd", 50, 100, base), 110.0)

    def test_normal_and_attack_hold_their_rate(self):
        self.assertEqual(pt.rate_at("normal", 90, 100, (12.0, 12.0)), 12.0)
        self.assertEqual(pt.rate_at("attack", 5, 100, (400.0, 400.0)), 400.0)

    def test_only_the_attack_varies_the_ttl_and_only_normal_limits_sources(self):
        self.assertEqual(pt.plan("normal")[0], pt.NORMAL_SOURCES)
        self.assertIsNone(pt.plan("crowd")[0])
        self.assertTrue(pt.plan("attack")[2])
        self.assertFalse(pt.plan("crowd")[2])


class DryRunTests(unittest.TestCase):
    def test_a_dry_run_builds_packets_without_sending(self):
        with tempfile.TemporaryDirectory() as d:
            targets, sources = os.path.join(d, "t"), os.path.join(d, "s")
            with open(targets, "w") as f:
                f.write("192.0.2.10:80\n")
            with open(sources, "w") as f:
                f.write("198.51.100.7\n198.51.100.8\n")
            for proto in pt.PROTOCOLS:
                out = subprocess.run(
                    [sys.executable, SCRIPT, proto, "crowd", targets, sources, "5"],
                    env={**os.environ, "PROTO_TRAFFIC_DRY": "1"}, capture_output=True, text=True, timeout=30)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn(f"Sent 200 {proto} packets (crowd).", out.stdout)

    def test_an_unknown_protocol_exits_with_the_usage(self):
        out = subprocess.run([sys.executable, SCRIPT, "ipx", "normal"], capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
