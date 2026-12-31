import gzip
import os
import struct
import sys
import tempfile
import unittest

import _support  # noqa: F401

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
import pcap_slice  # noqa: E402
import replay_compare  # noqa: E402

HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def pcap_bytes(times):
    body = b""
    for t in times:
        sec = int(t)
        usec = int(round((t - sec) * 1e6))
        data = b"\x00" * 60
        body += struct.pack("<IIII", sec, usec, len(data), len(data)) + data
    return HEADER + body


def read_times(path):
    with open(path, "rb") as f:
        raw = f.read()
    out, pos = [], 24
    while pos + 16 <= len(raw):
        sec, usec, incl, _ = struct.unpack("<IIII", raw[pos:pos + 16])
        out.append(sec + usec / 1e6)
        pos += 16 + incl
    return out


class SliceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.out = os.path.join(self.dir, "out.pcap")

    def write(self, name, times, layers=0):
        data = pcap_bytes(times)
        for _ in range(layers):
            data = gzip.compress(data)
        with open(os.path.join(self.dir, name), "wb") as f:
            f.write(data)

    def test_only_packets_inside_the_span_are_kept(self):
        self.write("eth0_20261231T080000.pcap", [100.0, 101.0, 102.0, 103.0])
        packets, _ = pcap_slice.slice_files(self.dir, "eth0", 101.0, 103.0, self.out)
        self.assertEqual(packets, 2)
        self.assertEqual(read_times(self.out), [101.0, 102.0])

    def test_rotated_files_are_read_in_order_across_a_compressed_pair(self):
        self.write("eth0_20261231T080000.pcap.gz", [100.0, 101.0], layers=1)
        self.write("eth0_20261231T080500.pcap.gz.gz", [200.0, 201.0], layers=2)
        self.write("eth0_20261231T080500.pcap1.gz", [202.0], layers=1)
        packets, _ = pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out)
        self.assertEqual(packets, 5)
        self.assertEqual(read_times(self.out), [100.0, 101.0, 200.0, 201.0, 202.0])

    def test_another_interface_is_left_out(self):
        self.write("eth0_20261231T080000.pcap", [100.0])
        self.write("eth1_20261231T080000.pcap", [100.5])
        packets, _ = pcap_slice.slice_files(self.dir, "eth1", 0.0, 1000.0, self.out)
        self.assertEqual(read_times(self.out), [100.5])
        self.assertEqual(packets, 1)
        self.assertEqual(pcap_slice.list_interfaces(self.dir), ["eth0", "eth1"])

    def test_a_file_that_ends_before_the_span_is_not_needed(self):
        self.write("eth0_20261231T080000.pcap", [10.0, 11.0])
        self.write("eth0_20261231T080500.pcap", [50.0, 51.0])
        packets, _ = pcap_slice.slice_files(self.dir, "eth0", 50.0, 60.0, self.out)
        self.assertEqual(read_times(self.out), [50.0, 51.0])
        self.assertEqual(packets, 2)

    def test_a_truncated_last_record_is_dropped(self):
        path = os.path.join(self.dir, "eth0_20261231T080000.pcap")
        with open(path, "wb") as f:
            f.write(pcap_bytes([100.0, 101.0]) + struct.pack("<IIII", 102, 0, 60, 60) + b"\x00" * 10)
        packets, _ = pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out)
        self.assertEqual(packets, 2)

    def test_a_record_cut_short_is_reported_as_truncated(self):
        path = os.path.join(self.dir, "eth0_20261231T080000.pcap")
        with open(path, "wb") as f:
            f.write(pcap_bytes([100.0]) + struct.pack("<IIII", 102, 0, 60, 60) + b"\x00" * 10)
        problems = {}
        pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out, problems)
        self.assertEqual(problems, {"truncated": 1})

    def test_an_impossible_record_length_is_reported_as_corrupt(self):
        path = os.path.join(self.dir, "eth0_20261231T080000.pcap")
        with open(path, "wb") as f:
            f.write(pcap_bytes([100.0]) + struct.pack("<IIII", 101, 0, 4000000000, 4000000000))
        problems = {}
        pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out, problems)
        self.assertEqual(problems, {"corrupt": 1})
        self.assertEqual(pcap_slice.main(["x", self.dir, "eth0", "0", "1000", self.out]), 3)

    def test_a_file_that_is_not_a_pcap_is_reported_as_corrupt(self):
        with open(os.path.join(self.dir, "eth0_20261231T080000.pcap"), "wb") as f:
            f.write(b"not a capture file at all, just text")
        problems = {}
        pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out, problems)
        self.assertEqual(problems, {"corrupt": 1})

    def test_a_capture_with_no_packets_is_not_damage(self):
        with open(os.path.join(self.dir, "eth0_20261231T080000.pcap"), "wb") as f:
            f.write(HEADER)
        problems = {}
        pcap_slice.slice_files(self.dir, "eth0", 0.0, 1000.0, self.out, problems)
        self.assertEqual(problems, {})

    def test_an_empty_span_writes_a_valid_header_only_file(self):
        self.write("eth0_20261231T080000.pcap", [100.0])
        packets, _ = pcap_slice.slice_files(self.dir, "eth0", 500.0, 600.0, self.out)
        self.assertEqual(packets, 0)
        self.assertEqual(os.path.getsize(self.out), 24)


class CompareTests(unittest.TestCase):
    RECORDED = {"class2_verdicts": 100, "blocks": 10}

    def test_a_close_verdict_count_with_a_block_passes(self):
        passed, _ = replay_compare.judge(self.RECORDED, 90, 4, tolerance=0.35, floor=5)
        self.assertTrue(passed)

    def test_a_much_lower_verdict_count_fails(self):
        passed, text = replay_compare.judge(self.RECORDED, 20, 4, tolerance=0.35, floor=5)
        self.assertFalse(passed)
        self.assertIn("20 against 100", text)

    def test_a_missing_block_fails_when_the_recording_blocked(self):
        passed, text = replay_compare.judge(self.RECORDED, 100, 0, tolerance=0.35, floor=5)
        self.assertFalse(passed)
        self.assertIn("no block", text)

    def test_a_block_in_a_phase_the_recording_did_not_block_fails(self):
        passed, text = replay_compare.judge({"class2_verdicts": 0, "blocks": 0}, 0, 3, tolerance=0.35, floor=5)
        self.assertFalse(passed)
        self.assertIn("unexpected", text)

    def test_a_quiet_phase_allows_a_few_verdicts(self):
        passed, _ = replay_compare.judge({"class2_verdicts": 0, "blocks": 0}, 4, 0, tolerance=0.35, floor=5)
        self.assertTrue(passed)
        passed, _ = replay_compare.judge({"class2_verdicts": 0, "blocks": 0}, 12, 0, tolerance=0.35, floor=5)
        self.assertFalse(passed)

    def test_the_recorded_phase_is_found_by_capture_mode(self):
        results = {"runs": [{"mode": "kernel", "phases": {"normal": {"class2_verdicts": 1}}},
                            {"mode": "pcap", "phases": {"normal": {"class2_verdicts": 2}}}]}
        self.assertEqual(replay_compare.recorded_phase(results, "pcap", "normal")["class2_verdicts"], 2)
        self.assertIsNone(replay_compare.recorded_phase(results, "kernel", "missing"))


if __name__ == "__main__":
    unittest.main()
