"""Firewall backends and the selection harness, with every command recorded
instead of run."""

import json
import os
import subprocess
import time
import unittest
from unittest import mock

import _support  # noqa: F401  (puts stage2 on the path)
from _support import temp_path, unlink

import config
import firewall
import firewall_base
import firewall_firewalld
from firewall_base import Detection, KIND_BLOCK, KIND_RATELIMIT
from firewall_ipset import IpsetBackend, IptablesNftBackend, UfwBackend
from firewall_nft import NftBackend
from firewall_firewalld import FirewalldBackend
from firewall_xdp import XdpBackend, _key_hex, _value_hex


class Fake:
    """Stands in for subprocess.run: records argv and input, answers by prefix."""

    def __init__(self, answers=None, default=0):
        self.calls = []
        self.inputs = []
        self.answers = answers or {}
        self.default = default

    def __call__(self, argv, **kwargs):
        text = " ".join(argv)
        self.calls.append(text)
        self.inputs.append(kwargs.get("input"))
        for prefix, (code, out) in self.answers.items():
            if prefix in text:
                return subprocess.CompletedProcess(argv, code, out, "")
        return subprocess.CompletedProcess(argv, self.default, "", "")

    def ran(self, needle):
        return any(needle in c for c in self.calls)

    def input_for(self, needle):
        for call, data in zip(self.calls, self.inputs):
            if needle in call:
                return data
        return None


def patched(fake):
    return mock.patch("firewall_base.subprocess.run", side_effect=fake)


def det(name, available, managed_by=None, extra=False):
    return Detection(name, name, available, "test", managed_by=managed_by, extra=extra)


class AutoSelectionTests(unittest.TestCase):
    def test_a_running_firewalld_gets_its_own_backend(self):
        found = [det("nftables", True), det("firewalld", True, "firewalld"), det("ipset", True)]
        self.assertEqual(firewall.choose_auto(found), ["firewalld"])

    def test_an_active_ufw_wins_over_the_bare_iptables_backends(self):
        found = [det("nftables", False), det("ufw", True, "ufw"), det("iptables-nft", True)]
        self.assertEqual(firewall.choose_auto(found), ["ufw"])

    def test_without_a_front_end_native_nftables_comes_first(self):
        found = [det("nftables", True), det("iptables-nft", True), det("ipset", True)]
        self.assertEqual(firewall.choose_auto(found), ["nftables"])

    def test_the_iptables_nft_backend_is_the_next_choice(self):
        found = [det("nftables", False), det("iptables-nft", True), det("ipset", True)]
        self.assertEqual(firewall.choose_auto(found), ["iptables-nft"])

    def test_the_xdp_block_map_is_added_beside_the_chosen_backend(self):
        found = [det("nftables", True), det("xdp", True, extra=True)]
        self.assertEqual(firewall.choose_auto(found), ["nftables", "xdp"])

    def test_xdp_alone_is_never_chosen(self):
        self.assertEqual(firewall.choose_auto([det("xdp", True, extra=True)]), [])

    def test_nothing_usable_selects_nothing(self):
        self.assertEqual(firewall.choose_auto([det("nftables", False)]), [])


class ModeResolutionTests(unittest.TestCase):
    def setUp(self):
        self.found = [det("nftables", True), det("ipset", False), det("firewalld", True, "firewalld")]

    def test_all_returns_every_usable_backend(self):
        self.assertEqual(firewall.resolve_names("all", [], self.found)[0], ["nftables", "firewalld"])

    def test_a_list_keeps_only_usable_names_and_says_what_was_dropped(self):
        names, note = firewall.resolve_names("list", ["ipset", "nftables"], self.found)
        self.assertEqual(names, ["nftables"])
        self.assertIn("ipset", note)


class ChoiceStorageTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path()
        os.unlink(self.path)
        self._saved = config.FIREWALL_CONFIG_PATH
        config.FIREWALL_CONFIG_PATH = self.path
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("FLOD_FIREWALL", None)

    def tearDown(self):
        self._env.stop()
        config.FIREWALL_CONFIG_PATH = self._saved
        unlink(self.path)

    def test_the_default_is_auto(self):
        self.assertEqual(firewall.load_choice()[0]["mode"], "auto")

    def test_a_saved_list_round_trips(self):
        firewall.save_choice("list", ["nftables", "xdp", "bogus"])
        request, source = firewall.load_choice()
        self.assertEqual(request, {"mode": "list", "backends": ["nftables", "xdp"]})
        self.assertEqual(source, "saved")

    def test_the_environment_overrides_the_saved_choice(self):
        firewall.save_choice("auto", [])
        os.environ["FLOD_FIREWALL"] = "nftables,ufw"
        request, source = firewall.load_choice()
        self.assertEqual(request["backends"], ["nftables", "ufw"])
        self.assertEqual(source, "environment")

    def test_all_in_the_environment_is_a_mode(self):
        os.environ["FLOD_FIREWALL"] = "all"
        self.assertEqual(firewall.load_choice()[0]["mode"], "all")

    def test_an_unknown_mode_is_refused_on_save(self):
        with self.assertRaises(ValueError):
            firewall.save_choice("sometimes", [])


class AskModeTests(ChoiceStorageTests):
    def manager(self):
        m = firewall.FirewallManager()
        found = [det("nftables", True), det("ipset", True)]
        patcher = mock.patch.object(m, "_activate", side_effect=lambda names: names)
        patcher.start()
        self.addCleanup(patcher.stop)
        return m, found

    def test_ask_without_a_terminal_or_saved_answer_uses_auto_and_stays_pending(self):
        os.environ["FLOD_FIREWALL"] = "ask"
        m, found = self.manager()
        self.assertEqual(m.configure(interactive=False, detections=found), ["nftables"])
        self.assertTrue(m.pending_choice)

    def test_an_operator_answer_at_a_terminal_is_saved_and_used(self):
        os.environ["FLOD_FIREWALL"] = "ask"
        m, found = self.manager()
        with mock.patch("firewall.prompt_operator", return_value=("list", ["ipset"])):
            self.assertEqual(m.configure(interactive=True, detections=found), ["ipset"])
        self.assertFalse(m.pending_choice)
        os.environ.pop("FLOD_FIREWALL")
        self.assertEqual(firewall.load_choice()[0]["backends"], ["ipset"])

    def test_selecting_through_the_manager_clears_a_pending_choice(self):
        os.environ.pop("FLOD_FIREWALL", None)
        firewall.save_choice("ask", [])
        m, found = self.manager()
        m.detections = found
        with mock.patch("firewall.detect_all", return_value=found):
            self.assertEqual(m.select("list", ["ipset"]), ["ipset"])
        self.assertFalse(m.pending_choice)

    def test_the_prompt_rejects_an_unusable_number_then_accepts_all(self):
        found = [det("nftables", True), det("ipset", False)]
        answers = iter(["2", "9", "all"])
        out = []
        mode, picks = firewall.prompt_operator(found, ask=lambda _: next(answers), out=out.append)
        self.assertEqual((mode, picks), ("all", []))
        self.assertTrue(any("Not usable" in line for line in out))

    def test_an_empty_answer_means_auto(self):
        found = [det("nftables", True)]
        self.assertEqual(firewall.prompt_operator(found, ask=lambda _: "", out=lambda _: None), ("auto", []))


class IpsetBackendTests(unittest.TestCase):
    def test_a_single_address_uses_ipset_add_with_the_timeout(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(IpsetBackend().add(KIND_BLOCK, ["198.51.100.7"], 600))
        self.assertTrue(fake.ran("ipset add ddos_blocklist 198.51.100.7 timeout 600 -exist"))

    def test_several_addresses_use_one_restore(self):
        fake = Fake()
        with patched(fake):
            IpsetBackend().add(KIND_RATELIMIT, ["198.51.100.7", "198.51.100.8"], 60)
        script = fake.input_for("ipset restore")
        self.assertIn("add ddos_ratelimit 198.51.100.8 timeout 60 -exist", script)

    def test_a_missing_hook_is_reported_and_restored_with_the_ledger(self):
        backend = IptablesNftBackend()
        fake = Fake()
        with patched(fake):
            backend.add(KIND_BLOCK, ["198.51.100.7"], 600)
        broken = Fake(answers={"-C": (1, "")})
        with patched(broken):
            self.assertTrue(backend.reconcile())
        self.assertTrue(broken.ran("iptables-nft"))
        self.assertTrue(broken.ran("ipset add ddos_blocklist 198.51.100.7"))
        self.assertEqual(backend.restores, 1)

    def test_a_healthy_hook_restores_nothing(self):
        backend = IpsetBackend()
        with patched(Fake()):
            self.assertFalse(backend.reconcile())

    def test_the_iptables_nft_backend_calls_that_binary_by_name(self):
        fake = Fake()
        with patched(fake):
            IptablesNftBackend().setup(50)
        self.assertTrue(fake.ran("iptables-nft -w 2 -C INPUT"))

    def test_ufw_hooks_its_before_chains_and_not_input(self):
        fake = Fake(answers={" -C ": (1, "")})
        with patched(fake):
            UfwBackend().setup(50)
        self.assertTrue(fake.ran("-w 2 -I ufw-before-input -m set --match-set ddos_blocklist"))
        self.assertFalse(fake.ran("-I INPUT"))

    def test_ufw_with_no_before_chains_is_not_enforcing(self):
        fake = Fake(answers={"-nL ufw-before": (1, "")})
        with patched(fake):
            self.assertFalse(UfwBackend().setup(50))

    def test_changing_the_cap_replaces_the_rule(self):
        fake = Fake()
        with patched(fake):
            IpsetBackend().set_ratelimit(50, 80)
        self.assertTrue(fake.ran("-D INPUT -m set --match-set ddos_ratelimit src -m hashlimit --hashlimit-above 50/sec"))
        self.assertTrue(fake.ran("-C INPUT -m set --match-set ddos_ratelimit src -m hashlimit --hashlimit-above 80/sec"))

    def test_a_tool_in_the_installed_tree_uses_the_service_state_directory(self):
        import firewall_env
        env = {}
        self.assertEqual(firewall_env.apply("/opt/flod/stage2/firewall_cli.py", env, isdir=lambda p: True),
                         "/var/lib/flod")
        self.assertEqual(env["FLOD_STATE_DIR"], "/var/lib/flod")

    def test_a_checkout_or_an_explicit_state_directory_is_left_alone(self):
        import firewall_env
        env = {}
        self.assertIsNone(firewall_env.apply("/home/dev/ddos/stage2/firewall_cli.py", env, isdir=lambda p: True))
        self.assertEqual(env, {})
        env = {"FLOD_STATE_DIR": "/srv/state"}
        self.assertIsNone(firewall_env.apply("/opt/flod/stage2/firewall_cli.py", env, isdir=lambda p: True))
        self.assertEqual(env["FLOD_STATE_DIR"], "/srv/state")

    def test_activation_sweeps_victim_rules_left_in_backends_that_are_not_selected(self):
        swept = []
        manager = firewall.FirewallManager()
        detected = firewall_base.Detection("x", "x", True, "present")
        with mock.patch.object(IpsetBackend, "detect", return_value=detected), \
                mock.patch.object(IptablesNftBackend, "detect", return_value=detected), \
                mock.patch.object(UfwBackend, "detect", return_value=Detection("ufw", "ufw", False, "inactive")), \
                mock.patch.object(NftBackend, "detect", return_value=detected), \
                mock.patch.object(IpsetBackend, "_clear_stale_victim_limits", lambda s: swept.append("ipset")), \
                mock.patch.object(IptablesNftBackend, "_clear_stale_victim_limits", lambda s: swept.append("iptables-nft")), \
                mock.patch.object(NftBackend, "_clear_stale_victim_limits", lambda s: swept.append("nftables")):
            manager._sweep_unselected_victim_rules(["firewalld"])
        self.assertEqual(sorted(swept), ["ipset", "iptables-nft"])

    def test_teardown_removes_victim_limit_rules_a_crash_left_behind(self):
        listing = "-A FORWARD -d 192.0.2.7/32 -m hashlimit --hashlimit-above 500/sec -m comment --comment flod-victim-limit -j DROP\n"
        fake = Fake(answers={"-S FORWARD": (0, listing)})
        with patched(fake):
            IpsetBackend().teardown()
        self.assertTrue(fake.ran("-D FORWARD -d 192.0.2.7/32"))

    def test_the_legacy_ipset_backend_refuses_an_nf_tables_iptables_without_a_legacy_binary(self):
        with mock.patch("firewall_ipset.tool_present", side_effect=lambda n: n != "iptables-legacy"), \
                mock.patch("firewall_ipset.iptables_flavour", return_value="nf_tables"):
            result = IpsetBackend.detect()
        self.assertFalse(result.available)
        self.assertIn("iptables-nft", result.reason)

    def test_the_legacy_ipset_backend_uses_iptables_legacy_beside_an_nf_tables_iptables(self):
        with mock.patch("firewall_ipset.tool_present", return_value=True), \
                mock.patch("firewall_ipset.iptables_flavour", return_value="nf_tables"):
            result = IpsetBackend.detect()
        self.assertTrue(result.available)
        self.assertIn("iptables-legacy", result.reason)

    def test_the_iptables_nft_backend_needs_ipset(self):
        with mock.patch("firewall_ipset.tool_present", side_effect=lambda n: n != "ipset"):
            self.assertFalse(IptablesNftBackend.detect().available)

    def test_ufw_that_is_installed_but_inactive_is_not_usable(self):
        out = subprocess.CompletedProcess([], 0, "Status: inactive\n", "")
        with mock.patch("firewall_ipset.tool_present", return_value=True), \
                mock.patch("firewall_ipset.run", return_value=out):
            result = UfwBackend.detect()
        self.assertFalse(result.available)
        self.assertIn("not active", result.reason)

    def test_ufw_that_is_active_is_usable_and_named_as_the_manager(self):
        out = subprocess.CompletedProcess([], 0, "Status: active\n", "")
        with mock.patch("firewall_ipset.tool_present", return_value=True), \
                mock.patch("firewall_ipset.run", return_value=out):
            result = UfwBackend.detect()
        self.assertTrue(result.available)
        self.assertEqual(result.managed_by, "ufw")


class NftBackendTests(unittest.TestCase):
    def test_setup_declares_the_table_sets_and_hooks(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(NftBackend().setup(50))
        script = fake.input_for("nft -f -")
        self.assertIn("add table inet flod", script)
        self.assertIn("flags timeout", script)
        self.assertIn("hook input priority -10", script)
        self.assertIn("hook forward priority -10", script)
        self.assertIn("limit rate over 50/second burst 20 packets", script)

    def test_a_block_adds_the_address_with_a_timeout_to_the_right_family_set(self):
        fake = Fake()
        with patched(fake):
            NftBackend().add(KIND_BLOCK, ["198.51.100.7", "2001:db8::7"], 600)
        script = fake.input_for("nft -f -")
        self.assertIn("add element inet flod blocklist { 198.51.100.7 timeout 600s }", script)
        self.assertIn("add element inet flod blocklist6 { 2001:db8::7 timeout 600s }", script)

    def test_garbage_is_not_sent_to_nft(self):
        fake = Fake()
        with patched(fake):
            self.assertFalse(NftBackend().add(KIND_BLOCK, ["1.2.3.4; flush ruleset"], 60))
        self.assertEqual(fake.calls, [])

    def test_members_come_from_the_json_listing(self):
        listing = json.dumps({"nftables": [{"set": {"name": "blocklist", "elem": [
            {"elem": {"val": "198.51.100.7", "timeout": 600, "expires": 590}},
            "198.51.100.8"]}}]})
        empty = json.dumps({"nftables": []})
        fake = Fake(answers={"flod blocklist6": (0, empty), "flod blocklist": (0, listing)})
        with patched(fake):
            members = NftBackend().members(KIND_BLOCK)
        self.assertIn({"ip": "198.51.100.7", "remaining_seconds": 590}, members)
        self.assertIn({"ip": "198.51.100.8", "remaining_seconds": 3600}, members)

    def test_a_table_without_both_hooks_is_unhealthy(self):
        listing = json.dumps({"nftables": [{"chain": {"name": "input", "hook": "input"}}]})
        with patched(Fake(answers={"list table": (0, listing)})):
            self.assertFalse(NftBackend()._hooks_ok())

    def test_a_missing_table_is_unhealthy_and_reconcile_rebuilds_it(self):
        backend = NftBackend()
        with patched(Fake()):
            backend.add(KIND_BLOCK, ["198.51.100.7"], 600)
        fake = Fake(answers={"list table": (1, "")})
        with patched(fake):
            self.assertTrue(backend.reconcile())
        self.assertIn("add table inet flod", fake.input_for("nft -f -"))

    def test_the_victim_limit_rule_carries_a_tagged_comment(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(NftBackend().limit_victim("192.0.2.10", 800, ))
        self.assertIn('ip daddr 192.0.2.10 limit rate over 800/second', fake.input_for("nft -f -"))
        self.assertIn('flod-victim-limit-192.0.2.10', fake.input_for("nft -f -"))

    def test_victim_drops_are_summed_from_the_rule_counters(self):
        listing = json.dumps({"nftables": [{"rule": {"handle": 9, "comment": "flod-victim-limit-192.0.2.10",
                                                     "expr": [{"counter": {"packets": 42, "bytes": 1}}]}}]})
        with patched(Fake(answers={"list chain": (0, listing)})):
            self.assertEqual(NftBackend().victim_dropped("192.0.2.10"), 42)

    def test_releasing_a_victim_deletes_its_rule_by_handle(self):
        listing = json.dumps({"nftables": [{"rule": {"handle": 9, "comment": "flod-victim-limit-192.0.2.10"}}]})
        fake = Fake(answers={"list chain": (0, listing)})
        with patched(fake):
            NftBackend().release_victim("192.0.2.10", 800)
        self.assertTrue(fake.ran("delete rule inet flod victim_rules handle 9"))

    def test_changing_the_cap_rewrites_only_the_rate_chain(self):
        fake = Fake()
        with patched(fake):
            NftBackend().set_ratelimit(50, 90)
        script = fake.input_for("nft -f -")
        self.assertIn("flush chain inet flod ratelimit_rules", script)
        self.assertIn("over 90/second", script)
        self.assertNotIn("add table", script)


def entries_json(*ips):
    return json.dumps({"type": "as", "data": [list(ips)]})


class FirewalldBackendTests(unittest.TestCase):
    def test_a_block_goes_into_the_firewalld_ipset_through_dbus_without_starting_firewall_cmd(self):
        fake = Fake(answers={"getEntries": (0, entries_json("198.51.100.7"))})
        with patched(fake):
            self.assertTrue(FirewalldBackend().add(KIND_BLOCK, ["198.51.100.7"], 600))
        self.assertTrue(fake.ran("setEntries sas ddos_blocklist 1 198.51.100.7"))
        self.assertFalse(fake.ran("firewall-cmd"))

    def test_a_block_is_added_to_the_entries_already_in_the_set(self):
        fake = Fake(answers={"getEntries": (0, entries_json("198.51.100.7"))})
        with patched(fake):
            FirewalldBackend().add(KIND_BLOCK, ["198.51.100.9"], 600)
        self.assertTrue(fake.ran("setEntries sas ddos_blocklist 2 198.51.100.7 198.51.100.9"))

    def test_a_block_falls_back_to_firewall_cmd_when_busctl_fails(self):
        fake = Fake(answers={"busctl": (1, ""), "--get-entries": (0, "198.51.100.7")})
        with patched(fake):
            self.assertTrue(FirewalldBackend().add(KIND_BLOCK, ["198.51.100.7"], 600))
        self.assertTrue(fake.ran("firewall-cmd --ipset=ddos_blocklist --add-entries-from-file="))

    def test_a_block_dbus_accepted_but_the_set_does_not_list_is_a_failure(self):
        fake = Fake(answers={"getEntries": (0, entries_json())})
        with patched(fake):
            self.assertFalse(FirewalldBackend().add(KIND_BLOCK, ["198.51.100.7"], 600))

    def test_removing_a_block_calls_remove_entry_over_dbus(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(FirewalldBackend().remove("198.51.100.7"))
        self.assertTrue(fake.ran("removeEntry ss ddos_blocklist 198.51.100.7"))
        self.assertFalse(fake.ran("firewall-cmd --ipset"))

    def test_expired_blocks_leave_the_set_in_one_call(self):
        fake = Fake(answers={"--zone=drop --list-sources": (0, "ipset:ddos_blocklist"),
                             "getEntries": (0, entries_json("198.51.100.7", "198.51.100.8", "198.51.100.9"))})
        backend = FirewalldBackend()
        backend._expiry = {"198.51.100.7": time.time() - 5, "198.51.100.8": time.time() - 1,
                           "198.51.100.9": time.time() + 600}
        with patched(fake), mock.patch.object(backend._limits, "_hooks_ok", return_value=True):
            backend.reconcile()
        self.assertEqual(sum(1 for c in fake.calls if "setEntries" in c), 1)
        self.assertTrue(fake.ran("setEntries sas ddos_blocklist 1 198.51.100.9"))
        self.assertEqual(sorted(backend._expiry), ["198.51.100.9"])

    def test_setup_gives_entries_left_by_an_earlier_process_an_expiry(self):
        fake = Fake(answers={"--permanent --get-ipsets": (0, "ddos_blocklist"),
                             "--zone=drop --list-sources": (0, "ipset:ddos_blocklist"),
                             "getEntries": (0, entries_json("198.51.100.7"))})
        backend = FirewalldBackend()
        before = time.time()
        with patched(fake):
            self.assertTrue(backend.setup(50))
        self.assertAlmostEqual(backend._expiry["198.51.100.7"], before + firewall_firewalld.DEFAULT_TIMEOUT, delta=5)

    def test_setup_keeps_the_expiry_of_an_entry_this_process_already_holds(self):
        fake = Fake(answers={"--permanent --get-ipsets": (0, "ddos_blocklist"),
                             "--zone=drop --list-sources": (0, "ipset:ddos_blocklist"),
                             "getEntries": (0, entries_json("198.51.100.7"))})
        backend = FirewalldBackend()
        soon = time.time() + 30
        backend._expiry["198.51.100.7"] = soon
        with patched(fake):
            backend.setup(50)
        self.assertEqual(backend._expiry["198.51.100.7"], soon)

    def test_a_flush_sets_an_empty_list_and_clears_the_ledger(self):
        fake = Fake(answers={"getEntries": (0, entries_json("198.51.100.7"))})
        backend = FirewalldBackend()
        backend._expiry = {"198.51.100.7": time.time() + 600}
        with patched(fake):
            backend._flush()
        self.assertTrue(fake.ran("setEntries sas ddos_blocklist 0"))
        self.assertEqual(backend._expiry, {})

    def test_the_listing_reads_the_set_over_dbus(self):
        fake = Fake(answers={"getEntries": (0, entries_json("198.51.100.7"))})
        with patched(fake):
            members = FirewalldBackend()._members(KIND_BLOCK)
        self.assertEqual([m["ip"] for m in members], ["198.51.100.7"])
        self.assertFalse(fake.ran("firewall-cmd"))

    def test_a_dbus_call_with_no_answer_succeeds_and_garbage_fails(self):
        with patched(Fake()):
            self.assertEqual(firewall_firewalld._dbus("removeEntry", "ss", "s", "1.2.3.4"), [])
        with patched(Fake(answers={"busctl": (0, "not json")})):
            self.assertIsNone(firewall_firewalld._dbus("getEntries", "s", "s"))
        with patched(Fake(answers={"busctl": (1, "")})):
            self.assertIsNone(firewall_firewalld._dbus("getEntries", "s", "s"))

    def test_a_reload_that_empties_the_ipset_counts_as_a_lost_hook(self):
        fake = Fake(answers={"--zone=drop --list-sources": (0, "ipset:ddos_blocklist"),
                             "--get-entries": (0, "")})
        backend = FirewalldBackend()
        backend._expiry["198.51.100.7"] = time.time() + 300
        with patched(fake), mock.patch.object(backend._limits, "_hooks_ok", return_value=True):
            self.assertFalse(backend._hooks_ok())

    def test_a_block_firewalld_accepted_but_did_not_store_is_a_failure(self):
        fake = Fake(answers={"--get-entries": (0, "")})
        with patched(fake):
            self.assertFalse(FirewalldBackend().add(KIND_BLOCK, ["198.51.100.7"], 600))

    def test_an_ipset_with_a_timeout_is_replaced_because_firewalld_drops_its_entries(self):
        fake = Fake(answers={"--permanent --get-ipsets": (0, "ddos_blocklist"),
                             "--info-ipset": (0, "options: timeout=3600"),
                             "--zone=drop --list-sources": (0, "ipset:ddos_blocklist")})
        with patched(fake):
            FirewalldBackend()._setup()
        self.assertTrue(fake.ran("--permanent --delete-ipset=ddos_blocklist"))

    def test_rate_caps_go_to_the_flod_nft_table(self):
        fake = Fake()
        with patched(fake):
            FirewalldBackend().add(KIND_RATELIMIT, ["198.51.100.7"], 60)
        self.assertIn("add element inet flod ratelimit", fake.input_for("nft -f -"))

    def test_setup_creates_the_ipset_binds_it_to_drop_and_reloads_once(self):
        fake = Fake(answers={"--permanent --get-ipsets": (0, ""),
                             "--permanent --zone=drop --list-sources": (0, ""),
                             "--zone=drop --list-sources": (0, "ipset:ddos_blocklist")})
        with patched(fake):
            self.assertTrue(FirewalldBackend().setup(50))
        self.assertTrue(fake.ran("--permanent --new-ipset=ddos_blocklist --type=hash:ip"))
        self.assertTrue(fake.ran("--permanent --zone=drop --add-source=ipset:ddos_blocklist"))
        self.assertEqual(sum(1 for c in fake.calls if c.endswith("--reload")), 1)

    def test_a_reload_that_drops_the_binding_is_detected(self):
        fake = Fake(answers={"--zone=drop --list-sources": (0, "")})
        with patched(fake):
            self.assertFalse(FirewalldBackend()._hooks_ok())

    def test_a_stopped_firewalld_is_not_usable(self):
        with mock.patch("firewall_firewalld.tool_present", return_value=True), \
                mock.patch("firewall_firewalld.run", return_value=subprocess.CompletedProcess([], 252, "", "")):
            result = FirewalldBackend.detect()
        self.assertFalse(result.available)
        self.assertIn("not running", result.reason)

    def test_a_running_firewalld_without_nft_says_why_it_is_unusable(self):
        with mock.patch("firewall_firewalld.tool_present", side_effect=lambda n: n == "firewall-cmd"), \
                mock.patch("firewall_firewalld.run", return_value=subprocess.CompletedProcess([], 0, "running", "")):
            result = FirewalldBackend.detect()
        self.assertFalse(result.available)
        self.assertIn("nft", result.reason)


class XdpBackendTests(unittest.TestCase):
    def test_the_key_is_the_address_in_wire_order_and_the_value_little_endian(self):
        self.assertEqual(_key_hex("198.51.100.7"), ["c6", "33", "64", "07"])
        self.assertEqual(_value_hex(1), ["01"] + ["00"] * 7)

    def setUp(self):
        patcher = mock.patch("firewall_xdp.pin_identity", return_value=5)
        patcher.start()
        self.addCleanup(patcher.stop)

    def loaded(self):
        backend = XdpBackend()
        backend._pinned = 5
        return backend

    def test_a_block_updates_the_pinned_map(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(self.loaded().add(KIND_BLOCK, ["198.51.100.7"], 600))
        self.assertTrue(fake.ran("bpftool map update pinned /sys/fs/bpf/flod/block_v4"))
        self.assertTrue(fake.ran("key hex c6 33 64 07"))

    def test_the_backend_never_enumerates_maps_by_id(self):
        fake = Fake()
        with patched(fake):
            backend = self.loaded()
            backend.add(KIND_BLOCK, ["198.51.100.7"], 600)
            backend.members(KIND_BLOCK)
            backend.flush()
        self.assertFalse(fake.ran("map show"))
        self.assertFalse(fake.ran(" id "))

    def test_it_never_claims_a_rate_cap(self):
        fake = Fake()
        with patched(fake):
            self.assertFalse(XdpBackend().add(KIND_RATELIMIT, ["198.51.100.7"], 60))
        self.assertEqual(fake.calls, [])

    def test_ipv6_is_not_written_to_the_v4_map(self):
        fake = Fake()
        with patched(fake):
            self.assertFalse(XdpBackend().add(KIND_BLOCK, ["2001:db8::7"], 60))

    def test_members_skip_expired_entries(self):
        import firewall_xdp
        now = 10_000_000_000_000
        live = {"key": ["0xc6", "0x33", "0x64", "0x07"],
                "value": [f"0x{b:02x}" for b in (now + 90 * 10**9).to_bytes(8, "little")]}
        dead = {"key": ["0xc6", "0x33", "0x64", "0x08"],
                "value": [f"0x{b:02x}" for b in (now - 1).to_bytes(8, "little")]}
        with mock.patch.object(firewall_xdp, "monotonic_ns", return_value=now), \
                patched(Fake(answers={"map dump": (0, json.dumps([live, dead]))})):
            members = self.loaded().members(KIND_BLOCK)
        self.assertEqual(members, [{"ip": "198.51.100.7", "remaining_seconds": 90}])

    def test_a_replaced_map_after_a_sensor_restart_counts_as_a_lost_hook(self):
        backend = XdpBackend()
        with mock.patch("firewall_xdp.pin_identity", side_effect=[11, 12]):
            self.assertTrue(backend._setup())
            self.assertFalse(backend._hooks_ok())

    def test_an_unchanged_map_is_a_healthy_hook(self):
        backend = XdpBackend()
        with mock.patch("firewall_xdp.pin_identity", return_value=11):
            backend._setup()
            self.assertTrue(backend._hooks_ok())

    def test_a_vanished_pin_is_a_lost_hook(self):
        backend = XdpBackend()
        with mock.patch("firewall_xdp.pin_identity", side_effect=[11, None]):
            backend._setup()
            self.assertFalse(backend._hooks_ok())

    def test_without_a_pinned_map_it_is_not_usable(self):
        with mock.patch("firewall_xdp.tool_present", return_value=True), \
                mock.patch("firewall_xdp.pin_identity", return_value=None):
            self.assertFalse(XdpBackend.detect().available)

    def test_without_bpftool_it_is_not_usable(self):
        with mock.patch("firewall_xdp.tool_present", return_value=False):
            self.assertFalse(XdpBackend.detect().available)


class ManagerFanOutTests(unittest.TestCase):
    class Stub(firewall_base.FirewallBackend):
        name = "stub"
        label = "stub"

        def __init__(self, ok=True, supports=None):
            super().__init__()
            self.ok = ok
            self.calls = []
            if supports is not None:
                self.supports = supports

        def _add(self, kind, ips, duration):
            self.calls.append((kind, ips, duration))
            return self.ok

        def _remove(self, ip):
            return self.ok

        def _members(self, kind):
            return [{"ip": "198.51.100.7", "remaining_seconds": 5}]

        def _hooks_ok(self):
            return True

    def make(self, *backends):
        m = firewall.FirewallManager()
        m._backends = list(backends)
        m.configured = True
        return m

    def test_a_block_reaches_every_active_backend(self):
        a, b = self.Stub(), self.Stub()
        self.assertTrue(self.make(a, b).add(KIND_BLOCK, ["198.51.100.7"], 60))
        self.assertEqual((len(a.calls), len(b.calls)), (1, 1))

    def test_one_failing_backend_does_not_fail_the_action(self):
        self.assertTrue(self.make(self.Stub(ok=False), self.Stub()).add(KIND_BLOCK, ["198.51.100.7"], 60))

    def test_every_backend_failing_fails_the_action(self):
        self.assertFalse(self.make(self.Stub(ok=False)).add(KIND_BLOCK, ["198.51.100.7"], 60))

    def test_a_backend_that_cannot_rate_limit_is_skipped_for_it(self):
        blocks_only = self.Stub(supports={KIND_BLOCK})
        full = self.Stub()
        self.make(blocks_only, full).add(KIND_RATELIMIT, ["198.51.100.7"], 60)
        self.assertEqual(blocks_only.calls, [])
        self.assertEqual(len(full.calls), 1)

    def test_members_from_several_backends_are_not_duplicated(self):
        self.assertEqual(len(self.make(self.Stub(), self.Stub()).members(KIND_BLOCK)), 1)

    def test_the_report_names_the_active_backends_and_what_was_detected(self):
        m = self.make(self.Stub())
        m.detections = [det("stub", True)]
        report = m.report()
        self.assertEqual(report["active"][0]["name"], "stub")
        self.assertEqual(report["detected"][0]["name"], "stub")

    def test_the_xdp_map_joins_once_the_sensor_has_loaded_it(self):
        m = self.make(self.Stub())
        m._request = ("auto", [])
        with mock.patch.object(XdpBackend, "detect", return_value=det("xdp", True, extra=True)), \
                mock.patch.object(XdpBackend, "setup", return_value=True):
            self.assertEqual(m._join_late_extras(), ["xdp"])
            self.assertEqual(m._join_late_extras(), [])
        self.assertEqual([b.name for b in m._backends], ["stub", "xdp"])

    def test_the_xdp_map_does_not_join_when_the_operator_left_it_out(self):
        m = self.make(self.Stub())
        m._request = ("list", ["nftables"])
        with mock.patch.object(XdpBackend, "detect", return_value=det("xdp", True, extra=True)):
            self.assertEqual(m._join_late_extras(), [])

    def test_xdp_never_becomes_the_only_backend(self):
        m = self.make()
        m._request = ("auto", [])
        with mock.patch.object(XdpBackend, "detect", return_value=det("xdp", True, extra=True)):
            self.assertEqual(m._join_late_extras(), [])

    def test_an_unconfigured_manager_keeps_the_ipset_path(self):
        self.assertIsInstance(firewall.FirewallManager().active()[0], IpsetBackend)


class LedgerTests(unittest.TestCase):
    def test_expired_ledger_entries_are_not_restored(self):
        backend = IpsetBackend()
        with patched(Fake()):
            backend.add(KIND_BLOCK, ["198.51.100.7"], 1)
        backend._ledger[KIND_BLOCK]["198.51.100.7"] = 0
        broken = Fake(answers={"-C": (1, "")})
        with patched(broken):
            backend.reconcile()
        self.assertFalse(broken.ran("ipset add ddos_blocklist 198.51.100.7"))

    def test_a_removed_address_leaves_the_ledger(self):
        backend = IpsetBackend()
        with patched(Fake()):
            backend.add(KIND_BLOCK, ["198.51.100.7"], 600)
            backend.remove("198.51.100.7")
        self.assertNotIn("198.51.100.7", backend._ledger[KIND_BLOCK])


class FlushAndCliTests(unittest.TestCase):
    def test_flush_empties_the_ipset_sets_and_the_ledger(self):
        backend = IpsetBackend()
        fake = Fake()
        with patched(fake):
            backend.add(KIND_BLOCK, ["198.51.100.7"], 600)
            self.assertTrue(backend.flush())
        self.assertTrue(fake.ran("ipset flush ddos_blocklist"))
        self.assertTrue(fake.ran("ipset flush ddos_ratelimit"))
        self.assertEqual(backend._ledger[KIND_BLOCK], {})

    def test_flush_empties_every_nft_set(self):
        fake = Fake()
        with patched(fake):
            self.assertTrue(NftBackend().flush())
        for name in ("blocklist", "blocklist6", "ratelimit", "ratelimit6", "rl_meter"):
            self.assertTrue(fake.ran(f"nft flush set inet flod {name}"), name)

    def test_xdp_adds_many_addresses_in_one_batch_call(self):
        fake = Fake()
        with mock.patch("firewall_xdp.pin_identity", return_value=5), patched(fake):
            backend = XdpBackend()
            backend._pinned = 5
            self.assertTrue(backend.add(KIND_BLOCK, ["198.51.100.7", "198.51.100.8"], 60))
        self.assertEqual(sum(1 for c in fake.calls if "bpftool batch file" in c), 1)
        self.assertFalse(fake.ran("bpftool map update"))

    def test_a_failed_batch_falls_back_to_one_update_per_address(self):
        fake = Fake(answers={"batch file": (1, "")})
        with mock.patch("firewall_xdp.pin_identity", return_value=5), patched(fake):
            backend = XdpBackend()
            backend._pinned = 5
            self.assertTrue(backend.add(KIND_BLOCK, ["198.51.100.7", "198.51.100.8"], 60))
        self.assertEqual(sum(1 for c in fake.calls if "bpftool map update" in c), 2)

    def test_teardown_empties_entries_before_removing_hooks(self):
        order = []

        class Probe(firewall_base.FirewallBackend):
            name = "probe"
            label = "probe"

            def _flush(self):
                order.append("flush")
                return True

            def _teardown(self):
                order.append("teardown")

        probe = Probe()
        probe._ledger = {KIND_BLOCK: {"198.51.100.7": time.time() + 60}}
        probe.teardown()
        self.assertEqual(order, ["flush", "teardown"])
        self.assertEqual(probe._ledger.get(KIND_BLOCK, {}), {})

    def test_xdp_flush_deletes_every_dumped_key(self):
        entry = {"key": ["0xc6", "0x33", "0x64", "0x07"], "value": ["0x00"] * 8}
        dumps = iter([json.dumps([entry]), json.dumps([])])

        def answer(argv, **kwargs):
            out = next(dumps) if "dump" in argv else ""
            return subprocess.CompletedProcess(argv, 0, out, "")

        calls = []
        with mock.patch("firewall_xdp.pin_identity", return_value=5), \
                mock.patch("firewall_base.subprocess.run", side_effect=lambda a, **k: (calls.append(" ".join(a)), answer(a, **k))[1]):
            backend = XdpBackend()
            backend._pinned = 5
            self.assertTrue(backend.flush())
        self.assertTrue(any("map delete pinned" in c and "key hex c6 33 64 07" in c for c in calls))

    def test_the_manager_flushes_every_active_backend(self):
        a, b = ManagerFanOutTests.Stub(), ManagerFanOutTests.Stub()
        a._flush = lambda: True
        b._flush = lambda: True
        m = firewall.FirewallManager()
        m._backends = [a, b]
        m.configured = True
        self.assertTrue(m.flush())

    def test_the_cli_counts_entries_through_adopted_backends(self):
        import firewall_cli
        stub = ManagerFanOutTests.Stub()
        with mock.patch.object(firewall.manager, "adopt", return_value=["stub"]), \
                mock.patch.object(firewall.manager, "members", return_value=[{"ip": "x"}, {"ip": "y"}]), \
                mock.patch("builtins.print") as shown:
            self.assertEqual(firewall_cli.main(["cli", "count", "block"]), 0)
        shown.assert_called_with(2)
        del stub

    def test_the_cli_refuses_an_unusable_backend_name(self):
        import firewall_cli
        with mock.patch("firewall.detect_all", return_value=[det("nftables", True), det("ufw", False)]), \
                mock.patch("builtins.print"):
            self.assertEqual(firewall_cli.main(["cli", "select", "ufw"]), 2)

    def test_the_cli_rejects_a_bad_count_kind(self):
        import firewall_cli
        with mock.patch("builtins.print"):
            self.assertEqual(firewall_cli.main(["cli", "count", "bogus"]), 2)

    def test_the_cli_lists_the_enforced_addresses_one_per_line(self):
        import firewall_cli
        with mock.patch.object(firewall.manager, "adopt", return_value=["stub"]), \
                mock.patch.object(firewall.manager, "members",
                                  return_value=[{"ip": "198.51.100.7"}, {"ip": "198.51.100.8"}]), \
                mock.patch("builtins.print") as shown:
            self.assertEqual(firewall_cli.main(["cli", "members", "ratelimit"]), 0)
        self.assertEqual([c.args[0] for c in shown.call_args_list], ["198.51.100.7", "198.51.100.8"])

    def test_the_cli_rejects_a_bad_members_kind(self):
        import firewall_cli
        with mock.patch("builtins.print"):
            self.assertEqual(firewall_cli.main(["cli", "members", "bogus"]), 2)


class ChoicePayloadTests(unittest.TestCase):
    def test_a_known_mode_is_accepted(self):
        from models import FirewallChoicePayload
        self.assertEqual(FirewallChoicePayload(mode="list", backends=["nftables"]).mode, "list")

    def test_an_unknown_mode_is_rejected(self):
        from models import FirewallChoicePayload
        with self.assertRaises(ValueError):
            FirewallChoicePayload(mode="ask me", backends=[])

    def test_too_many_backends_are_rejected(self):
        from models import FirewallChoicePayload
        with self.assertRaises(ValueError):
            FirewallChoicePayload(mode="list", backends=["nftables"] * 9)


if __name__ == "__main__":
    unittest.main()
