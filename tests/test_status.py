# SPDX-License-Identifier: MIT
"""status and list against synthetic Macs."""

import json
import os
import unittest

from fakemac import SECRET, WRAPPED, FakeMac
from aurora_xart import platform
from aurora_xart.formats import Unfinished


class Base(unittest.TestCase):
    def mac(self, *a, **kw):
        m = FakeMac(*a, **kw)
        self.addCleanup(m.cleanup)
        return m

    def status(self, m):
        rc, out, err = m.run("status", "--json")
        self.assertEqual(err, "")
        return rc, json.loads(out)

    def codes(self, data):
        return {f["code"]: f for f in data["findings"]}


class StuckIntent(Base):
    def test_the_m1_intent_from_a_guarded_kernel_is_stuck(self):
        # The user's log: intent Guarded(0), xART guard list None.
        m = self.mac("m1", keybag="failed", touchid="failed")
        m.intent(Unfinished("guarded", 0))
        m.guard_list()
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertEqual(data["keybag"]["intent"], "Guarded(0)")
        self.assertIs(data["keybag"]["retry"], False)
        self.assertEqual(data["guard"]["level"], 0)
        self.assertIsNone(data["guard"]["listed"])
        stuck = self.codes(data)["keybag-intent-stuck"]
        self.assertEqual(stuck["level"], "error")
        self.assertIn("linux#1049", stuck["message"])
        self.assertIn("aurora-xart reset-touchid", stuck["action"])
        rc, out, _ = m.run("status")
        self.assertEqual(rc, 1)
        self.assertIn("never finished", out)
        self.assertIn("Guarded(0); the driver will not send it again", out)

    def test_the_same_intent_under_an_unchanged_list_is_sent_again(self):
        m = self.mac("m2pro", keybag="failed")
        m.intent(Unfinished("guarded", 2))
        m.guard_list(1, 2)
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertIs(data["keybag"]["retry"], True)
        self.assertIn("keybag-intent-retry", self.codes(data))

    def test_a_list_that_grew_keeps_it_stuck(self):
        m = self.mac("m2pro", keybag="failed")
        m.intent(Unfinished("guarded", 2))
        m.guard_list(1, 2, 3)
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("grew from 2 to 3", self.codes(data)["keybag-intent-stuck"]["message"])

    def test_an_unguarded_intent_is_never_sent_again(self):
        m = self.mac("m2pro", keybag="failed")
        m.intent(Unfinished("unguarded"))
        m.guard_list()
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("never listed", self.codes(data)["keybag-intent-stuck"]["message"])

    def test_a_revision_intent_when_driver_failed_is_stuck(self):
        m = self.mac("m1", keybag="failed", touchid="failed")
        m.intent(Unfinished("revision", 55497))
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertEqual(data["keybag"]["intent"], "Revision(55497)")
        self.assertIsNone(data["keybag"]["intent_error"])
        self.assertIsNone(data["keybag"]["problem"])
        self.assertIsNone(data["keybag"]["retry"])
        stuck = self.codes(data)["keybag-intent-stuck"]
        self.assertEqual(stuck["level"], "error")
        self.assertIn("xART revision 55497", stuck["message"])
        self.assertIn("linux#9035", stuck["message"])
        self.assertIn("aurora-xart reset-touchid", stuck["action"])
        rc, out, _ = m.run("status")
        self.assertEqual(rc, 1)
        self.assertIn("Revision(55497); the driver did not send it again", out)
        self.assertNotIn("mark no driver writes", out)

    def test_a_revision_intent_without_driver_explains_next_boot_check(self):
        m = self.mac("m1", driver=False)
        m.intent(Unfinished("revision", 55498))
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["keybag"]["intent"], "Revision(55498)")
        self.assertIsNone(data["keybag"]["retry"])
        finding = self.codes(data)["keybag-intent-revision"]
        self.assertEqual(finding["level"], "info")
        self.assertIn("55498", finding["message"])
        rc, out, _ = m.run("status")
        self.assertEqual(rc, 0)
        self.assertIn("Revision(55498); the driver sends it again if xART revision is unchanged",
                      out)

    def test_a_revision_intent_with_writes_disabled_will_not_retry(self):
        m = self.mac("m1", xart="disabled", keybag="failed", touchid="failed")
        m.intent(Unfinished("revision", 55498))
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIs(data["keybag"]["retry"], False)
        self.assertIn("read-only", self.codes(data)["keybag-intent-stuck"]["message"])

    def test_a_torn_intent_is_stuck(self):
        m = self.mac("m1", keybag="failed")
        m.intent(Unfinished("guarded", 0))
        data = bytearray(m.read("/var/lib/aurora-sep-keybag.bin"))
        data[0x28] ^= 1
        m.write("/var/lib/aurora-sep-keybag.bin", bytes(data))
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("damaged", self.codes(data)["keybag-intent-stuck"]["message"])


class Committed(Base):
    def test_a_committed_bag_is_fine(self):
        m = self.mac("m2pro")
        m.committed()
        m.touchid_state()
        m.guard_list(1)
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["verdict"], "ok")
        self.assertEqual(data["keybag"]["state"], "committed")
        self.assertEqual(data["keybag"]["provenance"], "host-generated")
        rc, out, _ = m.run("status")
        self.assertIn("Nothing wrong found.", out)

    def test_a_bag_that_does_not_load(self):
        m = self.mac("m2pro", keybag="failed", touchid="failed")
        m.committed()
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("keybag-does-not-load", self.codes(data))

    def test_a_damaged_bag(self):
        m = self.mac("m2pro", keybag="failed")
        m.committed()
        m.write("/var/lib/aurora-sep-keybag.bin", m.read("/var/lib/aurora-sep-keybag.bin")[:-3])
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("keybag-damaged", self.codes(data))

    def test_no_key_material_is_printed(self):
        m = self.mac("m2pro")
        m.committed()
        m.touchid_state()
        for argv in (["status"], ["status", "--json"], ["list"], ["list", "--json"]):
            _, out, _ = m.run(*argv)
            for secret in (SECRET.hex(), WRAPPED[:8].hex(), "old value"):
                self.assertNotIn(secret, out, argv)


class Refused(Base):
    def test_a_refused_create_is_retried_by_the_driver(self):
        m = self.mac("m3", keybag="missing")
        m.refused()
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["keybag"]["state"], "refused")
        self.assertEqual(data["keybag"]["driver_read"], "absent")
        self.assertIn("keybag-refused", self.codes(data))


class List(Base):
    def test_records_and_a_torn_entry(self):
        m = self.mac("m2pro")
        m.committed()
        m.touchid_state()
        good = __import__("aurora_xart.formats", fromlist=["x"]).encode_entry(4, b"\x02" * 16)
        torn = bytearray(good)
        torn[12] ^= 1
        m.guard_list(1, extra=bytes(torn) + good[:7])
        rc, out, _ = m.run("list", "--json")
        data = json.loads(out)
        lst = data["guard_list"]
        self.assertEqual((lst["entries"], lst["records"], lst["torn"], lst["tail_bytes"]),
                         (2, 1, 1, 7))
        self.assertEqual(lst["items"][0], {"index": 0, "kind": 4, "session": "01" * 16,
                                           "torn": False, "repeated": False})
        self.assertTrue(lst["items"][1]["torn"])
        codes = {f["code"] for f in data["findings"]}
        self.assertTrue({"guard-list-torn", "guard-list-tail"} <= codes)
        self.assertEqual(data["keybag"]["uuid"], "0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        self.assertEqual(sorted(data["fprint"]["dirs"]),
                         ["/var/lib/fprint/dj/apple-sep", "/var/lib/fprint/root/apple-sep"])
        self.assertEqual(data["previous"]["records"][0]["length"], len(b"old value"))
        rc, out, _ = m.run("list")
        self.assertIn("torn entry, ignored by the driver", out)
        self.assertIn("01" * 16, out)

    def test_a_linked_firmware_directory_lists_calibration_once(self):
        m = self.mac("m2pro")
        m.write("/usr/lib/firmware/apple/mesa_calibration.bin", b"C", 0o644)
        os.symlink("usr/lib", m.p("/lib"))
        _, out, _ = m.run("list", "--json")
        self.assertEqual(json.loads(out)["calibration"],
                         ["/usr/lib/firmware/apple/mesa_calibration.bin"])

    def test_an_armed_allowance(self):
        from aurora_xart import formats
        m = self.mac("m2pro")
        m.committed()
        m.write("/var/lib/aurora-sep-xart-allow-once.bin",
                formats.encode_entry(4, bytes(16), formats.ALLOW_MAGIC))
        _, out, _ = m.run("list")
        self.assertIn("the first existing kind-4 record", out)


class Configuration(Base):
    def test_an_old_read_only_file_is_obsolete_not_read_only(self):
        # install-aurora-sep.sh --read-only wrote this before linux#2591.
        m = self.mac("m2pro")
        m.committed()
        m.modprobe("options apple_sep xart_writes=0 provision_keybag=0\n")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["xart_writes"], {"disabled": False, "why": None})
        self.assertNotIn("xart_writes", data["params"])
        self.assertNotIn("provision_keybag", data["params"])
        self.assertEqual(data["obsolete_params"], [
            {"param": "xart_writes", "value": "0",
             "source": "/etc/modprobe.d/aurora-sep.conf:1"},
            {"param": "provision_keybag", "value": "0",
             "source": "/etc/modprobe.d/aurora-sep.conf:1"}])
        codes = self.codes(data)
        self.assertNotIn("xart-writes-disabled", codes)
        self.assertNotIn("not-provisioned", codes)
        obsolete = codes["obsolete-parameters"]
        self.assertEqual(obsolete["level"], "warn")
        self.assertIn("aurora-silicon/linux#2591", obsolete["message"])
        self.assertIn("always on", obsolete["message"])
        self.assertEqual(obsolete["action"], "Remove them from /etc/modprobe.d/aurora-sep.conf.")
        rc, out, _ = m.run("status")
        self.assertIn("/etc/modprobe.d/aurora-sep.conf:1: obsolete since linux#2591", out)
        self.assertNotIn("read-only", out)

    def test_obsolete_values_on_the_command_line(self):
        m = self.mac("m2pro")
        m.committed()
        m.write("/proc/cmdline", b"root=x apple_sep.xart_writes=1 apple-sep.provision_keybag=1\n")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual([(o["param"], o["source"]) for o in data["obsolete_params"]],
                         [("xart_writes", "kernel command line"),
                          ("provision_keybag", "kernel command line")])
        obsolete = self.codes(data)["obsolete-parameters"]
        # Values of 1 never turned anything off: a note, not a warning.
        self.assertEqual(obsolete["level"], "info")
        self.assertEqual(obsolete["action"], "Remove them from the kernel command line.")

    def test_obsolete_values_from_the_package_say_update_it(self):
        # aurora-sep before its writes-always-on release shipped this file.
        m = self.mac("m2pro")
        m.committed()
        m.write("/usr/lib/modprobe.d/aurora-sep.conf",
                b"options apple_sep xart_writes=1 provision_keybag=1\n")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        obsolete = self.codes(data)["obsolete-parameters"]
        self.assertEqual(obsolete["level"], "info")
        self.assertEqual(obsolete["action"],
                         "/usr/lib/modprobe.d/aurora-sep.conf comes from a package: "
                         "update aurora-sep, whose current release ships none.")

    def test_obsolete_advice_counts_per_file_and_keeps_usr_local(self):
        m = self.mac("m2pro")
        m.committed()
        m.write("/usr/local/lib/modprobe.d/x.conf", b"options apple_sep xart_writes=1\n")
        m.write("/usr/lib/modprobe.d/aurora-sep.conf",
                b"options apple_sep xart_writes=1 provision_keybag=1\n")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(self.codes(data)["obsolete-parameters"]["action"],
                         "Remove it from /usr/local/lib/modprobe.d/x.conf. "
                         "/usr/lib/modprobe.d/aurora-sep.conf comes from a package: "
                         "update aurora-sep, whose current release ships none.")

    def test_writes_disabled_by_the_driver(self):
        m = self.mac("m2pro", xart="disabled", keybag="missing", touchid="failed",
                     xart_guard="0", xart_guard_list="none")
        rc, data = self.status(m)
        self.assertEqual(data["xart_writes"],
                         {"disabled": True, "why": "diag/xart reads disabled"})
        self.assertEqual(data["obsolete_params"], [])
        codes = self.codes(data)
        self.assertEqual(codes["xart-writes-disabled"]["level"], "warn")
        self.assertIn("complete_attach", codes["xart-writes-disabled"]["message"])
        self.assertIn("not-provisioned", codes)
        self.assertNotIn("obsolete-parameters", codes)

    def test_an_old_kernels_policy_is_still_read(self):
        # A kernel before linux#2591 with a leftover xart_writes=0 reports it
        # in diag/policy (ABI 3); that is the driver's report, so it counts.
        m = self.mac("m2pro", abi="3", xart=None, keybag="missing", xart_guard=None,
                     policy="xart_writes=0 provision_keybag=0 xart_guard=0 trusted_keys=1")
        rc, data = self.status(m)
        self.assertEqual(data["xart_writes"]["why"], "diag/policy reads xart_writes=0")
        self.assertEqual(data["guard"]["level"], 0)
        codes = self.codes(data)
        self.assertIn("xart-writes-disabled", codes)
        self.assertIn("predates aurora-silicon/linux#2591", codes["keybag-none"]["message"])

    def test_a_current_kernels_policy(self):
        m = self.mac("m2pro", abi="3", keybag="missing",
                     policy="xart_writes=1 provision_keybag=1 xart_guard=1 trusted_keys=1")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertIs(data["xart_writes"]["disabled"], False)
        codes = self.codes(data)
        self.assertNotIn("xart-writes-disabled", codes)
        self.assertEqual(codes["keybag-none"]["message"],
                         "No identity keybag is stored yet: Touch ID is not set up.")

    def test_parameter_precedence(self):
        m = self.mac("m2pro")
        m.write("/usr/lib/modprobe.d/50-sep.conf", "options apple_sep xart_guard=2\n", 0o644)
        m.write("/etc/modprobe.d/50-sep.conf", "options apple_sep xart_guard=0\n", 0o644)
        m.write("/usr/lib/modprobe.d/60-sep.conf", "options apple-sep provision_keybag=0\n",
                0o644)
        _, data = self.status(m)
        # /etc hides the same name in /usr/lib; later files win.
        self.assertEqual(data["params"]["xart_guard"],
                         {"value": 0, "source": "/etc/modprobe.d/50-sep.conf:1"})
        self.assertEqual(list(data["params"]), ["xart_guard"])
        self.assertEqual(data["obsolete_params"],
                         [{"param": "provision_keybag", "value": "0",
                           "source": "/usr/lib/modprobe.d/60-sep.conf:1"}])
        m.write("/proc/cmdline", b"root=x apple_sep.xart_guard=1\n")
        _, data = self.status(m)
        self.assertEqual(data["params"]["xart_guard"],
                         {"value": 1, "source": "kernel command line"})

    def test_no_driver(self):
        m = self.mac("m2pro", driver=False)
        # An obsolete setting no longer turns the configured guard off.
        m.modprobe("options apple_sep xart_writes=0 provision_keybag=0\n")
        rc, data = self.status(m)
        self.assertIn("driver-not-running", self.codes(data))
        # Without the driver's report the level comes from the configuration.
        self.assertEqual(data["guard"], {"level": 1, "source": "configuration", "list": None,
                                         "refusals": None, "matching": None, "listed": 0})
        self.assertEqual(data["xart_writes"], {"disabled": None, "why": None})

    def test_guard_refusals_are_not_a_reset_case(self):
        m = self.mac("m2pro", xart_guard_refusals="2", matching="blocked")
        m.committed()
        rc, data = self.status(m)
        refused = self.codes(data)["guard-refused"]
        self.assertIn("does not help", refused["action"])

    def test_not_a_mac(self):
        m = self.mac("m2pro")
        m.write("/proc/device-tree/compatible", b"qemu,virt\0")
        rc, data = self.status(m)
        self.assertEqual(rc, 1)
        self.assertIn("not-apple-silicon", self.codes(data))

    def test_running_driver_profile_overrides_unknown_static_table(self):
        # A Mac whose SoC is not in platform.select() yet: the running
        # driver's diag/profile is authoritative, not "does not bind".
        m = self.mac("m6", profile="T9999/J999")
        m.write("/proc/device-tree/compatible", b"apple,j999\0apple,t9999\0apple,arm-platform\0")
        m.committed()
        m.guard_list(1)
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["verdict"], "ok")
        self.assertIsNone(data["platform"]["chip"])
        self.assertEqual(data["platform"]["profile"], "T9999/J999")
        self.assertIsNone(data["platform"]["guard_default"])
        self.assertNotIn("no-profile", self.codes(data))
        rc, out, _ = m.run("status")
        self.assertEqual(rc, 0)
        self.assertIn("T9999/J999, warm boot, reported by driver", out)
        self.assertNotIn("does not bind", out)
        self.assertIn("Nothing wrong found.", out)

    def test_unlisted_soc_without_driver_reports_no_profile(self):
        # The M1 Ultra: profile.rs `select` refuses it too.
        m = self.mac("m1", driver=False)
        m.write("/proc/device-tree/compatible", b"apple,j375d\0apple,t6002\0apple,arm-platform\0")
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["platform"]["chip"], "M1 Ultra")
        self.assertIsNone(data["platform"]["profile"])
        finding = self.codes(data)["no-profile"]
        self.assertIn("(M1 Ultra)", finding["message"])
        rc, out, _ = m.run("status")
        self.assertIn("none: the driver does not bind on this Mac", out)

    def test_every_named_chip_has_a_profile(self):
        # A chip added to CHIPS but forgotten in select() reads as "does not
        # bind". These two have no profile in profile.rs either.
        without = {soc for soc in platform.CHIPS if platform.select([f"apple,{soc}"]) is None}
        self.assertEqual(without, {"t6002", "t6032"})

    def test_m2_ultra_and_m6_with_the_driver(self):
        for board, profile in (("m2ultra", "T6020/J414s"), ("m6", "T8152/J804")):
            with self.subTest(board):
                m = self.mac(board)
                m.committed()
                m.guard_list(1)
                rc, data = self.status(m)
                self.assertEqual(rc, 0)
                self.assertEqual(data["verdict"], "ok")
                self.assertEqual(data["platform"]["guard_default"], 1)
                _, out, _ = m.run("status")
                self.assertIn(f"{profile}, warm boot, xART guard default 1", out)

    def test_m2_ultra_and_m6_without_the_driver(self):
        for board, chip, profile in (("m2ultra", "M2 Ultra", "T6020/J414s"),
                                     ("m6", "M6", "T8152/J804")):
            with self.subTest(board):
                m = self.mac(board, driver=False)
                _, data = self.status(m)
                self.assertEqual(data["platform"]["chip"], chip)
                self.assertEqual(data["platform"]["profile"], profile)
                self.assertEqual(data["guard"]["level"], 1)
                self.assertNotIn("no-profile", self.codes(data))
                self.assertIn("aurora-sep", self.codes(data)["driver-not-running"]["action"])
                _, out, _ = m.run("status")
                self.assertIn(f"{profile}, warm boot, xART guard default 1", out)
                self.assertNotIn("does not bind", out)

    def test_m5_and_soc_level_selection_match_profile_rs(self):
        m = self.mac("m5", driver=False)
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["platform"]["chip"], "M5")
        self.assertEqual(data["platform"]["profile"], "T8142/J813, J815")
        self.assertEqual(data["platform"]["guard_default"], 1)
        self.assertNotIn("no-profile", self.codes(data))
        # Boards on a supported SoC need no board-specific gate.
        m.write("/proc/device-tree/compatible", b"apple,j604\0apple,t8132\0apple,arm-platform\0")
        _, data = self.status(m)
        self.assertEqual(data["platform"]["profile"], "T8132/J713/J715")
        m.write("/proc/device-tree/compatible", b"apple,j714s\0apple,t6050\0apple,arm-platform\0")
        _, data = self.status(m)
        self.assertEqual(data["platform"]["chip"], "M5 Pro/Max")
        self.assertEqual(data["platform"]["profile"], "T6050/J714s, K116s, J716c")

    def test_known_profile_uses_live_boot_mode_when_name_matches(self):
        # Known SoC whose static profile name matches diag/profile, but the
        # running driver reports a different diag/boot mode.
        m = self.mac("m2pro", boot="cold")
        m.committed()
        m.guard_list(1)
        rc, data = self.status(m)
        self.assertEqual(rc, 0)
        self.assertEqual(data["platform"]["profile"], "T6020/J414s")
        self.assertEqual(data["platform"]["guard_default"], 1)
        rc, out, _ = m.run("status")
        self.assertEqual(rc, 0)
        self.assertIn("T6020/J414s, cold boot, xART guard default 1", out)


@unittest.skipIf(os.geteuid() == 0, "root reads everything")
class WithoutRoot(Base):
    def test_unreadable_files_say_root_is_needed(self):
        m = self.mac("m1", keybag="failed")
        m.intent(Unfinished("guarded", 0))
        os.chmod(m.p("/var/lib/aurora-sep-keybag.bin"), 0)
        self.addCleanup(os.chmod, m.p("/var/lib/aurora-sep-keybag.bin"), 0o600)
        rc, data = self.status(m)
        self.assertEqual(data["keybag"]["error"], "needs root")
        finding = self.codes(data)["needs-root"]
        self.assertIn("sudo aurora-xart status", finding["action"])


if __name__ == "__main__":
    unittest.main()
