"""AC12 collector boundaries on fabricated Android snapshots, with no device I/O."""

import subprocess
from threading import Barrier
import unittest
from unittest.mock import patch

from handover_usb import OwnedTun, UsbReader


SERIAL = "FIXTUREUSB"
MARKER = "1234567890abcdef"
TIMED = (MARKER + "|dns=0.000001|tcp=0.001001|tls=0.001999|ttfb=0.100000|total=0.100001|"
         "192.0.2.10/204/0/0")
DEVICES = "List of devices attached\nFIXTUREUSB device product:mock transport_id:42"
PM = "pm list packages -U --user 0 io.syn443.android"
CONTROL = "content call --uri content://io.syn443.control --method "
CONNECTIVITY = "dumpsys connectivity"
MANAGEMENT = "dumpsys vpn_management"
SNAPSHOT = (
    r"printf '__SYN443_PM__\n' && " + PM +
    r" && printf '\n__SYN443_VPN__\n' && " + MANAGEMENT +
    r" && printf '\n__SYN443_NET__\n' && " + CONNECTIVITY +
    r" && printf '\n__SYN443_END__'"
)
RADIO = "getprop gsm.network.type"
WIFI = ("NetworkAgentInfo{network{3} ni{WIFI CONNECTED} "
        "nc{[ Transports: WIFI Capabilities: INTERNET&NOT_VPN&VALIDATED ]}}")
CELL = ("NetworkAgentInfo{network{4} ni{MOBILE[LTE] CONNECTED extra: fixture} "
        "nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_VPN ]}}")
ROUTES = "0.0.0.0/0 -> 0.0.0.0 tun7 mtu 1280"
VPN = ("NetworkAgentInfo{network{5} handle{42} ni{VPN CONNECTED extra: VPN:fixture} "
       "lp{{InterfaceName: tun7 Routes: [" + ROUTES + "]}} "
       "nc{[ Transports: VPN|WIFI Capabilities: INTERNET&VALIDATED OwnerUid: 10042 "
       "Uids: <{0-2000, 2004-99999}> UnderlyingNetworks: [3]]}}")
OWNER = ("VPNs:\n  0: io.syn443.android\n    Active package name: io.syn443.android\n"
         "    Uids: <{0-2000, 2004-99999}> OwnerUid: 10042")


def snapshot(answers):
    return (f"__SYN443_PM__\n{answers[PM]}\n__SYN443_VPN__\n{answers[MANAGEMENT]}\n"
            f"__SYN443_NET__\n{answers[CONNECTIVITY]}\n__SYN443_END__")


def networks(default, *rows):
    return "Active default network: " + str(default) + "\nCurrent Networks:\n  " + "\n  ".join(rows)


class UsbTest(unittest.TestCase):
    def setUp(self):
        self.answers = {
            "-d get-serialno": SERIAL, "devices -l": DEVICES,
            PM: "package:io.syn443.android uid:10042",
            MANAGEMENT: OWNER, CONNECTIVITY: networks(3, WIFI, VPN), RADIO: "LTE,Unknown",
            CONTROL + "status": 'Result: Bundle[{ok=true, json={"phase":"Online"}}]',
            CONTROL + "auth-status": 'Result: Bundle[{json={"phase":"POLICY_CACHED"}, ok=true}]',
            "curl": "192.0.2.10/204/0/0",
        }
        self.curl = []
        mock = patch.object(subprocess, "run", side_effect=self.run_adb)
        self.addCleanup(mock.stop)
        self.adb = mock.start()

    def run_adb(self, argv, **options):
        self.assertEqual(argv[0], "adb")
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertTrue(options["capture_output"])
        self.assertTrue(0 < options["timeout"] <= 20)
        if argv[1] in ("-d", "devices"):
            name = " ".join(argv[1:])
        else:
            self.assertEqual(argv[1:4], ["-t", "42", "shell"])
            name = " ".join(argv[4:])
            if argv[4].startswith("uid="):
                self.assertEqual(len(argv), 5)
                self.assertTrue(argv[4].startswith('uid=$(id -u) && [ "$uid" = 2000 ] || exit 125; curl -q '))
                name = "curl"
                self.curl.append(argv[4])
        if name == SNAPSHOT:
            self.assertEqual(len(argv), 5)
            self.assertEqual(options["timeout"], 8)
            value = self.answers.get(SNAPSHOT, snapshot(self.answers))
        else:
            self.assertNotIn(name, (PM, MANAGEMENT))
            value = self.answers[name]  # Reject any other command, including writes.
        if isinstance(value, Exception):
            raise value
        code, body, error = value if isinstance(value, tuple) else (0, value.encode(), b"")
        return subprocess.CompletedProcess(argv, code, body, error)

    def test_explicit_unambiguous_usb_only(self):
        for serial in ("", None, "adb-wifi", "emulator-1", "host:42", "x y", "a" * 129):
            with self.assertRaisesRegex(ValueError, "^serial$"):
                UsbReader(serial)
        self.adb.assert_not_called()
        for rows in (DEVICES + "\n" + DEVICES, DEVICES.replace("42", "0"),
                     DEVICES + " transport_id:43", DEVICES.replace(" device ", " offline "),
                     DEVICES.replace(SERIAL, "OTHER"), DEVICES.replace("transport_id:", "")):
            self.answers["devices -l"] = rows
            with self.assertRaisesRegex(ValueError, "^usb$"):
                UsbReader(SERIAL)
        self.answers["devices -l"] = DEVICES
        self.answers["-d get-serialno"] = "OTHER"
        with self.assertRaisesRegex(ValueError, "^usb$"):
            UsbReader(SERIAL)

    def test_provider_boundaries(self):
        usb = UsbReader(SERIAL)
        self.assertEqual(usb.status(), {"phase": "Online"})
        self.assertEqual(usb.auth(), {"phase": "POLICY_CACHED"})
        for data in ("private-text", '{"a":1,"a":2}', '{"a":NaN}', '{"phase":}', "[]"):
            self.answers[CONTROL + "status"] = "Result: Bundle[{ok=true, json=" + data + "}]"
            with self.assertRaisesRegex(ValueError, "^provider$"):
                usb.status()
        for error in (OSError("private-text"), subprocess.TimeoutExpired("private-text", 8),
                      (1, b"", b"private-text"), (0, b"\xff", b""), (0, b"x" * 2_097_153, b"")):
            self.answers[CONTROL + "auth-status"] = error
            with self.assertRaisesRegex(ValueError, "^adb$"):
                usb.auth()

    def test_status_and_auth_overlap_and_keep_their_own_results(self):
        usb = UsbReader(SERIAL)
        self.adb.reset_mock()
        rendezvous = Barrier(2, timeout=5)
        methods = [CONTROL + "status", CONTROL + "auth-status"]

        def simultaneous(argv, **options):
            self.assertIn(" ".join(argv[4:]), methods)
            rendezvous.wait()
            return self.run_adb(argv, **options)

        self.adb.side_effect = simultaneous
        for generation in (3, 7):
            self.answers[methods[0]] = 'Result: Bundle[{ok=true, json={"generation":%d}}]' % generation
            self.answers[methods[1]] = 'Result: Bundle[{json={"generation":%d}, ok=true}]' % (generation + 1)
            self.assertEqual(usb.status_and_auth(), ({"generation": generation}, {"generation": generation + 1}))
        self.assertCountEqual([" ".join(item.args[0][4:]) for item in self.adb.call_args_list], methods * 2)

    def test_status_and_auth_reject_either_command_failure_without_fallback(self):
        usb = UsbReader(SERIAL)
        methods = [CONTROL + "status", CONTROL + "auth-status"]
        for method in methods:
            original = self.answers[method]
            for failure, reason in ((subprocess.TimeoutExpired("private-text", 8), "adb"),
                                    ((1, b"", b"private-text"), "adb"), ("private-text", "provider")):
                self.adb.reset_mock()
                self.answers[method] = failure
                with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                    usb.status_and_auth()
                self.assertCountEqual([" ".join(item.args[0][4:]) for item in self.adb.call_args_list], methods)
            self.answers[method] = original

    def test_active_physical_network(self):
        usb = UsbReader(SERIAL)
        self.assertTrue(usb.physical("WIFI"))
        for snapshot in (networks(5, WIFI, CELL, VPN), networks(3, WIFI, CELL)):
            self.answers[CONNECTIVITY] = snapshot
            self.assertTrue(usb.physical("WIFI"))
        for snapshot in (networks(4, WIFI, CELL), networks(5, VPN), networks(3, WIFI, WIFI),
                         networks(5, VPN.replace("[3]", "[3, 4]"), WIFI, CELL),
                         networks(3, WIFI.replace("CONNECTED", "DISCONNECTED")),
                         networks(3, WIFI.replace("&VALIDATED", "")),
                         networks(3, WIFI.replace("&NOT_VPN", "")),
                         networks(3, WIFI.replace("INTERNET", "TRUSTED")),
                         networks(5, VPN.replace("VPN|WIFI", "WIFI|VPN")), WIFI):
            self.answers[CONNECTIVITY] = snapshot
            self.assertFalse(usb.physical("WIFI"))
        with self.assertRaisesRegex(ValueError, "^transport$"):
            usb.physical("VPN")

    def test_cellular_follows_the_default_even_if_wifi_lingers(self):
        usb = UsbReader(SERIAL)
        for snapshot in (networks(4, CELL), networks(4, WIFI, CELL),
                         networks(5, WIFI, CELL, VPN.replace("[3]", "[4]"))):
            self.answers[CONNECTIVITY] = snapshot
            for radio in ("LTE", "LTE+,Unknown", ",LTE"):
                self.answers[RADIO] = radio
                self.assertTrue(usb.physical("CELLULAR"))
        for radio in ("LTE,NR", "Unknown", "", "NR", "LTE_CA"):
            self.answers[RADIO] = radio
            self.assertFalse(usb.physical("CELLULAR"))
        self.answers[RADIO] = "LTE"
        for snapshot in (networks(3, WIFI, CELL), networks(5, WIFI, CELL, VPN),
                         networks(4, CELL.replace("INTERNET", "MMS")),
                         networks(4, CELL.replace("NOT_VPN", "VALIDATED")), networks(3, CELL)):
            self.answers[CONNECTIVITY] = snapshot
            self.assertFalse(usb.physical("CELLULAR"))

    def test_usable_default_starts_clock_but_does_not_prove_vpn_underlay(self):
        usb = UsbReader(SERIAL)
        mobile = VPN.replace("[3]", "[4]").replace("VPN|WIFI", "CELLULAR|VPN")
        for default in (4, 5):
            self.answers[CONNECTIVITY] = networks(default, WIFI, CELL, mobile)
            self.assertTrue(usb.physical("CELLULAR"))
            self.assertEqual(usb.owned().identity, (5, 10042, "tun7", 4, "CELLULAR"))
        for stale in (VPN, mobile.replace("[4]", "[3]"), mobile.replace("CELLULAR|VPN", "VPN|WIFI"),
                      mobile.replace("[4]", "Null"), mobile.replace("[4]", "[4, 3]"),
                      mobile.replace("[4]", "[4] UnderlyingNetworks: [3]"), mobile.replace("[4]", "[8]")):
            self.answers[CONNECTIVITY] = networks(4, WIFI, CELL, stale)
            self.assertTrue(usb.physical("CELLULAR"))
            self.assertIsNone(usb.owned())
        self.answers[CONNECTIVITY] = networks(3, WIFI, CELL, mobile)
        self.assertTrue(usb.physical("WIFI"))
        self.assertIsNone(usb.owned())

    def test_owned_for_requires_one_fresh_frame_with_usable_wifi_and_shell_owner(self):
        usb = UsbReader(SERIAL)
        self.adb.reset_mock()
        valid = snapshot(self.answers)
        self.assertEqual(usb.owned_for("WIFI"), OwnedTun(5, 10042, "tun7", ROUTES, 3, "WIFI"))
        # A separate connectivity read would still show a validated default.
        self.answers[SNAPSHOT] = valid.replace(WIFI, WIFI.replace("&VALIDATED", ""))
        self.assertIsNone(usb.owned_for("WIFI"))
        self.answers[SNAPSHOT] = valid.replace("network{5}", "network{6}")
        self.assertEqual(usb.owned_for("WIFI").net_id, 6)
        command = ["adb", "-t", "42", "shell", SNAPSHOT]
        self.assertEqual([item.args[0] for item in self.adb.call_args_list], [command] * 3)
        for invalid in (valid.replace("uid:10042", "uid:10043"),
                        valid.replace(OWNER, OWNER.replace("0-2000", "0-1999")),
                        valid.replace(VPN, VPN.replace("10042", "10043")),
                        valid.replace("UnderlyingNetworks: [3]", "UnderlyingNetworks: [3, 4]")):
            self.answers[SNAPSHOT] = invalid
            self.assertIsNone(usb.owned_for("WIFI"))
        self.answers[SNAPSHOT] = valid[:-1]
        with self.assertRaisesRegex(ValueError, "^adb$"):
            usb.owned_for("WIFI")
        for transport in ("VPN", "LTE", "", None):
            with self.assertRaisesRegex(ValueError, "^transport$"):
                usb.owned_for(transport)

    def test_owned_for_cellular_rechecks_radio_and_matching_default_underlay(self):
        usb = UsbReader(SERIAL)
        self.assertIsNone(usb.owned_for("CELLULAR"))
        mobile = VPN.replace("[3]", "[4]").replace("VPN|WIFI", "CELLULAR|VPN")
        self.answers[CONNECTIVITY] = networks(5, WIFI, CELL, mobile)
        self.assertIsNone(usb.owned_for("WIFI"))
        self.adb.reset_mock()
        for radio in ("LTE,Unknown", "LTE+,LTE"):
            self.answers[RADIO] = radio
            self.assertEqual(usb.owned_for("CELLULAR"), OwnedTun(5, 10042, "tun7", ROUTES, 4, "CELLULAR"))
        self.assertEqual([item.args[0][4:] for item in self.adb.call_args_list],
                         [["getprop", "gsm.network.type"], [SNAPSHOT]] * 2)
        for radio in ("LTE,NR", "UNKNOWN", "", "NR", "LTE_CA"):
            self.answers[RADIO] = radio
            self.assertIsNone(usb.owned_for("CELLULAR"))
        self.answers[RADIO] = "LTE"
        for invalid in (networks(4, WIFI, CELL, VPN), networks(3, WIFI, CELL, mobile),
                        networks(4, WIFI, CELL.replace("INTERNET", "MMS"), mobile),
                        networks(4, WIFI, CELL.replace("NOT_VPN", "VALIDATED"), mobile)):
            self.answers[CONNECTIVITY] = invalid
            self.assertIsNone(usb.owned_for("CELLULAR"))
        self.assertEqual(self.curl, [])

    def test_one_checked_shell_per_fresh_owner_snapshot(self):
        usb = UsbReader(SERIAL)
        self.adb.reset_mock()
        self.assertEqual(usb.owned().net_id, 5)
        usb.probe()
        self.answers[CONNECTIVITY] = networks(3, WIFI, VPN.replace("network{5}", "network{6}"))
        self.answers[SNAPSHOT] = snapshot(self.answers).replace("\n", "\r\n")
        self.assertEqual(usb.owned().net_id, 6)
        command = ["adb", "-t", "42", "shell", SNAPSHOT]
        self.assertEqual([item.args[0] for item in self.adb.call_args_list],
                         [command, ["adb", "-t", "42", "shell", self.curl[0]], command])

    def test_owner_rejects_missing_duplicate_reordered_or_contaminated_frames(self):
        usb = UsbReader(SERIAL)
        valid = snapshot(self.answers)
        bad = ["private-text\n" + valid, valid + "\nprivate-text", valid + valid,
               valid[:-1], valid.replace(OWNER, ""), valid.replace(self.answers[PM], ""),
               valid.replace(self.answers[CONNECTIVITY], ""), valid.replace("VPN__", "VPN__ "),
               valid.replace("VPN__", "ALT__").replace("NET__", "VPN__").replace("ALT__", "NET__"),
               valid.replace(OWNER, OWNER + "\nprivate-text__SYN443_NET__"),
               valid.replace(OWNER, OWNER + "\0private-text")]
        for mark in ("__SYN443_PM__", "__SYN443_VPN__", "__SYN443_NET__", "__SYN443_END__"):
            bad.extend([valid.replace(mark, ""), valid.replace(mark, mark + "\n" + mark)])
        for reply in bad:
            self.answers[SNAPSHOT] = reply
            with self.assertRaisesRegex(ValueError, "^adb$"):
                usb.owned()

    def test_owner_command_and_transport_fail_closed_without_private_data(self):
        usb = UsbReader(SERIAL)
        valid = snapshot(self.answers)
        for error in ((1, valid.encode(), b""), (0, valid.encode(), b"private-text"),
                      subprocess.TimeoutExpired("private-text", 8), (0, b"\xff", b""),
                      (0, b"x" * 2_097_153, b""), OSError("private-text")):
            self.answers[SNAPSHOT] = error
            with self.assertRaisesRegex(ValueError, "^adb$"):
                usb.owned()
        for message in ("*** SERVICE 'connectivity' DUMP TIMEOUT (10000ms) EXPIRED! ***",
                        "Can't find service: private-text", "Permission Denial: private-text",
                        "Exception occurred while dumping private-text", "Error dumping service private-text"):
            self.answers[SNAPSHOT] = valid.replace(OWNER, OWNER + "\n" + message)
            with self.assertRaisesRegex(ValueError, "^adb$"):
                usb.owned()
        self.assertEqual(self.curl, [])

    def test_owner_user_uid_and_shell_range(self):
        usb = UsbReader(SERIAL)
        expected = OwnedTun(5, 10042, "tun7", ROUTES, 3, "WIFI")
        self.assertEqual(usb.owned(), expected)
        self.answers[MANAGEMENT] = OWNER.replace("0-2000", "2000")
        self.assertEqual(usb.owned(), expected)
        for management in (OWNER + "\n" + OWNER, OWNER.replace("0:", "1:"),
                           OWNER.replace("10042", "10043"), OWNER.replace("0-2000", "0-1999"),
                           OWNER.replace("0-2000", "2001-2000"), OWNER.replace("2004-99999", "bad"),
                           OWNER.replace("name: io.syn443.android", "name: other")):
            self.answers[MANAGEMENT] = management
            self.assertIsNone(usb.owned())
        self.answers[MANAGEMENT] = OWNER
        for snapshot in (networks(3, WIFI), networks(3, WIFI, VPN, VPN.replace("10042", "10043")),
                         networks(3, VPN, VPN.replace("VPN|WIFI", "VPN?")),
                         networks(3, VPN + " Transports: WIFI Capabilities: INTERNET"),
                         networks(3, VPN.replace("10042", "10043")), networks(3, VPN.replace("tun7", "wlan0")),
                         networks(3, VPN.replace("0-2000", "0-1999")), networks(3, VPN.replace(ROUTES, ""))):
            self.answers[CONNECTIVITY] = snapshot
            self.assertIsNone(usb.owned())
        self.answers[CONNECTIVITY] = networks(3, WIFI, VPN)
        for packages in ("package:io.syn443.android.test uid:10042", self.answers[PM] + "\n" + self.answers[PM],
                         self.answers[PM] + "\npackage:io.syn443.android uid:invalid",
                         self.answers[PM] + "\npackage:io.syn443.android uid:42",
                         "package:io.syn443.android uid:10043"):
            self.answers[PM] = packages
            self.assertIsNone(usb.owned())

    def test_connected_state_required_for_owner_default_and_underlay(self):
        usb = UsbReader(SERIAL)
        for state in ("DISCONNECTED", "DISCONNECTING", "CONNECTING", "SUSPENDED", "BLOCKED",
                      "UNKNOWN", "CONNECTED/DISCONNECTING", "DISCONNECTED extra: CONNECTED", ""):
            with self.subTest(state=state):
                vpn = VPN.replace("CONNECTED", state)
                self.answers[CONNECTIVITY] = networks(5, WIFI, vpn)
                self.assertIsNone(usb.owned())
                self.assertFalse(usb.physical("WIFI"))
                self.answers[CONNECTIVITY] = networks(3, WIFI, vpn)
                self.assertIsNone(usb.owned())
                self.answers[CONNECTIVITY] = networks(5, WIFI.replace("CONNECTED", state), VPN)
                self.assertFalse(usb.physical("WIFI"))
                self.answers[CONNECTIVITY] = networks(4, CELL.replace("CONNECTED", state))
                self.assertFalse(usb.physical("CELLULAR"))

    def test_unambiguous_network_info_and_android_subtypes(self):
        usb = UsbReader(SERIAL)
        for info in ("", "ni{WIFI CONNECTED}", "ni{VPN CONNECTED} ni{VPN CONNECTED}",
                     "ni{VPN} CONNECTED", "ni{VPN CONNECTEDNESS}", "ni{VPN CONNECTED"):
            self.answers[CONNECTIVITY] = networks(5, WIFI, VPN.replace("ni{VPN CONNECTED extra: VPN:fixture}", info))
            self.assertIsNone(usb.owned())
            self.assertFalse(usb.physical("WIFI"))
        late_info = VPN.replace("ni{VPN CONNECTED extra: VPN:fixture}", "") + " ni{VPN CONNECTED}"
        self.answers[CONNECTIVITY] = networks(5, WIFI, late_info)
        self.assertIsNone(usb.owned())
        self.assertFalse(usb.physical("WIFI"))
        for info in ("ni{VPN CONNECTED}", "ni{VPN[] CONNECTED/CONNECTED extra: }"):
            self.answers[CONNECTIVITY] = networks(5, WIFI, VPN.replace("ni{VPN CONNECTED extra: VPN:fixture}", info))
            self.assertEqual(usb.owned().identity, (5, 10042, "tun7", 3, "WIFI"))
            self.assertTrue(usb.physical("WIFI"))
        for kind in ("MOBILE", "MOBILE[LTE+]", "CELLULAR"):
            self.answers[CONNECTIVITY] = networks(4, CELL.replace("MOBILE[LTE]", kind))
            self.assertTrue(usb.physical("CELLULAR"))
        self.answers[CONNECTIVITY] = networks(4, CELL.replace("MOBILE[LTE]", "WIFI"))
        self.assertFalse(usb.physical("CELLULAR"))

    def test_reused_tun_name_does_not_hide_new_vpn_or_application(self):
        usb = UsbReader(SERIAL)
        first = usb.owned()
        self.assertEqual(first.identity, (5, 10042, "tun7", 3, "WIFI"))
        self.assertEqual(first.tun, ("tun7", ROUTES))
        self.answers[CONNECTIVITY] = networks(3, WIFI, VPN.replace("network{5}", "network{6}"))
        replacement = usb.owned()
        self.assertEqual(replacement.tun, first.tun)
        self.assertEqual(replacement.identity, (6, 10042, "tun7", 3, "WIFI"))
        self.answers[PM] = "package:io.syn443.android uid:10043"
        self.answers[MANAGEMENT] = OWNER.replace("10042", "10043")
        self.answers[CONNECTIVITY] = networks(3, WIFI, VPN.replace("10042", "10043"))
        reinstalled = usb.owned()
        self.assertEqual(reinstalled.tun, first.tun)
        self.assertEqual(reinstalled.identity, (5, 10043, "tun7", 3, "WIFI"))

    def test_net_id_must_be_canonical_positive_and_unique(self):
        usb = UsbReader(SERIAL)
        for net_id in ("", "0", "05", "-1", "3", "65536", "invalid"):
            self.answers[CONNECTIVITY] = networks(3, WIFI, VPN.replace("network{5}", "network{" + net_id + "}"))
            self.assertIsNone(usb.owned())
            self.assertFalse(usb.physical("WIFI"))
        for net_id in (1, 65535):
            self.answers[CONNECTIVITY] = networks(net_id, WIFI, VPN.replace("network{5}", f"network{{{net_id}}}"))
            self.assertEqual(usb.owned().net_id, net_id)
            self.assertTrue(usb.physical("WIFI"))

    def test_probe_single_fixed_tls_request_and_preserved_failures(self):
        usb = UsbReader(SERIAL)
        self.assertEqual(usb.probe(), dict(remote_ip="192.0.2.10", http_status=204, tls_verify=0, curl_exit=0))
        self.assertEqual(self.curl, [
            'uid=$(id -u) && [ "$uid" = 2000 ] || exit 125; '
            "curl -q -4 --silent --noproxy '*' --proto =https --max-redirs 0 "
            "--connect-timeout 5 --max-time 9 --output /dev/null "
            "--write-out '%{remote_ip}/%{http_code}/%{ssl_verify_result}' "
            'https://www.gstatic.com/generate_204; printf "/%s" "$?"'])
        self.answers["curl"] = "192.0.2.10/302/0/0"
        self.assertEqual(usb.probe()["http_status"], 302)
        self.answers["curl"] = (0, b"192.0.2.10/000/20/60", b"private-text")
        self.assertEqual(usb.probe(), dict(remote_ip="192.0.2.10", http_status=0, tls_verify=20, curl_exit=60))
        self.answers["curl"] = (0, b"/28", b"private-text")
        self.assertEqual(usb.probe(), dict(remote_ip="", http_status=0, tls_verify=-1, curl_exit=28))
        for data in ("private-text", "999.0.0.1/204/0/0", "/204/0/0", "192.0.2.10/204/0/0\nextra",
                     "192.0.2.10/204/0", "192.0.2.10/204/0/256"):
            self.answers["curl"] = data
            with self.assertRaisesRegex(ValueError, "^probe$"):
                usb.probe()

    def test_probe_uid_gate_and_transport_errors_do_not_become_curl_results(self):
        usb = UsbReader(SERIAL)
        for exit_code, reason in ((125, "probe_uid"), (1, "adb"), (255, "adb")):
            self.answers["curl"] = (exit_code, b"192.0.2.10/204/0/0", b"private-text")
            with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                usb.probe()
        self.answers["curl"] = subprocess.TimeoutExpired("private-text", 15)
        with self.assertRaisesRegex(ValueError, "^adb$"):
            usb.probe()

    @patch("handover_usb.secrets.token_hex", return_value=MARKER)
    def test_timed_probe_uses_one_checked_request_and_rounds_cumulative_milestones(self, marker):
        usb = UsbReader(SERIAL)
        self.answers["curl"] = TIMED
        self.adb.reset_mock()
        outcome, times = usb.probe_timed()
        self.adb.assert_called_once()
        marker.assert_called_once_with(8)
        self.assertEqual(self.adb.call_args.kwargs["timeout"], 15)
        self.assertEqual(self.curl, [
            'uid=$(id -u) && [ "$uid" = 2000 ] || exit 125; '
            "curl -q -4 --silent --noproxy '*' --proto =https --max-redirs 0 "
            "--connect-timeout 5 --max-time 9 --output /dev/null "
            "--write-out '" + MARKER + "|dns=%{time_namelookup}|tcp=%{time_connect}|tls=%{time_appconnect}|"
            "ttfb=%{time_starttransfer}|total=%{time_total}|%{remote_ip}/%{http_code}/%{ssl_verify_result}' "
            'https://www.gstatic.com/generate_204; printf "/%s" "$?"'])
        self.assertEqual(outcome, dict(remote_ip="192.0.2.10", http_status=204, tls_verify=0, curl_exit=0))
        self.assertEqual(times, dict(dnsMs=1, tcpMs=2, tlsMs=2, ttfbMs=100, totalMs=101))
        self.assertTrue(all(type(value) is int for value in times.values()))
        self.answers["curl"] = TIMED.replace("0.100001", "10.000000").replace("/204/", "/302/")
        redirect, times = usb.probe_timed()
        self.assertEqual(redirect["http_status"], 302)
        self.assertEqual(times["totalMs"], 10_000)

    @patch("handover_usb.secrets.token_hex", return_value=MARKER)
    def test_timed_probe_preserves_failures_and_omits_unreached_stages(self, _):
        usb = UsbReader(SERIAL)
        for exit_code, verified, progress in ((6, 0, 0), (7, 0, 1), (35, 0, 2), (60, 20, 2), (28, 0, 3)):
            with self.subTest(exit_code=exit_code):
                address = "192.0.2.10" if progress >= 2 else ""
                values = ["0.001000", "0.002000", "0.003000"][:progress] + ["0.000000"] * (4 - progress)
                frame = MARKER + "|" + "|".join(k + "=" + v for k, v in zip(("dns", "tcp", "tls", "ttfb"), values))
                reply = frame + f"|total=5.000001|{address}/000/{verified}/{exit_code}"
                self.answers["curl"] = (0, reply.encode(), b"private-text")
                outcome, times = usb.probe_timed()
                self.assertEqual(outcome, dict(remote_ip=address, http_status=0, tls_verify=verified, curl_exit=exit_code))
                self.assertEqual(times, dict(dnsMs=1 if progress else None, tcpMs=2 if progress >= 2 else None,
                                             tlsMs=3 if progress >= 3 else None, ttfbMs=None, totalMs=5001))
        self.assertEqual(len(self.curl), 5)

    @patch("handover_usb.secrets.token_hex", return_value=MARKER)
    def test_timed_probe_rejects_contaminated_or_nonmonotone_frames(self, _):
        usb = UsbReader(SERIAL)
        bad = [TIMED + "\n", " " + TIMED, TIMED * 2, TIMED + " " * 300, TIMED.replace("|", "\0", 1),
               TIMED.replace("dns=", "tcp="), TIMED.replace("tcp=", "dns=0.000001|tcp="),
               TIMED.replace("tls=0.001999|", ""), TIMED.replace("0.001999", "0.001000"),
               TIMED.replace("0.100001", "0.099999"), TIMED.replace("0.100001", "10.000001"),
               TIMED.replace("0.001001", "0.000000").replace("/204/0/0", "/000/0/28"),
               TIMED.replace("0.100000", "0.000000"), TIMED.replace("192.0.2.10", "999.0.0.1"),
               TIMED.replace("/204/0/0", "/000/0/0"), TIMED.replace("/204/0/0", "/000/0/256"),
               TIMED.replace("/204/0/0", "/204/0/00"), TIMED.replace("/204/0/0", "/000/invalid/35"),
               TIMED.replace("192.0.2.10/204/0/0", "/28"), TIMED + "|private-text"]
        for token in ("", "0", "1.00", "-0.000001", "+0.000001", "00.000001", "0.0000001",
                      "1e-6", "0,000001", "NaN", "inf", "%{time_namelookup}", "private-text"):
            bad.append(TIMED.replace("0.000001", token))
        for i, frame in enumerate(bad):
            with self.subTest(index=i):
                self.answers["curl"] = frame
                with self.assertRaisesRegex(ValueError, "^probe$"):
                    usb.probe_timed()

    def test_timed_probe_rejects_substitution_uid_and_transport_errors(self):
        usb = UsbReader(SERIAL)
        self.answers["curl"] = TIMED
        with patch("handover_usb.secrets.token_hex", side_effect=[MARKER, "a" * 16]):
            usb.probe_timed()
            with self.assertRaisesRegex(ValueError, "^probe$"):
                usb.probe_timed()
        for exit_code, reason in ((125, "probe_uid"), (1, "adb"), (255, "adb")):
            self.answers["curl"] = (exit_code, TIMED.encode(), b"private-text")
            with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                usb.probe_timed()
        self.answers["curl"] = subprocess.TimeoutExpired("private-text", 15)
        with self.assertRaisesRegex(ValueError, "^adb$"):
            usb.probe_timed()
        self.assertEqual(len(self.curl), 6)


if __name__ == "__main__":
    unittest.main()
