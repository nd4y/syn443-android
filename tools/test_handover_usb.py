"""AC12 collector boundaries on fabricated Android snapshots, with no device I/O."""

import subprocess
import unittest
from unittest.mock import patch

from handover_usb import UsbReader


SERIAL = "FIXTUREUSB"
DEVICES = "List of devices attached\nFIXTUREUSB device product:mock transport_id:42"
PM = "pm list packages -U --user 0 io.syn443.android"
CONTROL = "content call --uri content://io.syn443.control --method "
CONNECTIVITY = "dumpsys connectivity"
MANAGEMENT = "dumpsys vpn_management"
RADIO = "getprop gsm.network.type"
WIFI = "NetworkAgentInfo{network{3} nc{[ Transports: WIFI Capabilities: INTERNET&NOT_VPN&VALIDATED ]}}"
CELL = "NetworkAgentInfo{network{4} nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_VPN ]}}"
ROUTES = "0.0.0.0/0 -> 0.0.0.0 tun7 mtu 1280"
VPN = ("NetworkAgentInfo{network{5} lp{{InterfaceName: tun7 Routes: [" + ROUTES + "]}} "
       "nc{[ Transports: VPN|WIFI Capabilities: INTERNET&VALIDATED OwnerUid: 10042 "
       "Uids: <{0-2000, 2004-99999}> UnderlyingNetworks: [3]]}}")
OWNER = ("VPNs:\n  0: io.syn443.android\n    Active package name: io.syn443.android\n"
         "    Uids: <{0-2000, 2004-99999}> OwnerUid: 10042")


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

    def test_active_physical_network(self):
        usb = UsbReader(SERIAL)
        self.assertTrue(usb.physical("WIFI"))
        for snapshot in (networks(5, WIFI, CELL, VPN), networks(3, WIFI, CELL)):
            self.answers[CONNECTIVITY] = snapshot
            self.assertTrue(usb.physical("WIFI"))
        for snapshot in (networks(4, WIFI, CELL), networks(5, VPN), networks(3, WIFI, WIFI),
                         networks(5, VPN.replace("[3]", "[3, 4]"), WIFI, CELL),
                         networks(3, WIFI.replace("nc{", "ni{WIFI DISCONNECTED} nc{")),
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

    def test_owner_user_uid_and_shell_range(self):
        usb = UsbReader(SERIAL)
        self.assertEqual(usb.owned(), ("tun7", ROUTES))
        self.answers[MANAGEMENT] = OWNER.replace("0-2000", "2000")
        self.assertEqual(usb.owned(), ("tun7", ROUTES))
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
                         "package:io.syn443.android uid:10043"):
            self.answers[PM] = packages
            self.assertIsNone(usb.owned())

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


if __name__ == "__main__":
    unittest.main()
