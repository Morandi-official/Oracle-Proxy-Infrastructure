"""Offline checks for the v0.9.5 Windows TUN probes. No network or Wintun needed."""
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

import windows_tun as tun

EXIT = "192.0.2.10"
EXIT6 = "2603:c020:c015:8100::10"
BASE = ["Ethernet", "4", "0.0.0.0/0", "192.0.2.1"]
PROFILE = {
    "mixed-port": 7890, "mode": "rule", "ipv6": True, "tcp-concurrent": True,
    "tun": {"enable": False, "stack": "mixed", "strict-route": True,
            "auto-route": True, "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"], "route-exclude-address": ["192.0.2.0/24"]},
    "hosts": {"dns.example": ["192.0.2.5"]},
    "dns": {"enable": True, "nameserver": ["https://dns.example/dns-query"]},
    "proxies": [{"type": "hysteria2", "password": "private-test-value"},
                {"type": "wireguard", "ip-stack": {"mode": "mips", "congestion-controller": "bbr"}}],
    "proxy-groups": [{"name": "Proxy UDP", "type": "fallback"}], "rules": ["MATCH,Proxy UDP"],
}


class WindowsTunTests(unittest.TestCase):
    def test_both_profiles_are_independent_and_removed_before_next_start(self):
        original = deepcopy(PROFILE)
        paths, configs = [], []

        def start(command, **opts):
            self.assertEqual(opts["stdout"], subprocess.DEVNULL)
            self.assertEqual(opts["stderr"], subprocess.DEVNULL)
            self.assertNotIn("private-test-value", str(command))
            self.assertTrue(all(not p.exists() for p in paths))
            path = Path(command[-1])
            paths.append(path)
            configs.append(json.loads(path.read_text(encoding="utf-8")))
            return Mock(**{"poll.side_effect": [None, 0]})

        # Both processes reach the test section, then exit before cleanup.
        with (patch.object(tun, "selected_route", return_value=(BASE, None)),
              patch.object(tun, "mixed_open", return_value=False),
              patch.object(tun.subprocess, "Popen", side_effect=start),
              patch.object(tun, "wait_for_route", return_value=True) as wait,
              patch.object(tun, "check_https", return_value=True) as check,
              patch("builtins.print")):
            self.assertTrue(tun.probe_tun("core", PROFILE, EXIT))
        raw, app = configs
        self.assertEqual(PROFILE, original)
        self.assertEqual(raw["tun"], dict(PROFILE["tun"], enable=True, device=tun.DEVICE))
        self.assertEqual([c.args[1] for c in wait.call_args_list], [tun.DEVICE, tun.APP_DEVICE])
        self.assertNotEqual(paths[0].parent, paths[1].parent)
        self.assertFalse(any(p.exists() for p in paths))
        self.assertEqual(app["tun"], {
            "enable": True, "device": tun.APP_DEVICE, "stack": "mips", "dns-hijack": ["any:53"],
            "strict-route": True, "auto-route": True, "auto-detect-interface": True,
            "route-exclude-address": [
                "192.0.2.0/24", "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
                "fc00::/7", "fe80::/10", "ff00::/8",
            ],
        })
        self.assertFalse(app["profile"]["store-selected"])
        for key in ("mode", "ipv6", "tcp-concurrent", "dns", "hosts", "proxies", "proxy-groups", "rules"):
            self.assertEqual(app[key], PROFILE[key])
        self.assertEqual(check.call_count, 8)
        for label, item in enumerate(check.call_args_list):
            name, _, args, exits = item.args
            self.assertEqual(name.startswith("APP_MIPS_"), label >= 4)
            if "TRANSPARENT" in name:
                self.assertEqual(args, ["--noproxy", "*"])
            else:
                self.assertEqual(args, ["--proxy", "http://127.0.0.1:7890", "--noproxy", ""])
            self.assertEqual(exits, {EXIT, EXIT6} if name.endswith("_DNS") else {EXIT})

    def test_all_exit_checks_are_required_and_failure_logs_are_redacted(self):
        for status, body, ok in (
            (0, "ip=" + EXIT, True), (0, "ip=192.0.2.42", False),
            (0, "", False), (0, f"ip={EXIT}\nip=192.0.2.42", False), (28, "ip=" + EXIT, False),
        ):
            result = subprocess.CompletedProcess([], status, body + "\nprivate-test-value", "private-test-value")
            with (self.subTest(status=status, body=body),
                  patch.object(tun.subprocess, "run", return_value=result),
                  patch("sys.stdout", new_callable=StringIO) as output):
                self.assertEqual(tun.check_https("TEST", "https://test.invalid", [], {EXIT}), ok)
                self.assertNotIn("private-test-value", output.getvalue())
                self.assertNotIn("192.0.2.", output.getvalue())
        with (patch.object(tun.subprocess, "run", side_effect=subprocess.TimeoutExpired("private-test-value", 1)),
              patch("sys.stdout", new_callable=StringIO) as output):
            self.assertFalse(tun.check_https("TEST", "https://test.invalid", [], {EXIT}))
            self.assertEqual(output.getvalue(), "WINDOWS_TUN_TEST=TIMEOUT\n")

    def test_either_failed_scenario_fails_the_pair(self):
        for results in ((True, True), (False, True), (True, False)):
            with patch.object(tun, "run_scenario", side_effect=results) as run:
                self.assertEqual(tun.probe_tun("core", PROFILE, EXIT), all(results))
                self.assertEqual(run.call_count, 2)

    def test_selection_requires_current_device_and_open_port(self):
        app_route = [tun.APP_DEVICE, "6", "0.0.0.0/1", "0.0.0.0"]
        with (patch.object(tun.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, "|".join(route) + "\n")
                for route in ([tun.DEVICE, *BASE[1:]], app_route, app_route)
              ]), patch.object(tun, "mixed_open", side_effect=[False, True]) as port,
              patch.object(tun.time, "sleep") as delay):
            self.assertTrue(tun.wait_for_route(Mock(**{"poll.return_value": None}), tun.APP_DEVICE))
            self.assertEqual(port.call_count, 2)
            self.assertEqual(delay.call_count, 2)

    def test_stale_route_aborts_before_reusing_identity_and_removes_file(self):
        process = Mock(**{"poll.return_value": None})
        with (patch.object(tun, "selected_route", side_effect=[(BASE, None), ([tun.DEVICE, *BASE[1:]], None)]),
              patch.object(tun, "mixed_open", return_value=False),
              patch.object(tun.subprocess, "Popen", return_value=process) as start,
              patch.object(tun, "wait_for_route", return_value=False),
              patch.object(tun.time, "monotonic", side_effect=[0, 1, 20]),
              patch.object(tun.time, "sleep"), patch("builtins.print"),
              self.assertRaisesRegex(RuntimeError, "WINDOWS_TUN_NOT_RESTORED")):
            tun.probe_tun("core", PROFILE, EXIT)
        start.assert_called_once()
        self.assertFalse(Path(start.call_args.args[0][-1]).exists())
        process.terminate.assert_called_once()

    def test_ctrl_break_targets_child_then_waits_for_port_and_route(self):
        process = Mock()
        process.poll.side_effect = [None, 0]
        with (patch.object(tun, "os", Mock(name="windows")) as platform,
              patch.object(tun.signal, "CTRL_BREAK_EVENT", 1, create=True),
              patch.object(tun, "selected_route", side_effect=[(None, "NO_ROUTE"), (BASE, None), (BASE, None)]),
              patch.object(tun, "mixed_open", side_effect=[True, False]),
              patch.object(tun.time, "sleep") as delay):
            platform.name = "nt"
            tun.stop_tun(process, BASE)
        process.send_signal.assert_called_once_with(1)
        process.terminate.assert_not_called()
        self.assertEqual(delay.call_count, 2)

    def test_baseline_rechecks_route_and_port_after_transient_failures(self):
        with (patch.object(tun.subprocess, "run", side_effect=[
                  subprocess.TimeoutExpired("private-test-value", 8),
                  subprocess.CompletedProcess([], 0, "|".join(BASE)),
                  subprocess.CompletedProcess([], 0, "|".join(BASE)),
              ]) as query,
              patch.object(tun, "mixed_open", side_effect=[True, False]) as port,
              patch.object(tun.time, "sleep") as sleep,
              patch("sys.stdout", new_callable=StringIO) as output):
            self.assertEqual(tun.wait_for_baseline("APP_MIPS_"), BASE)
        self.assertEqual(query.call_count, 3)
        self.assertEqual(port.call_count, 2)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(output.getvalue().splitlines(), [
            "WINDOWS_TUN_APP_MIPS_BASELINE_RETRY=ROUTE_TIMEOUT",
            "WINDOWS_TUN_APP_MIPS_BASELINE_RETRY=MIXED_PORT_BUSY",
        ])

    def test_persistent_route_failure_is_bounded_and_redacted(self):
        for reason, result in (
            ("ROUTE_TIMEOUT", subprocess.TimeoutExpired("private-test-value", 8)),
            ("ROUTE_COMMAND", subprocess.CompletedProcess([], 1, "", "private-test-value")),
            ("NO_ROUTE", subprocess.CompletedProcess([], 2, "")),
            ("AMBIGUOUS_ROUTE", subprocess.CompletedProcess([], 3, "")),
            ("INVALID_ROUTE", subprocess.CompletedProcess([], 0, "private-test-value")),
            ("INVALID_ROUTE", subprocess.CompletedProcess([], 0, "private-test-value\n" + "|".join(BASE))),
            ("INVALID_ROUTE", subprocess.CompletedProcess([], 0, "Test|4|192.0.2.0/24|192.0.2.1")),
        ):
            with (self.subTest(reason=reason),
                  patch.object(tun.subprocess, "run", side_effect=[result] * 3) as query,
                  patch.object(tun.subprocess, "Popen") as start, patch.object(tun.time, "sleep") as delay,
                  patch("sys.stdout", new_callable=StringIO) as output,
                  self.assertRaisesRegex(RuntimeError, f"^WINDOWS_TUN_BASELINE_{reason}$")):
                tun.probe_tun("core", PROFILE, EXIT)
            self.assertEqual(query.call_count, 3)
            self.assertEqual(delay.call_count, 2)
            self.assertNotIn("private-test-value", output.getvalue())
            self.assertNotIn("192.0.2.", output.getvalue())
            start.assert_not_called()

    def test_busy_port_or_stale_baseline_prevents_start(self):
        for baseline, busy, reason in (
            (BASE, True, "MIXED_PORT_BUSY"),
            ([tun.APP_DEVICE, *BASE[1:]], False, "STALE_DEVICE"),
            ([tun.DEVICE.lower(), *BASE[1:]], False, "STALE_DEVICE"),
        ):
            with (patch.object(tun, "selected_route", return_value=(baseline, None)) as query,
                  patch.object(tun, "mixed_open", return_value=busy),
                  patch.object(tun.subprocess, "Popen") as start,
                  patch.object(tun.time, "sleep"), patch("builtins.print"),
                  self.assertRaisesRegex(RuntimeError, f"^WINDOWS_TUN_BASELINE_{reason}$")):
                tun.probe_tun("core", PROFILE, EXIT)
            self.assertEqual(query.call_count, 3 if busy else 1)
            start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
