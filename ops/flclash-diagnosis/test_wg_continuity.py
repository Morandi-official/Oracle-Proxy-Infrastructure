"""Offline WireGuard continuity checks. No network or process is started."""
from copy import deepcopy
from types import SimpleNamespace
import subprocess
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import urlsplit

import wg_continuity as wg


EXIT = "192.0.2.10"
IDENTITY = "test-peer"


def trace(value=EXIT):
    return SimpleNamespace(returncode=0, stdout=f"ip={value}\n\n200")


def state(stamp):
    return {"profiles": [{"id": "foreign", "last_used_at": 1120},
                         {"id": IDENTITY, "last_used_at": stamp}]}


class ContinuityTest(unittest.TestCase):
    def setUp(self):
        self.profile = {
            "mode": "rule", "mixed-port": 7890, "tun": {"enable": False},
            "proxies": [{"name": "WG", "type": "wireguard", "server": EXIT,
                         "allowed-ips": ["0.0.0.0/0", "::/0"], "ipv6": "2001:db8::1"}],
            "proxy-groups": [{"name": "Proxy UDP", "proxies": ["WG"], "empty-fallback": "REJECT"}],
            "rules": [f"DOMAIN,{urlsplit(wg.BASE).hostname},DIRECT", "MATCH,Proxy UDP"],
        }
        self.core = self.enterContext(patch.object(wg, "running_core"))
        self.fetch = self.enterContext(patch.object(wg.subprocess, "run", return_value=trace()))
        self.logs = self.enterContext(patch("builtins.print"))
        self.clock = self.enterContext(patch.object(wg, "time"))
        self.elapsed = 0
        self.clock.monotonic.side_effect = lambda: self.elapsed
        self.clock.time.side_effect = lambda: 1000 + self.elapsed
        self.clock.sleep.side_effect = self.advance
        self.admin = Mock()
        self.admin.api.side_effect = [state(999), state(1000), state(1120)]

    def advance(self, duration):
        self.elapsed += duration

    def check(self):
        wg.check_continuity("core", self.profile, EXIT, self.admin, IDENTITY)

    def test_one_core_six_pairs_correct_hosts_no_proxy_bypass_and_no_identifiers(self):
        original = deepcopy(self.profile)
        self.fetch.side_effect = [trace(), trace(wg._ORACLE_V6)] * 6
        self.check()
        self.assertEqual(self.elapsed, 140)
        self.assertEqual(self.profile, original)
        self.assertEqual(self.admin.api.call_args_list, [call("/api/flclash")] * 3)
        self.core.assert_called_once_with("core", original)
        self.core.return_value.__exit__.assert_called_once()
        self.assertEqual(self.fetch.call_count, 12)
        for i, invocation in enumerate(self.fetch.call_args_list):
            command, = invocation.args
            self.assertEqual(command[:2], ["curl", "--disable"])
            self.assertNotIn("--insecure", command)
            self.assertEqual(command[command.index("--proxy") + 1], "http://127.0.0.1:7890")
            self.assertEqual(command[command.index("--noproxy") + 1], "")
            host = ("1.1.1.1", "www.cloudflare.com")[i % 2]
            self.assertEqual(command[-1], f"https://{host}/cdn-cgi/trace")
        self.logs.assert_called_with("WG_CONTINUITY_REKEY=PASS RETRIES=0", flush=True)
        for private in (EXIT, IDENTITY, wg._ORACLE_V6):
            self.assertNotIn(private, str(self.logs.call_args_list))

    def test_second_attempt_and_delayed_rekey_readback(self):
        self.fetch.side_effect = [subprocess.TimeoutExpired("curl", 12), trace(),
                                  SimpleNamespace(returncode=28)] + [trace()] * 11
        self.admin.api.side_effect = [state(None), state(1000), state(1000), state(1123)]
        self.check()
        self.assertEqual(self.elapsed, 145)
        self.logs.assert_called_with("WG_CONTINUITY_REKEY=PASS RETRIES=2", flush=True)

    def test_no_retry_of_wrong_duplicate_or_redirected_exit(self):
        for bad in (trace("192.0.2.77"), trace(wg._ORACLE_V6),
                    trace(EXIT + "\nip=" + EXIT), SimpleNamespace(returncode=0, stdout=f"ip={EXIT}\n302")):
            with self.subTest(bad=bad):
                self.fetch.reset_mock()
                self.fetch.return_value = bad
                with self.assertRaisesRegex(RuntimeError, "WRONG_EXIT_NUMERIC"):
                    wg._request("1.1.1.1", {EXIT}, "NUMERIC")
                self.fetch.assert_called_once()

    def test_ipv4_only_tunnel_rejects_ipv6_trace(self):
        self.profile["proxies"][0].pop("ipv6")
        self.fetch.side_effect = [trace(), trace(wg._ORACLE_V6)]
        with self.assertRaisesRegex(RuntimeError, "WRONG_EXIT_DNS"):
            self.check()

    def test_two_failures_do_not_pass_and_core_is_stopped(self):
        self.fetch.return_value = SimpleNamespace(returncode=28)
        with self.assertRaisesRegex(RuntimeError, "UNREACHABLE_NUMERIC"):
            self.check()
        self.assertEqual(self.fetch.call_count, 2)
        self.core.return_value.__exit__.assert_called_once()

    def test_stale_or_future_handshake_rejected(self):
        for stamp, reason in [(999, "NO_FRESH_HANDSHAKE"), (1100, "INVALID_HANDSHAKE")]:
            self.elapsed = 0
            self.admin.api.side_effect = [state(999), state(stamp)]
            with self.subTest(stamp=stamp), self.assertRaisesRegex(RuntimeError, reason):
                self.check()

    def test_another_peer_or_early_repeat_is_not_a_rekey(self):
        self.admin.api.side_effect = [state(998), state(1000)] + [state(1010)] * 7
        with self.assertRaisesRegex(RuntimeError, "REKEY_MISSING"):
            self.check()
        self.assertEqual(self.elapsed, 170)

    def test_unrelated_profile_or_unverified_route_does_not_start_core(self):
        self.admin.api.side_effect = [state(998)]
        with self.assertRaisesRegex(RuntimeError, "PEER_MISSING"):
            wg.check_continuity("core", self.profile, EXIT, self.admin, "missing")
        self.profile["rules"].insert(0, "MATCH,DIRECT")
        with self.assertRaisesRegex(RuntimeError, "INVALID_PROFILE"):
            self.check()
        self.core.assert_not_called()

    def test_admin_diagnostic_exception_is_anonymous(self):
        self.admin.api.side_effect = RuntimeError("sensitive " + IDENTITY)
        with self.assertRaisesRegex(RuntimeError, "^WG_CONTINUITY_CHECK_FAILED$"):
            self.check()


if __name__ == "__main__":
    unittest.main()
