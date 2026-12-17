"""Offline checks for the single-link v0.9.5 throughput diagnostic."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import urlsplit

import issued_095 as probe

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/admin-oracle"))
from console.flclash_hysteria2 import with_relay_fallback


EXIT = "192.0.2.10"
PROFILE = "00000000-0000-4000-8000-000000000001"
LINK = f"{probe.BASE}/api/flclash/import/{PROFILE}/{'a' * 43}/profile.yaml"
AUTO = LINK + "?transport=auto"


def fixture():
    host = urlsplit(probe.BASE).hostname
    return with_relay_fallback({
        "mixed-port": 7890, "bind-address": "127.0.0.1", "allow-lan": False,
        "mode": "rule", "dns": {}, "tun": {"enable": True}, "tcp-concurrent": True,
        "hosts": {host: EXIT}, "rules": [f"DOMAIN,{host},DIRECT", "MATCH,Proxy UDP"],
        "proxies": [{"name": "Proxy UDP", "type": "wireguard", "server": EXIT, "port": 51820, "remote-dns-resolve": True,
                     "ip-stack": {"mode": "mips", "congestion-controller": "bbr"}}],
    }, server=EXIT, port=8443, sni="oracle-flclash-relay.invalid", password="fixture", fingerprint="a" * 64)


class Issued095Test(unittest.TestCase):
    def test_one_auto_link_both_platforms_check_exit_without_churn_on_partial_transfer(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO}]
        with (patch.dict(os.environ, TRIAL="issued"), patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=[fixture(), fixture()]) as download,
              patch.object(probe, "public_address", return_value="192.0.2.2"),
              patch.object(probe, "running_core") as core, patch.object(probe.time, "sleep"),
              patch.object(probe, "verify_exit", side_effect=["192.0.2.3", EXIT]) as verify,
              patch.object(probe, "wave", side_effect=["12", "34", "56", "INCOMPLETE"]) as wave,
              patch("builtins.print"), self.assertRaisesRegex(RuntimeError, "PARTIAL_TRANSFERS")):
            probe.measure(admin, PROFILE, EXIT, 51820)
        self.assertEqual(admin.api.call_args_list, [
            call("/api/flclash/" + PROFILE, {"action": "auto-link"}),
        ])
        self.assertEqual(download.call_args_list, [
            call(LINK, PROFILE, options={"transport": "auto"},
                 user_agent=f"FlClash/v0.9.5 clash-verge Platform/{platform}")
            for platform in ("windows", "android")
        ])
        self.assertEqual(core.call_count, 1)
        self.assertIs(core.call_args.args[1]["tun"]["enable"], False)
        self.assertEqual(verify.call_args_list, [
            call("192.0.2.2", probe.DIRECT), call("192.0.2.2", probe.PROXY, EXIT),
        ])
        self.assertEqual(wave.call_count, 4)

    def test_live_acceptance_checks_both_transports_windows_tun_and_secondary_dns(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO},
                                 {"profiles": [{"id": PROFILE, "last_used_at": int(probe.time.time())}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="1"),
              patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=[fixture(), fixture()]),
              patch.object(probe, "probe", return_value=True) as check,
              patch.object(probe, "probe_tun", return_value=True) as tun, patch("builtins.print")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        self.assertEqual([c.kwargs["scenario"] for c in check.call_args_list],
                         ["AUTO_BOTH", "HY2_ONLY", "WG_ONLY", "DOH_SECONDARY"])
        self.assertEqual(len(tun.call_args.args[1]["proxies"]), 2)
        self.assertEqual(admin.api.call_args, call("/api/flclash"))

    def test_failure_still_checks_other_paths_and_rejects_old_handshake(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO}] + 8 * [{"profiles": [{"id": PROFILE, "last_used_at": 1}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="0"),
              patch.object(sys, "argv", ["probe", "core"]), patch.object(probe.time, "sleep"),
              patch.object(probe, "download_profile", side_effect=[fixture(), fixture()]),
              patch.object(probe, "probe", side_effect=[False, False, True, True]) as check,
              patch("builtins.print"), self.assertRaisesRegex(RuntimeError, "AUTO_BOTH_HY2_ONLY_STALE_HANDSHAKE")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        self.assertEqual([c.kwargs["scenario"] for c in check.call_args_list],
                         ["AUTO_BOTH", "HY2_ONLY", "WG_ONLY", "DOH_SECONDARY"])

    def test_comparison_isolates_transports_locally(self):
        with (patch.dict(os.environ, TRIAL="compare"),
              patch.object(probe, "download_profile", side_effect=[fixture(), fixture()])):
            trials = dict(probe.profiles(AUTO, PROFILE, EXIT, 51820))
        self.assertEqual(list(trials), ["AUTO_BOTH", "HY2_ONLY", "WG_ONLY"])
        self.assertEqual(trials["AUTO_BOTH"]["proxy-groups"], fixture()["proxy-groups"])
        for index, label in enumerate(("HY2_ONLY", "WG_ONLY")):
            node = fixture()["proxies"][index]
            self.assertEqual(trials[label]["proxies"], [node])
            group, = trials[label]["proxy-groups"]
            self.assertEqual(group["proxies"], [node["name"]])
            self.assertEqual(group["empty-fallback"], "REJECT")

    def test_rejects_legacy_links_and_unexpected_parameters(self):
        for url in (LINK, LINK + "?transport=hysteria2", AUTO + "&tuning=legacy"):
            with self.subTest(url=url), self.assertRaisesRegex(RuntimeError, "UNEXPECTED_LINK"):
                list(probe.profiles(url, PROFILE, EXIT, 51820))

    def test_rejects_unsafe_or_mismatched_android_response(self):
        for code, change in (
            ("ROUTING", lambda p: p["rules"].insert(0, "MATCH,DIRECT")),
            ("TRANSPORTS", lambda p: p["proxies"].pop(0)),
            ("ENDPOINT", lambda p: p["proxies"][1].update(port=8443)),
            ("TLS_SETTINGS", lambda p: p["proxies"][0].update({"skip-cert-verify": True})),
            ("PACING", lambda p: p["proxies"][0].update(up="59 Mbps")),
            ("PACING", lambda p: p["proxies"][1].pop("ip-stack")),
            ("FALLBACK", lambda p: p["proxy-groups"][0].update(url="https://1.1.1.1/cdn-cgi/trace")),
            ("PROBE_DNS_BYPASS", lambda p: p["hosts"].update({"www.cloudflare.com": "1.1.1.1"})),
            ("PROBE_DNS_BYPASS", lambda p: p["proxies"][1].update({"remote-dns-resolve": False})),
            ("FALLBACK", lambda p: p["proxy-groups"][0].update({"empty-fallback": "DIRECT"})),
            ("FALLBACK", lambda p: p["proxy-groups"][0]["proxies"].reverse()),
            ("DISTINCT", lambda p: p["proxies"][0].update(password="other")),
        ):
            android = fixture()
            change(android)
            with (self.subTest(code=code), patch.object(probe, "download_profile", side_effect=[fixture(), android]),
                  self.assertRaisesRegex(RuntimeError, code)):
                list(probe.profiles(AUTO, PROFILE, EXIT, 51820))


if __name__ == "__main__":
    unittest.main()
