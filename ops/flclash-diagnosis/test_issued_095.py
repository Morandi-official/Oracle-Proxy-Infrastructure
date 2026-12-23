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
SCENARIOS = ["AUTO_BOTH", "HY2_ONLY", "WG_ONLY", "ANDROID_AUTO", "ANDROID_HY2_ONLY",
             "ANDROID_WG_ONLY", "ANDROID_FAILOVER", "ANDROID_WG_FAILOVER", "DOH_SECONDARY"]


def fixture(*, android=False, ipv6=False, route6=False):
    host = urlsplit(probe.BASE).hostname
    wg = {"name": "Proxy UDP", "type": "wireguard", "server": EXIT, "port": 51820,
          "dialer-proxy": "DIRECT",
          "private-key": "synthetic-key", "remote-dns-resolve": True, "mtu": 1280,
          "allowed-ips": ["0.0.0.0/0"], "ip-stack": {"mode": "mips", "congestion-controller": "bbr"}}
    if ipv6:
        wg["ipv6"] = "2001:db8::1"
        wg["ip-version"] = "ipv4-prefer"
    if route6:
        wg["allowed-ips"].append("::/0")
    return with_relay_fallback({
        "mixed-port": 7890, "bind-address": "127.0.0.1", "allow-lan": False,
        "mode": "rule", "dns": {}, "tun": {"enable": True}, "tcp-concurrent": True,
        "hosts": {host: EXIT, "dns.google": ["8.8.8.8", "8.8.4.4"]},
        "rules": [f"DOMAIN,{host},DIRECT", "MATCH,Proxy UDP"], "proxies": [wg],
    }, server=EXIT, port=8443, sni="oracle-flclash-relay.invalid", password="fixture",
       fingerprint="a" * 64, android_095=android)


def responses(**kwargs):
    return [fixture(**kwargs), fixture(android=True, **kwargs)]


class Issued095Test(unittest.TestCase):
    def test_one_auto_link_both_platforms_check_exit_without_churn_on_partial_transfer(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO}]
        with (patch.dict(os.environ, TRIAL="issued"), patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=responses()) as download,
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
        self.assertEqual(core.call_args.args[1]["rules"][-1], "MATCH,Proxy UDP")
        self.assertEqual(verify.call_args_list, [
            call("192.0.2.2", probe.DIRECT), call("192.0.2.2", probe.PROXY, EXIT),
        ])
        self.assertEqual(wave.call_count, 4)

    def test_live_acceptance_checks_both_transports_windows_tun_and_secondary_dns(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO},
                                 {"profiles": [{"id": PROFILE, "last_used_at": int(probe.time.time())}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="1", WG_CONTINUITY="0"),
              patch.object(probe, "check_continuity") as continuity,
              patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=responses()) as download,
              patch.object(probe, "probe", return_value=True) as check,
              patch.object(probe, "probe_tun", return_value=True) as tun, patch("builtins.print")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        self.assertEqual([c.kwargs["scenario"] for c in check.call_args_list], SCENARIOS)
        continuity.assert_not_called()
        self.assertEqual(download.call_count, 2)
        self.assertEqual(admin.api.call_args_list, [
            call("/api/flclash/" + PROFILE, {"action": "auto-link"}), call("/api/flclash"),
        ])
        trials = {c.kwargs["scenario"]: c.args[1] for c in check.call_args_list}
        self.assertEqual(tun.call_args.args[1], trials["AUTO_BOTH"])
        self.assertEqual(trials["DOH_SECONDARY"]["proxies"][0]["mtu"], 1280)
        mobile = fixture(android=True)
        mobile["tun"]["enable"] = False
        self.assertEqual(trials["ANDROID_AUTO"], mobile)
        failover = trials["ANDROID_FAILOVER"]
        self.assertEqual(failover["proxies"][0]["server"], "127.0.0.1")
        self.assertEqual(failover["proxies"][1], mobile["proxies"][1])
        self.assertEqual(failover["proxy-groups"][0]["url"], "https://unavailable.invalid/")
        self.assertEqual(failover["proxy-groups"][1], mobile["proxy-groups"][1])
        self.assertEqual(failover["rules"], mobile["rules"])
        reverse = trials["ANDROID_WG_FAILOVER"]
        self.assertEqual(reverse["proxies"][1]["server"], "127.0.0.1")
        self.assertEqual(reverse["proxies"][0], mobile["proxies"][0])
        self.assertEqual(reverse["proxy-groups"][0]["proxies"], ["WireGuard"])
        self.assertEqual(reverse["proxy-groups"][1], mobile["proxy-groups"][1])
        self.assertEqual(reverse["rules"], mobile["rules"])
        for index, label in enumerate(("ANDROID_HY2_ONLY", "ANDROID_WG_ONLY")):
            trial = trials[label]
            node = mobile["proxies"][index]
            self.assertEqual(trial["proxies"], [node])
            self.assertEqual(trial["rules"], fixture()["rules"])
            group, = trial["proxy-groups"]
            self.assertEqual(group, dict(mobile["proxy-groups"][0], proxies=[node["name"]]))
            self.assertIs(trial["tun"]["enable"], False)

    def test_continuity_uses_only_the_existing_android_wireguard_peer(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO},
                                 {"profiles": [{"id": PROFILE, "last_used_at": int(probe.time.time())}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="0", WG_CONTINUITY="1"),
              patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=responses(ipv6=True, route6=True)),
              patch.object(probe, "probe", return_value=True) as check,
              patch.object(probe, "check_continuity") as continuity, patch("builtins.print")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        trial = next(c for c in check.call_args_list if c.kwargs["scenario"] == "ANDROID_WG_ONLY")
        continuity.assert_called_once_with(*trial.args[:2], EXIT, admin, PROFILE)

    def test_windows_continuity_rejects_failure_of_isolated_wireguard_tun(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO},
                                 {"profiles": [{"id": PROFILE, "last_used_at": int(probe.time.time())}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="1", WG_CONTINUITY="1"),
              patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile", side_effect=responses()),
              patch.object(probe, "probe", return_value=True) as check,
              patch.object(probe, "probe_tun", side_effect=[True, False]) as tun,
              patch.object(probe, "check_continuity") as continuity, patch("builtins.print"),
              self.assertRaisesRegex(RuntimeError, "FAILED_WINDOWS_WG_TUN")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        trials = {c.kwargs["scenario"]: c.args[1] for c in check.call_args_list}
        self.assertEqual([c.args[1] for c in tun.call_args_list], [trials["AUTO_BOTH"], trials["WG_ONLY"]])
        continuity.assert_not_called()

    def test_failure_still_checks_other_paths_and_rejects_old_handshake(self):
        admin = Mock()
        admin._ci_profile_id = PROFILE
        admin.api.side_effect = [{"url": AUTO}] + 8 * [{"profiles": [{"id": PROFILE, "last_used_at": 1}]}]
        with (patch.dict(os.environ, TRIAL="verify", TEST_FLCLASH_WINDOWS_TUN="0"),
              patch.object(sys, "argv", ["probe", "core"]), patch.object(probe.time, "sleep"),
              patch.object(probe, "download_profile", side_effect=responses()),
              patch.object(probe, "probe", side_effect=[False, False, True, True, False, True, True, True, True]) as check,
              patch("builtins.print"), self.assertRaisesRegex(
                  RuntimeError, "AUTO_BOTH_HY2_ONLY_ANDROID_HY2_ONLY_STALE_HANDSHAKE")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        self.assertEqual([c.kwargs["scenario"] for c in check.call_args_list], SCENARIOS)

    def test_rejects_unverified_peer_before_fetch_or_probe(self):
        admin = Mock()
        admin._ci_profile_id = None
        with (patch.object(sys, "argv", ["probe", "core"]),
              patch.object(probe, "download_profile") as download, patch.object(probe, "probe") as check,
              self.assertRaisesRegex(RuntimeError, "PROFILE_NOT_VERIFIED")):
            probe.verify_profile(admin, PROFILE, EXIT, 51820)
        admin.api.assert_not_called()
        download.assert_not_called()
        check.assert_not_called()

    def test_comparison_isolates_transports_locally(self):
        with (patch.dict(os.environ, TRIAL="compare"),
              patch.object(probe, "download_profile", side_effect=responses())):
            trials = dict(probe.profiles(AUTO, PROFILE, EXIT, 51820))
        self.assertEqual(list(trials), ["AUTO_BOTH", "HY2_ONLY", "WG_ONLY", "ANDROID_AUTO"])
        self.assertEqual(trials["AUTO_BOTH"]["proxy-groups"], fixture()["proxy-groups"])
        self.assertEqual(trials["ANDROID_AUTO"]["rules"][-1], "MATCH,Mobile Auto")
        self.assertEqual(trials["ANDROID_AUTO"]["proxies"][1]["mtu"], 1200)
        self.assertEqual(trials["ANDROID_AUTO"]["proxies"][0]["handshake-timeout"], 5)
        for index, label in enumerate(("HY2_ONLY", "WG_ONLY")):
            node = fixture()["proxies"][index]
            self.assertEqual(trials[label]["proxies"], [node])
            group, = trials[label]["proxy-groups"]
            self.assertEqual(group["proxies"], [node["name"]])
            self.assertEqual(group["empty-fallback"], "REJECT")

    def test_ipv6_address_or_route_prevents_mobile_mtu_reduction(self):
        for ipv6, route6 in ((True, False), (False, True), (True, True)):
            pair = responses(ipv6=ipv6, route6=route6)
            with (self.subTest(ipv6=ipv6, route6=route6), patch.dict(os.environ, TRIAL="verify"),
                  patch.object(probe, "download_profile", side_effect=pair)):
                trials = dict(probe.profiles(AUTO, PROFILE, EXIT, 51820))
                self.assertEqual(trials["ANDROID_WG_ONLY"]["proxies"][0]["mtu"], 1280)
            pair = responses(ipv6=ipv6, route6=route6)
            pair[1]["proxies"][1]["mtu"] = 1200
            with (patch.object(probe, "download_profile", side_effect=pair),
                  self.assertRaisesRegex(RuntimeError, "DISTINCT")):
                list(probe.profiles(AUTO, PROFILE, EXIT, 51820))

    def test_rejects_missing_dual_stack_preference_on_either_platform(self):
        for platform in (0, 1):
            pair = responses(ipv6=True, route6=True)
            pair[platform]["proxies"][1].pop("ip-version")
            with (self.subTest(platform=platform), patch.object(probe, "download_profile", side_effect=pair),
                  self.assertRaisesRegex(RuntimeError, "WG_ADDRESS_PREFERENCE")):
                list(probe.profiles(AUTO, PROFILE, EXIT, 51820))

    def test_windows_transport_must_not_receive_mobile_overrides(self):
        for index, change in ((0, {"handshake-timeout": 5}), (1, {"mtu": 1200})):
            pair = responses()
            pair[0]["proxies"][index].update(change)
            with (patch.object(probe, "download_profile", side_effect=pair),
                  self.assertRaisesRegex(RuntimeError, "WINDOWS_TRANSPORT")):
                list(probe.profiles(AUTO, PROFILE, EXIT, 51820))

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
            ("CARRIER_DIALER", lambda p: p["proxies"][1].pop("dialer-proxy")),
            ("CARRIER_DIALER", lambda p: p["proxies"][1].update({"dialer-proxy": "Proxy UDP"})),
            ("CARRIER_DIALER", lambda p: p["proxies"][0].update({"dialer-proxy": "DIRECT"})),
            ("FALLBACK", lambda p: p["proxy-groups"][0].update(url="https://1.1.1.1/cdn-cgi/trace")),
            ("PROBE_DNS_BYPASS", lambda p: p["hosts"].update({"www.cloudflare.com": "1.1.1.1"})),
            ("PROBE_DNS_BYPASS", lambda p: p["hosts"].update({"www.gstatic.com": "1.1.1.1"})),
            ("PROBE_DNS_BYPASS", lambda p: p["hosts"].update({"+.gstatic.com": "1.1.1.1"})),
            ("PROBE_DNS_BYPASS", lambda p: p["proxies"][1].update({"remote-dns-resolve": False})),
            ("FALLBACK", lambda p: p["proxy-groups"][0].update({"empty-fallback": "DIRECT"})),
            ("FALLBACK", lambda p: p["proxy-groups"][0]["proxies"].reverse()),
            ("FALLBACK", lambda p: p["proxy-groups"][1].update(url=p["proxy-groups"][0]["url"])),
            ("FALLBACK", lambda p: p["proxy-groups"][1].update({"empty-fallback": "DIRECT"})),
            ("FALLBACK", lambda p: p["proxy-groups"][1]["proxies"].reverse()),
            ("FALLBACK", lambda p: p["proxy-groups"][1]["proxies"].pop()),
            ("FALLBACK", lambda p: p["proxy-groups"].pop()),
            ("ROUTING", lambda p: p["rules"].__setitem__(-1, "MATCH,Proxy UDP")),
            ("DISTINCT", lambda p: p["proxies"][0].pop("handshake-timeout")),
            ("DISTINCT", lambda p: p["proxies"][1].update(mtu=1280)),
            ("DISTINCT", lambda p: p["proxies"][1].update({"private-key": "other"})),
            ("DISTINCT", lambda p: p["proxy-groups"][1].update(hidden=1)),
            ("DISTINCT", lambda p: p["proxies"][0].update(password="other")),
        ):
            android = fixture(android=True)
            change(android)
            with (self.subTest(code=code), patch.object(probe, "download_profile", side_effect=[fixture(), android]),
                  self.assertRaisesRegex(RuntimeError, code)):
                list(probe.profiles(AUTO, PROFILE, EXIT, 51820))


if __name__ == "__main__":
    unittest.main()
