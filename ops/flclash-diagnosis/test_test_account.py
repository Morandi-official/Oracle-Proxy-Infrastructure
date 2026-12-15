"""Offline lifecycle tests for the persistent FlClash CI binding."""
import base64
from contextlib import ExitStack, redirect_stdout
from copy import deepcopy
import hashlib
import io
import os
import unittest
from unittest.mock import patch

import test_account as probe


USER = "12345678-1111-4000-8000-000000000001"
PROFILE = "12345678-1111-4000-8000-000000000002"
PUBLIC = base64.b64encode(bytes(range(32))).decode()
FINGERPRINT = hashlib.sha256(PUBLIC.encode()).hexdigest()[:12]
LINK = f"{probe.BASE}/api/flclash/import/{PROFILE}/{'z' * 43}/profile.yaml?transport=auto"
TRUSTED = {
    "GITHUB_REPOSITORY": probe.REPOSITORY, "GITHUB_REF": "refs/heads/main",
    "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "ADMIN_LOCAL_ACCEPTANCE_USERNAME": "operator",
    "ADMIN_LOCAL_ACCEPTANCE_PASSWORD": "admin-fixture-for-offline-tests",
}


class FakeAdmin:
    def __init__(self):
        self.state = dict(administrator=dict(username="operator", device_account_username="administrator"),
                          error=None, connections=dict(available=True), budget=dict(guard_blocked=False),
                          listen_port=51820, ingress_endpoints=dict(primary="192.0.2.10"),
                          users=[], peers=[], deleted_public_keys=[], pending_devices=[])
        self.profiles = []
        self.saves = []
        self.creations = 0
        self.link = LINK
        self.lose_reply = None

    def api(self, path, payload=None, expected=200):
        if path == "/api/control" and payload is None:
            return deepcopy(self.state)
        if path == "/api/control" and payload["operation"] == "account.save":
            data = payload["data"]
            self.saves.append(data)
            if data["id"] is None:
                if self.state["users"]:
                    raise AssertionError("Second account creation attempted")
                self.state["users"].append(dict(id=USER, is_admin_account=False, device_count=0,
                    status="active", rate=dict(upload_bps=None, download_bps=None)))
            elif data["id"] != USER:
                raise AssertionError("Unexpected owner")
            self.state["users"][0].update(name=data["name"], username=data["username"],
                enabled=data["enabled"], quota=data["quota_bytes"], expires=data["expires_at"],
                device_limit=data["device_limit"], ingress=dict(access=data["ingress_access"],
                                                             preferred=data["ingress_preferred"]))
            if self.lose_reply == "account":
                self.lose_reply = None
                raise TimeoutError()
            return dict(deepcopy(self.state), saved_user_id=USER)
        if path == "/api/flclash" and payload is None:
            return {"profiles": deepcopy(self.profiles)}
        if path == "/api/flclash/create" and payload == {"user_id": USER} and expected == 201:
            self.creations += 1
            self.profiles.append(dict(id=PROFILE, user_id=USER, name=probe.DEVICE,
                                      device_id=FINGERPRINT, status="active", hysteria2_available=True))
            self.state["users"][0]["device_count"] = 1
            self.state["peers"].append(dict(user_id=USER, public_key=PUBLIC, fingerprint=FINGERPRINT,
                name=probe.DEVICE, managed=True, present=True, owned=True, revoked=False,
                allowed_ips=["10.250.0.5/32", "fd42:6f70:78:77::5/128"],
                enrollment=dict(machine_name=probe.DEVICE, client_version="FlClash-UDP-v1")))
            if self.lose_reply == "device":
                self.lose_reply = None
                raise TimeoutError()
            return {"profile": deepcopy(self.profiles[0])}
        if path == "/api/flclash/" + PROFILE and payload == {"action": "auto-link"}:
            return {"url": self.link}
        raise AssertionError("Unexpected request, revocation or deletion")


class FixedTestAccount(unittest.TestCase):
    def setUp(self):
        self.cloud = FakeAdmin()
        self.out = io.StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, TRUSTED, clear=True))
        stack.enter_context(redirect_stdout(self.out))
        stack.enter_context(patch.object(probe, "Admin", return_value=self.cloud))
        # Keep lifecycle tests fast while still simulating credential rotation.
        stack.enter_context(patch.object(probe.hashlib, "pbkdf2_hmac",
            side_effect=lambda _, secret, salt, rounds: hashlib.sha256(secret + salt).digest()))

    def test_one_fixed_address_and_same_auto_link_even_after_failed_probe(self):
        probe.check(provision=True)
        initial, sealed = self.cloud.saves
        self.assertIsNone(initial["id"])
        self.assertGreaterEqual(len(initial["password"]), 43)
        self.assertEqual((sealed["id"], sealed["password"]), (USER, ""))
        self.assertIn("自动化测试", sealed["name"])
        self.assertEqual((sealed["device_limit"], sealed["quota_bytes"]), (1, 2 * 1024**3))
        self.assertEqual(sealed["ingress_access"], "primary")
        self.assertNotIn("download_bps", sealed)
        self.assertNotIn("upload_bps", sealed)

        def run(admin, profile_id, expected, port):
            self.assertEqual((profile_id, expected, port), (PROFILE, "192.0.2.10", 51820))
            with probe.issued_profile(admin, profile_id, automatic=True) as issued:
                self.assertEqual(issued, (LINK, PROFILE))
                raise RuntimeError("probe interrupted")

        with self.assertRaisesRegex(RuntimeError, "probe interrupted"):
            probe.main(run)
        probe.check(provision=True)
        probe.check()
        self.assertEqual((len(self.cloud.saves), self.cloud.creations), (2, 1))
        self.assertEqual(self.out.getvalue(), "FLCLASH_FIXED_TEST_ACCOUNT=VERIFIED\n" * 3)
        for private in (USER, PROFILE, PUBLIC, LINK, initial["password"],
                        TRUSTED["ADMIN_LOCAL_ACCEPTANCE_PASSWORD"], sealed["name"]):
            self.assertNotIn(private, self.out.getvalue())

    def test_lost_creation_reply_reuses_pending_account_and_existing_device(self):
        for failure in ("account", "device"):
            with self.subTest(failure=failure):
                server = FakeAdmin()
                server.lose_reply = failure
                probe.Admin.return_value = server
                with self.assertRaises(TimeoutError):
                    probe.check(provision=True)
                with self.assertRaisesRegex(RuntimeError, "PROVISIONING_INCOMPLETE"):
                    probe.check()
                probe.check(provision=True)
                self.assertEqual([entry["id"] for entry in server.saves], [None, USER])
                self.assertEqual(server.creations, 1)

    def test_normal_check_never_creates_and_untrusted_runs_never_log_in(self):
        with self.assertRaisesRegex(RuntimeError, "PROVISIONING_REQUIRED"):
            probe.check()
        self.assertFalse(self.cloud.saves)
        probe.Admin.reset_mock()
        for field, value in (("GITHUB_REPOSITORY", "other/repo"), ("GITHUB_REF", "refs/heads/test"),
                             ("RUNNER_ENVIRONMENT", "self-hosted"), ("GITHUB_ACTIONS", "false"),
                             ("GITHUB_EVENT_NAME", "pull_request_target"), ("GITHUB_EVENT_NAME", "schedule"),
                             ("ADMIN_LOCAL_ACCEPTANCE_USERNAME", probe.USERNAME)):
            with self.subTest(field=field), patch.dict(os.environ, {field: value}), self.assertRaises(RuntimeError):
                probe.check(provision=True)
        probe.Admin.assert_not_called()

    def test_account_collision_and_mismatched_binding_are_never_repaired_automatically(self):
        probe.check(provision=True)
        for mutate in (
            lambda s: s.state["administrator"].update(device_account_username=probe.USERNAME.upper()),
            lambda s: s.state["users"][0].update(is_admin_account=True),
            lambda s: s.state["users"][0].update(name="Real account"),
            lambda s: s.state["users"][0].update(username="other"),
            lambda s: s.state["users"][0].update(quota=None),
            lambda s: s.state["users"][0].update(enabled=False),
            lambda s: s.state["users"][0].update(device_limit=2),
            lambda s: s.state["users"][0]["rate"].update(upload_bps=300000),
            lambda s: s.state["users"].append(dict(username="another", name=probe.USERNAME)),
            lambda s: s.state["budget"].update(guard_blocked=True),
            lambda s: s.state["connections"].update(available=False),
            lambda s: s.state["peers"][0].update(allowed_ips=["10.250.0.6/32"]),
            lambda s: s.state["peers"][0].update(revoked=True),
            lambda s: s.state["peers"][0].update(public_key=base64.b64encode(b"w"*32).decode()),
            lambda s: s.profiles[0].update(id=USER),
            lambda s: s.profiles[0].update(user_id=PROFILE),
            lambda s: s.profiles[0].update(hysteria2_available=False),
            lambda s: s.profiles.append(deepcopy(s.profiles[0])),
            lambda s: (s.profiles.clear(), s.state["peers"].clear(), s.state["users"][0].update(device_count=0)),
            lambda s: setattr(s, "link", LINK.replace("https://", "https://foreign.invalid/")),
        ):
            server = deepcopy(self.cloud)
            mutate(server)
            probe.Admin.return_value = server
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises(RuntimeError):
                probe.check(provision=True)
            self.assertEqual((len(server.saves), server.creations), (2, 1))
        with patch.dict(os.environ, ADMIN_LOCAL_ACCEPTANCE_PASSWORD="changed"):
            probe.Admin.return_value = self.cloud
            with self.assertRaisesRegex(RuntimeError, "RECEIPT_MISMATCH"):
                probe.check(provision=True)
        self.assertEqual((len(self.cloud.saves), self.cloud.creations), (2, 1))


if __name__ == "__main__":
    unittest.main()
