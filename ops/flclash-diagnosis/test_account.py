"""One persistent, non-administrator FlClash subscription for trusted CI.

Only an explicit manual provision may create the account and its sole device.
The account display name stores a keyed receipt for the exact binding. A
credential rotation or a changed binding requires review, never replacement.
"""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import uuid

from issued_profile import Admin, BASE


REPOSITORY = "Morandi-official/Oracle-Proxy-Infrastructure"
USERNAME = "oracle-ci-probe"
LABEL = "FlClash 自动化测试（固定地址）· "
DEVICE = USERNAME + "的第1个FlClash设备"
QUOTA = 2 * 1024**3


def _require(condition, reason):
    if not condition:
        raise RuntimeError("CI_PROBE_" + reason)


def _key(provision):
    events = ("workflow_dispatch",) if provision else ("workflow_dispatch", "schedule", "push")
    _require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
             and os.environ.get("GITHUB_REF") == "refs/heads/main"
             and os.environ.get("GITHUB_ACTIONS") == "true"
             and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
             and os.environ.get("GITHUB_EVENT_NAME") in events, "TRUSTED_MAIN_REQUIRED")
    password = os.environ.get("ADMIN_LOCAL_ACCEPTANCE_PASSWORD")
    username = os.environ.get("ADMIN_LOCAL_ACCEPTANCE_USERNAME", "")
    _require(password and username and username.casefold() != USERNAME, "DISTINCT_ADMIN_REQUIRED")
    # Admin consumes and unsets its existing credentials immediately afterwards.
    salt = (REPOSITORY + "/flclash/probe-receipt/v1/" + USERNAME).encode()
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1_200_000)


def _label(key, phase, *binding):
    message = json.dumps([phase, USERNAME, *binding], separators=(",", ":")).encode()
    return LABEL + phase + "-" + hmac.new(key, message, "sha256").hexdigest()[:32]


def _user(state):
    admin = state["administrator"]
    _require(all(admin[k].casefold() != USERNAME for k in ("username", "device_account_username")),
             "ADMIN_COLLISION")
    _require(state["error"] is None and state["connections"]["available"] is True
             and state["budget"]["guard_blocked"] is False and state["listen_port"] == 51820,
             "CONTROL_UNAVAILABLE")
    matches = [row for row in state["users"]
               if (row["username"] or "").casefold() == USERNAME
               or row["name"].casefold() == USERNAME or row["name"].startswith(LABEL)]
    if not matches:
        return None
    _require(len(matches) == 1, "AMBIGUOUS_ACCOUNT")
    user = matches[0]
    _require(user["username"] == USERNAME and user["is_admin_account"] is False
             and user["name"].startswith(LABEL) and str(uuid.UUID(user["id"])) == user["id"],
             "ACCOUNT_COLLISION")
    _require(user["enabled"] is True and user["status"] == "active"
             and user["quota"] == QUOTA and user["expires"] is None and user["device_limit"] == 1
             and user["rate"] == {"download_bps": None, "upload_bps": None}
             and user["ingress"] == {"access": "primary", "preferred": "primary"}
             and not any(p["user_id"] == user["id"] for p in state["pending_devices"]),
             "ACCOUNT_POLICY_CHANGED")
    return user


def _save(admin, owner, label):
    # The initial password is random, used once, never retained or printed.
    # An empty password preserves the existing hash when sealing the receipt.
    data = dict(id=owner, name=label, username=USERNAME, enabled=True, device_limit=1,
                quota_bytes=QUOTA, expires_at=None, ingress_access="primary",
                ingress_preferred="primary", password="" if owner else secrets.token_urlsafe(32))
    saved = admin.api("/api/control", {"operation": "account.save", "data": data})
    user = _user(saved)
    _require(user and user["id"] == saved["saved_user_id"] and (not owner or user["id"] == owner)
             and user["name"] == label, "ACCOUNT_WRITE_UNCONFIRMED")
    return saved, user


def _binding(admin, state, user, key, *, create):
    owner = user["id"]
    peers = [row for row in state["peers"] if row["user_id"] == owner]
    profiles = [row for row in admin.api("/api/flclash")["profiles"] if row["user_id"] == owner]
    if create and not profiles and not peers and user["device_count"] == 0:
        created = admin.api("/api/flclash/create", {"user_id": owner}, expected=201)["profile"]
        updated = admin.api("/api/control")
        current = _user(updated)
        _require(current and current["id"] == owner and current["name"] == user["name"],
                 "ACCOUNT_CHANGED_DURING_ENROLLMENT")
        profile_id, receipt = _binding(admin, updated, current, key, create=False)
        _require(created["user_id"] == owner and created["id"] == profile_id, "ISSUANCE_UNCONFIRMED")
        return profile_id, receipt
    _require(len(profiles) == len(peers) == user["device_count"] == 1, "SINGLE_DEVICE_REQUIRED")
    peer, profile = peers[0], profiles[0]
    identity = str(uuid.UUID(profile["id"]))
    public = peer["public_key"]
    raw = base64.b64decode(public, validate=True)
    fingerprint = hashlib.sha256(public.encode()).hexdigest()[:12]
    _require(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == public
             and peer["fingerprint"] == profile["device_id"] == fingerprint
             and public not in state["deleted_public_keys"] and peer["revoked"] is False
             and peer["present"] is True and peer["owned"] is True and peer["managed"] is True
             and peer["name"] == profile["name"] == peer["enrollment"]["machine_name"] == DEVICE
             and peer["enrollment"]["client_version"] == "FlClash-UDP-v1"
             and profile["id"] == identity and profile["status"] == "active"
             and profile["hysteria2_available"] is True, "DEVICE_MISMATCH")
    addresses = [ipaddress.ip_network(value) for value in peer["allowed_ips"]]
    _require(sorted(a.version for a in addresses) in ([4], [4, 6])
             and all(a.num_addresses == 1 and a.is_private and not a.is_loopback
                     and not a.is_unspecified and not a.is_multicast for a in addresses), "INVALID_ADDRESS")
    return identity, _label(key, "v1", owner, identity, public, sorted(map(str, addresses)))


def _session(*, provision=False):
    key = _key(provision)
    admin = Admin()
    state = admin.api("/api/control")
    user = _user(state)
    expected = str(ipaddress.IPv4Address(state["ingress_endpoints"]["primary"]))
    pending = _label(key, "pending")
    if user is None:
        _require(provision, "PROVISIONING_REQUIRED")
        state, user = _save(admin, None, pending)
    preparing = hmac.compare_digest(user["name"].encode(), pending.encode())
    _require(not preparing or provision, "PROVISIONING_INCOMPLETE")
    identity, receipt = _binding(admin, state, user, key, create=preparing)
    if preparing:
        state, user = _save(admin, user["id"], receipt)
        identity, receipt = _binding(admin, state, user, key, create=False)
    _require(hmac.compare_digest(user["name"].encode(), receipt.encode()), "RECEIPT_MISMATCH")
    _require(state["ingress_endpoints"]["primary"] == expected, "INGRESS_CHANGED")
    admin._ci_profile_id = identity
    return admin, identity, expected, 51820


@contextmanager
def issued_profile(admin, profile_id, *, automatic):
    """Obtain the same bearer in memory. Never revoke it after a test."""
    _require(automatic is True and getattr(admin, "_ci_profile_id", None) == profile_id
             and str(uuid.UUID(profile_id)) == profile_id, "PROFILE_NOT_VERIFIED")
    link = admin.api("/api/flclash/" + profile_id, {"action": "auto-link"})["url"]
    prefix = BASE + "/api/flclash/import/" + profile_id + "/"
    _require(re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9_-]{43}/profile\.yaml\?transport=auto", link),
             "INVALID_AUTOMATIC_LINK")
    yield link, profile_id


def main(run_probe):
    """Run a trusted probe using the existing account, without provisioning."""
    return run_probe(*_session())


def check(*, provision=False):
    admin, identity, _, _ = _session(provision=provision)
    with issued_profile(admin, identity, automatic=True):
        print("FLCLASH_FIXED_TEST_ACCOUNT=VERIFIED", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--provision", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        check(provision=args.provision)
    except Exception as error:
        reason = str(error) if isinstance(error, RuntimeError) else ""
        sys.exit(reason if re.fullmatch(r"CI_PROBE_[A-Z_]+", reason) else "CI_PROBE_CHECK_FAILED")
