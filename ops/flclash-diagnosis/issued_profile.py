"""Check an issued FlClash profile using an isolated CI account."""
import copy
import secrets
import http.cookiejar
import json
import ipaddress
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "distribution"))

from flclash_live_probe import NoRedirect, probe
from windows_tun import probe_tun

BASE = "https://vpn-admin.morandi.dpdns.org"
ANDROID_USER_AGENT = "FlClash/v0.8.96 clash-verge Platform/android"


class Admin:
    def __init__(self):
        self.cookies = http.cookiejar.CookieJar()
        self.http = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPCookieProcessor(self.cookies))
        self.request("/login/")
        csrf = self.csrf()
        form = urllib.parse.urlencode({
            "username": os.environ.pop("ADMIN_LOCAL_ACCEPTANCE_USERNAME"),
            "password": os.environ.pop("ADMIN_LOCAL_ACCEPTANCE_PASSWORD"),
            "csrfmiddlewaretoken": csrf,
        }).encode()
        self.request("/login/", form, "application/x-www-form-urlencoded", expected=302)
        if not any(cookie.name == "__Host-oracle_admin" for cookie in self.cookies):
            raise RuntimeError("ADMIN_SESSION_UNAVAILABLE")

    def csrf(self):
        return next(cookie.value for cookie in self.cookies if cookie.name == "__Host-oracle_csrf")

    def request(self, path, body=None, content_type=None, expected=200):
        headers = {"Referer": BASE + "/login/"}
        if body is not None:
            headers.update({"Content-Type": content_type, "X-CSRFToken": self.csrf()})
        try:
            with self.http.open(urllib.request.Request(BASE + path, body, headers), timeout=15) as response:
                if response.status != expected:
                    raise RuntimeError("UNEXPECTED_ADMIN_RESPONSE")
                return response.read(262145)
        except urllib.error.HTTPError as error:
            if error.code != expected:
                if error.code == 400 and path == "/api/flclash/create":
                    try:
                        code = json.loads(error.read(1024)).get("error")
                    except (ValueError, AttributeError):
                        code = None
                    if code in ("SERVER_BUDGET_BLOCKED", "DEVICE_LIMIT_REACHED", "ACCOUNT_UNAVAILABLE",
                                "CONTROL_SERVICE_UNAVAILABLE", "PROFILE_CREATE_REJECTED"):
                        raise RuntimeError("ISSUE_" + code) from None
                raise RuntimeError(f"ADMIN_HTTP_{error.code}") from None
            return b""

    def api(self, path, payload=None, expected=200):
        body = None if payload is None else json.dumps(payload).encode()
        return json.loads(self.request(path, body, "application/json", expected))


def download_profile(url, profile_id, *, user_agent=None, options=None):
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme, parts.netloc) != ("https", urllib.parse.urlsplit(BASE).netloc) or parts.query or parts.fragment:
        raise RuntimeError("IMPORT_URL_INVALID")
    if not re.fullmatch(rf"/api/flclash/import/{profile_id}/[A-Za-z0-9_-]{{43}}/profile.yaml", parts.path):
        raise RuntimeError("IMPORT_URL_INVALID")
    if options:
        url = parts._replace(query=urllib.parse.urlencode(options)).geturl()
    request = urllib.request.Request(url, headers={"User-Agent": user_agent} if user_agent else {})
    http = urllib.request.build_opener(NoRedirect())
    try:
        with http.open(request, timeout=15) as response:
            if response.headers.get_content_type() != "application/yaml":
                raise RuntimeError("IMPORT_CONTENT_TYPE_INVALID")
            return json.loads(response.read(262145))
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"IMPORT_HTTP_{error.code}") from None


def verify_download_variants(url, profile_id, standard):
    expected = copy.deepcopy(standard)
    rules = [
        f'AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,{node["server"]}/32,no-resolve),'
        f'(DST-PORT,{node["port"]}),(PROCESS-NAME,com.follow.clash)),DIRECT'
        for node in standard["proxies"]
    ]
    expected["rules"] = rules + standard["rules"]
    if download_profile(url, profile_id, user_agent=ANDROID_USER_AGENT) != expected:
        raise RuntimeError("ISSUED_ANDROID_COMPATIBILITY_PROFILE_UNEXPECTED")
    print("PRODUCTION_FLCLASH_ANDROID_0896_PROFILE=PASS", flush=True)

    split = download_profile(url, profile_id, options={"routing": "cn-direct"})
    policy = split["dns"].pop("nameserver-policy")
    domains = [suffix[2:] for suffix in policy if suffix.startswith("+.")]
    if len(domains) != len(policy) or split["rules"] != [
        f"DOMAIN-SUFFIX,{domain},DIRECT" for domain in domains
    ] + standard["rules"] or not {"baidu.com", "bilibili.com", "taobao.com"} <= set(domains):
        raise RuntimeError("ISSUED_SPLIT_DOMAIN_RULES_UNEXPECTED")
    if any(value != ["udp://223.5.5.5#DIRECT", "udp://119.29.29.29#DIRECT"] for value in policy.values()):
        raise RuntimeError("ISSUED_SPLIT_DNS_POLICY_UNEXPECTED")
    split["rules"] = standard["rules"]
    if split != standard:
        raise RuntimeError("ISSUED_SPLIT_PROFILE_CHANGED_UNRELATED_SETTINGS")
    print("PRODUCTION_FLCLASH_OPT_IN_SPLIT_PROFILE=PASS", flush=True)

    alternate = download_profile(url, profile_id, options={"udp": "8443"})
    expected = copy.deepcopy(standard)
    if len(standard["proxies"]) == 1:
        expected["proxies"][0]["port"] = 8443
    if alternate != expected:
        raise RuntimeError("ISSUED_ALTERNATE_UDP_PROFILE_UNEXPECTED")
    return alternate if len(standard["proxies"]) == 1 else None


@contextmanager
def issued_profile(admin, account_id, *, automatic=False):
    created = admin.api("/api/flclash/create", {"user_id": account_id}, expected=201)["profile"]
    profile_id = str(uuid.UUID(created["id"]))
    path = "/api/flclash/" + profile_id
    try:
        url = admin.api(path, {"action": "auto-link" if automatic else "link"})["url"]
        yield url, profile_id
    finally:
        if admin.api(path, {"action": "revoke"}).get("deleted") is not True:
            raise RuntimeError("CI_FLCLASH_PROFILE_RETIREMENT_UNCONFIRMED")
        print("CI_FLCLASH_PROFILE_RETIRED=PASS", flush=True)


def probe_account(admin, account_id, expected_exit, listen_port):
    with issued_profile(admin, account_id) as (url, profile_id):
        profile = download_profile(url, profile_id)
        nodes = profile["proxies"]
        if not nodes or any(node["type"] != "wireguard" or node["port"] != listen_port for node in nodes):
            raise RuntimeError("ISSUED_PRIMARY_PORT_UNEXPECTED")
        exits = {node["server"] for node in nodes}
        if expected_exit not in exits or any(ipaddress.ip_address(address).version != 4 for address in exits):
            raise RuntimeError("ISSUED_UDP_ENDPOINT_INVALID")
        doh = ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"]
        if (profile["rules"] != ["MATCH,Proxy UDP"] or profile["dns"]["nameserver"] != doh
            or any(node["dns"] != doh for node in nodes)):
            raise RuntimeError("ISSUED_FLCLASH_DEFAULT_DNS_OR_ROUTING_UNEXPECTED")
        alternate = verify_download_variants(url, profile_id, profile)
        print(f"PRODUCTION_FLCLASH_IMPORT=PASS;UDP_PORT={listen_port}", flush=True)
        profile["tun"]["enable"] = False
        binary = str(Path(sys.argv[1]).resolve())
        probe_args = {expected_exit}, "2603:c020:c015:8100::10"
        if not probe(binary, profile, *probe_args, scenario="UDP51820"):
            raise RuntimeError("ISSUED_PROFILE_PROXY_FAILED")
        for _ in range(8):
            profiles = admin.api("/api/flclash")["profiles"]
            ci_profile = next(row for row in profiles if row["id"] == profile_id)
            if ci_profile.get("last_used_at"):
                print("ISSUED_PROFILE_SERVER_HANDSHAKE=PASS", flush=True)
                break
            time.sleep(2)
        else:
            raise RuntimeError("ISSUED_PROFILE_HANDSHAKE_NOT_OBSERVED")
        if os.environ.get("TEST_FLCLASH_WINDOWS_TUN") == "1":
            if not probe_tun(binary, copy.deepcopy(profile), expected_exit):
                raise RuntimeError("ISSUED_PROFILE_WINDOWS_TUN_FAILED")
        if alternate is not None:
            alternate["tun"]["enable"] = False
            if not probe(binary, alternate, *probe_args, scenario="UDP8443"):
                raise RuntimeError("ISSUED_PROFILE_ALTERNATE_PORT_FAILED")
            print("PRODUCTION_FLCLASH_ISSUED_UDP8443=PASS", flush=True)
        # Replace only the temporary profile's first resolver with an
        # unreachable local destination. Retain issued hosts and TLS behavior.
        backup = copy.deepcopy(profile)
        resolvers = ["https://127.0.0.1:1/dns-query", doh[1]]
        backup["dns"]["nameserver"] = resolvers
        backup["dns"]["proxy-server-nameserver"] = resolvers
        for node in backup["proxies"]:
            node["dns"] = resolvers
        if not probe(binary, backup, *probe_args, scenario="DOH_SECONDARY"):
            raise RuntimeError("ISSUED_PROFILE_SECONDARY_DOH_FAILED")
        print("PRODUCTION_FLCLASH_SECONDARY_DOH=PASS", flush=True)


def main(run_probe=probe_account, *, quota_bytes=10 * 1024 * 1024, primary_only=False):
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT"),
        os.environ.get("GITHUB_REF")) != ("true", "github-hosted", "refs/heads/main"):
        raise RuntimeError("MAIN_DISPOSABLE_CLOUD_REQUIRED")
    admin = Admin()
    username = "ci-flclash-" + uuid.uuid4().hex
    state = admin.api("/api/control")
    listen_port = state["listen_port"]
    if listen_port != 51820:
        raise RuntimeError("PRODUCTION_LISTENER_PORT_UNEXPECTED")
    endpoints = state["ingress_endpoints"]
    role = "backup" if not primary_only and endpoints.get("backup") else "primary"
    expected_exit = endpoints[role]
    if ipaddress.ip_address(expected_exit).version != 4:
        raise RuntimeError("PRODUCTION_INGRESS_INVALID")
    if any(user.get("username") == username or user.get("name") == username for user in state["users"]):
        raise RuntimeError("TEMPORARY_ACCOUNT_COLLISION")
    try:
        saved = admin.api("/api/control", {"operation": "account.save", "data": {
            "id": None,
            "name": username,
            "username": username,
            "password": secrets.token_urlsafe(32),
            "device_limit": 1,
            "quota_bytes": quota_bytes,
            "expires_at": int(time.time()) + 3600,
            "enabled": True,
            "ingress_access": role,
            "ingress_preferred": role,
        }})
        account_id = str(uuid.UUID(saved["saved_user_id"]))
        owned_user = next((user for user in saved["users"] if user["id"] == account_id), None)
        if (not owned_user or owned_user.get("username") != username
            or owned_user.get("is_admin_account") is not False or owned_user["status"] != "active"):
            raise RuntimeError("TEMPORARY_ACCOUNT_NOT_VERIFIED")
        if any((owned_user.get("rate") or {}).get(key) for key in ("download_bps", "upload_bps")):
            raise RuntimeError("TEMPORARY_ACCOUNT_HAS_A_RATE_CAP")
        print("TEMPORARY_ACCOUNT_CREATED=PASS", flush=True)
        if saved["ingress_endpoints"].get(role) != expected_exit:
            raise RuntimeError("PRODUCTION_INGRESS_CHANGED")
        run_probe(admin, account_id, expected_exit, listen_port)
    finally:
        state = admin.api("/api/control")
        owned = [user for user in state["users"] if user.get("name") == username]
        if owned:
            if len(owned) != 1 or owned[0].get("username") not in (None, username) or owned[0].get("is_admin_account") is not False:
                raise RuntimeError("TEMPORARY_ACCOUNT_RETIREMENT_SCOPE_MISMATCH")
            account_id = str(uuid.UUID(owned[0]["id"]))
            state = admin.api("/api/control", {"operation": "account.delete", "data": {"user_id": account_id}})
            if any(user["id"] == account_id and user.get("username") for user in state["users"]):
                raise RuntimeError("TEMPORARY_ACCOUNT_RETIREMENT_UNCONFIRMED")
            print("TEMPORARY_ACCOUNT_RETIRED=PASS", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        code = str(error)
        if not isinstance(error, RuntimeError) or not re.fullmatch(r"[A-Z0-9_]{1,80}", code):
            code = type(error).__name__
        print("FLCLASH_IMPORT_OBSERVATION=" + code, flush=True)
        sys.exit(1)
