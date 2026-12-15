"""Shared HTTP and probe helpers. Trusted CI enrollment lives in test_account."""
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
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
    if not re.fullmatch(rf"/api/flclash/import/{re.escape(str(profile_id))}/[A-Za-z0-9_-]{{43}}/profile\.yaml", parts.path):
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


# Legacy benchmark modules also export measurement helpers used by v0.9.5.
# Keep them importable but never allocate a peer via their old CLI paths.
def issued_profile(admin, account_id, *, automatic=False):
    raise RuntimeError("DISPOSABLE_FLCLASH_ENROLLMENT_RETIRED")


def main(run_probe=None, *, quota_bytes=None, primary_only=False):
    raise RuntimeError("DISPOSABLE_FLCLASH_ENROLLMENT_RETIRED")


if __name__ == "__main__":
    sys.exit("DISPOSABLE_FLCLASH_ENROLLMENT_RETIRED")
