"""
Desktop licence verification.

The public beta currently makes released Standard and Pro tools available
without a licence key or payment. This small client remains for future paid-tier
verification. It sends keys only in an HTTPS POST body to the Railway API.
No payment or card details are handled by the desktop app.
"""

import json
import urllib.request
import urllib.error

from gui import theme

_SITE_ORIGIN = "https://oposite-production-390b0051.up.railway.app"
_VERIFY_URL = f"{_SITE_ORIGIN}/api/license/verify"


def verify_key(license_key: str) -> tuple[bool, str]:
    """
    Calls the Railway API to check a licence key.
    Returns (ok, message). On success, also unlocks the matching
    tier(s) locally via theme.set_unlocked_tiers().
    """
    license_key = license_key.strip()
    if not license_key:
        return False, "Enter a license key first."

    try:
        payload = json.dumps({"license_key": license_key}).encode("utf-8")
        req = urllib.request.Request(
            _VERIFY_URL,
            data=payload,
            headers={
                "User-Agent": "OPOSITE-desktop",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False, "That license key isn't recognized."
        return False, f"Couldn't reach the license server (HTTP {e.code}). Try again shortly."
    except Exception:
        return False, "Couldn't reach the license server - check your internet connection."

    if not data.get("valid"):
        return False, data.get("reason", "That license key isn't valid.")

    tier = data.get("tier", "")
    # Pro Max is intentionally deferred; only the current Pro tier can
    # be activated by this release.
    if tier != "pro":
        return False, "That license tier is not available in this release."

    unlocked = set(theme.get_unlocked_tiers())
    unlocked.add("standard")
    unlocked.add("pro")
    theme.set_unlocked_tiers(sorted(unlocked))
    theme.set_license_key(license_key)

    return True, "Unlocked! Pro tools are now available."
