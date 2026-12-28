"""
License unlocking for Pro / Pro Max tiers.

How it works, end to end:
  1. Person clicks "Unlock Pro" / "Unlock Pro Max" in the app -> opens
     https://oposite-site.vercel.app/upgrade in their browser.
  2. They pay through Stripe Checkout on that page. Stripe's webhook
     (handled server-side on the website, never in this app) generates
     a license key and stores it in Supabase.
  3. Person copies that key back into this app's Settings window and
     taps Verify.
  4. This module calls the website's /api/license/verify endpoint,
     which checks the key against Supabase and returns which tier it
     unlocks. Nothing about payment or card details ever touches this
     app - it only ever sees "this key is valid for tier X" or not.

The unlocked tier(s) are cached in ~/.oposite/settings.json (via
gui/theme.py) so the app doesn't need to re-verify on every launch.
A person can always re-verify if they switch machines.
"""

import json
import urllib.request
import urllib.error
import urllib.parse

from gui import theme

_VERIFY_URL = "https://oposite-site.vercel.app/api/license/verify"


def verify_key(license_key: str) -> tuple[bool, str]:
    """
    Calls the website to check a license key.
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

