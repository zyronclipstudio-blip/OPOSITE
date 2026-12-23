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
import os
import urllib.request
import urllib.error
import urllib.parse

from gui import theme

# Configure this only when the approved licensing API is implemented and
# deployed. Never fall back to an obsolete hosting URL.
_VERIFY_URL = os.environ.get("OPOSITE_LICENSE_VERIFY_URL", "").strip()


def verify_key(license_key: str) -> tuple[bool, str]:
    """
    Calls the website to check a license key.
    Returns (ok, message). On success, also unlocks the matching
    tier(s) locally via theme.set_unlocked_tiers().
    """
    license_key = license_key.strip()
    if not license_key:
        return False, "Enter a license key first."
    if not _VERIFY_URL:
        return False, "Premium activation is not configured yet. Standard access remains available."

    try:
        req = urllib.request.Request(
            f"{_VERIFY_URL}?key={urllib.parse.quote(license_key, safe='')}",
            headers={"User-Agent": "OPOSITE-desktop"},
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
    unlocked = set(theme.get_unlocked_tiers())
    unlocked.add("standard")
    unlocked.add(tier)
    # Pro Max includes everything Pro has.
    if tier == "pro_max":
        unlocked.add("pro")
    theme.set_unlocked_tiers(sorted(unlocked))
    theme.set_license_key(license_key)

    label = "Pro Max" if tier == "pro_max" else tier.title()
    return True, f"Unlocked! {label} tools are now available."

