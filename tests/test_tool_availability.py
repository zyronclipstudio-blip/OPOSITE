"""Safety checks for local-only and repository-backed tools."""

from engine.adapters.base import LOCAL_ONLY_BINARIES, _service_url_for_binary
from backend.workspace_uploads import REPO_FILE_TOOLS, REMOTE_REPO_TOOLS


def test_user_credentials_and_machine_resources_never_route_to_cloud_workers():
    expected = {
        "cloudsplaining",
        "kube-bench",
        "ldapdomaindump",
        "secretsdump.py",
        "bloodhound-python",
        "GetUserSPNs.py",
        "docker-bench-security.sh",
        "prowler",
        "scout",
        "changeme",
    }
    assert expected.issubset(LOCAL_ONLY_BINARIES)
    for binary in expected:
        assert _service_url_for_binary(binary) == ""


def test_only_trufflehog_accepts_a_remote_repository_url():
    assert REPO_FILE_TOOLS == {"secret_scan", "verified_secret_scan"}
    assert REMOTE_REPO_TOOLS == {"verified_secret_scan"}

def test_cloud_inventory_excludes_local_only_and_deferred_tools():
    from tools_service.check_image_inventory import classify_inventory

    expected = {
        "network_scan": "nmap",
        "iam_scan": "cloudsplaining",
        "default_creds_scan": "changeme",
    }
    inventory = {
        "available": {
            "network_scan": "/usr/bin/nmap",
            "iam_scan": "/usr/local/bin/cloudsplaining",
        },
        "missing": [{"tool": "default_creds_scan", "binary": "changeme"}],
    }

    summary = classify_inventory(expected, inventory)

    assert set(summary["hosted_expected"]) == {"network_scan"}
    assert set(summary["hosted_available"]) == {"network_scan"}
    assert [item["tool"] for item in summary["local_only"]] == ["iam_scan"]
    assert [item["tool"] for item in summary["deferred"]] == ["default_creds_scan"]
    assert summary["unexpected"] == []
