"""Read-only AWS enumeration through the local CloudFox binary and profile."""

import re
import subprocess

from .base import ToolResult, check_binary, run

_VALID_PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")

def _scan_module(target: str, module: str, label: str) -> ToolResult:
    profile = str(target or "").strip()
    if not _VALID_PROFILE.fullmatch(profile):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="Enter a valid local AWS CLI profile name, such as audit-readonly.")
    if not check_binary("cloudfox"):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox is not installed. Use the Install action to fetch the official Windows release.")
    cmd = ["cloudfox", "aws", module, "--profile", profile]
    try:
        proc = run(cmd, timeout=240)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error=f"AWS {label} exceeded 240 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox could not be started. Check the local installation and AWS CLI profile.")
    output = proc.stdout or ""
    return ToolResult(tool="cloudfox", target=profile, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"CloudFox exited with code {proc.returncode}.") if proc.returncode else "")

def scan_permissions(target: str) -> ToolResult:
    return _scan_module(target, "permissions", "IAM permission mapping")

def scan_role_trusts(target: str) -> ToolResult:
    return _scan_module(target, "role-trusts", "role-trust enumeration")

def scan_resource_trusts(target: str) -> ToolResult:
    return _scan_module(target, "resource-trusts", "resource-trust enumeration")

def scan_endpoints(target: str) -> ToolResult:
    return _scan_module(target, "endpoints", "public endpoint enumeration")

def scan_network_ports(target: str) -> ToolResult:
    return _scan_module(target, "network-ports", "cloud network-port enumeration")


def scan_eks(target: str) -> ToolResult:
    return _scan_module(target, "eks", "EKS cluster inventory")

def scan_ecr(target: str) -> ToolResult:
    return _scan_module(target, "ecr", "ECR repository inventory")

def scan_principals(target: str) -> ToolResult:
    return _scan_module(target, "principals", "IAM principal inventory")


def scan_access_keys(target: str) -> ToolResult:
    return _scan_module(target, "access-keys", "IAM access-key metadata inventory")

def scan_orgs(target: str) -> ToolResult:
    return _scan_module(target, "orgs", "AWS Organizations account inventory")

def scan_buckets(target: str) -> ToolResult:
    return _scan_module(target, "buckets", "bucket inventory")

def scan_codebuild(target: str) -> ToolResult:
    return _scan_module(target, "codebuild", "CodeBuild project inventory")

def scan_databases(target: str) -> ToolResult:
    return _scan_module(target, "databases", "RDS database inventory")

def scan_ecs_tasks(target: str) -> ToolResult:
    return _scan_module(target, "ecs-tasks", "ECS task inventory")

def scan_elastic_network_interfaces(target: str) -> ToolResult:
    return _scan_module(target, "elastic-network-interfaces", "elastic network interface inventory")

def scan_filesystems(target: str) -> ToolResult:
    return _scan_module(target, "filesystems", "EFS and FSx filesystem inventory")

def scan_instances(target: str) -> ToolResult:
    return _scan_module(target, "instances", "EC2 instance inventory")

def scan_inventory(target: str) -> ToolResult:
    return _scan_module(target, "inventory", "AWS account inventory")

def scan_lambda(target: str) -> ToolResult:
    return _scan_module(target, "lambda", "Lambda function inventory")

def scan_outbound_assumed_roles(target: str) -> ToolResult:
    return _scan_module(target, "outbound-assumed-roles", "outbound assumed-role inventory")

def scan_ram(target: str) -> ToolResult:
    return _scan_module(target, "ram", "AWS RAM shared-resource inventory")

def scan_route53(target: str) -> ToolResult:
    return _scan_module(target, "route53", "Route 53 DNS record inventory")

def scan_tags(target: str) -> ToolResult:
    return _scan_module(target, "tags", "AWS resource tag inventory")

def scan_workloads(target: str) -> ToolResult:
    return _scan_module(target, "workloads", "AWS compute workload and role inventory")

def scan_ds(target: str) -> ToolResult:
    return _scan_module(target, "ds", "AWS Directory Service inventory")

def scan_sns(target: str) -> ToolResult:
    return _scan_module(target, "sns", "SNS topic and policy metadata")

def scan_sqs(target: str) -> ToolResult:
    return _scan_module(target, "sqs", "SQS queue and policy metadata")

def scan_secrets(target: str) -> ToolResult:
    return _scan_module(target, "secrets", "secret metadata inventory only")

def scan_cape(target: str) -> ToolResult:
    return _scan_module(target, "cape", "CloudFox cross-account privilege path analysis")

def scan_pmapper(target: str) -> ToolResult:
    return _scan_module(target, "pmapper", "local PMapper privilege graph analysis")
