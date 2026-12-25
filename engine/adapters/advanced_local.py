"""Local-only Cyber Advanced adapters. No remote target or shell execution."""
import os
import subprocess
from pathlib import Path
from .base import ToolResult

ADVANCED_TOOL_CONFIGS = {
    "sbom_scan": "syft",
    "image_vulnerability_scan": "grype",
    "go_vulnerability_scan": "govulncheck",
    "terraform_policy_scan": "terrascan",
    "kubernetes_manifest_scan": "kube-linter",
    "kubernetes_schema_scan": "kubeconform",
    "kubernetes_security_scan": "kubescape",
    "policy_test_scan": "conftest",
    "dockerfile_lint_scan": "hadolint",
    "container_image_audit": "dockle",
    "container_layer_scan": "dive",
    "sbom_validate_scan": "cyclonedx",
    "sbom_generate_scan": "cdxgen",
    "github_actions_scan": "actionlint",
    "github_workflow_security_scan": "zizmor",
    "python_lint_scan": "ruff",
    "python_quality_scan": "pylint",
    "python_type_scan": "mypy",
    "python_typecheck_scan": "pyright",
    "javascript_lint_scan": "eslint",
    "javascript_quality_scan": "biome",
    "format_check_scan": "prettier",
    "shell_security_scan": "shellcheck",
    "shell_format_scan": "shfmt",
    "yaml_lint_scan": "yamllint",
    "markdown_lint_scan": "markdownlint-cli2",
    "secret_history_scan": "detect-secrets",
    "secret_exposure_scan": "ggshield",
    "terraform_lint_scan": "tflint",
    "kubernetes_score_scan": "kube-score",
    "helm_chart_scan": "helm",
    "kustomize_build_scan": "kustomize",
    "makefile_lint_scan": "checkmake",
    "source_security_scan": "devskim",
    "rust_dependency_audit": "cargo-audit",
    "rust_policy_scan": "cargo-deny",
    "rust_unsafe_scan": "cargo-geiger",
    "python_dependency_audit": "pip-audit",
    "python_package_safety_scan": "safety",
    "php_static_analysis": "phpstan",
    "php_code_sniff_scan": "phpcs",
    "php_security_analysis": "phan",
    "go_license_audit": "go-licenses",
    "iac_security_scan": "kics",
}
COMMANDS = {"syft":["syft","dir:{target}","-o","table"],"grype":["grype","dir:{target}"],"govulncheck":["govulncheck","./..."],"terrascan":["terrascan","scan","-d","{target}"],"kube-linter":["kube-linter","lint","{target}"],"kubeconform":["kubeconform","-summary","{target}"],"kubescape":["kubescape","scan","{target}"],"conftest":["conftest","test","{target}"],"hadolint":["hadolint","{target}"],"dockle":["dockle","{target}"],"dive":["dive","--ci","{target}"],"cyclonedx":["cyclonedx","validate","--input-file","{target}"],"cdxgen":["cdxgen","-o","{target}/bom.json","{target}"],"actionlint":["actionlint"],"zizmor":["zizmor",".github/workflows"],"ruff":["ruff","check","{target}"],"pylint":["pylint","{target}"],"mypy":["mypy","{target}"],"pyright":["pyright","{target}"],"eslint":["eslint","{target}"],"biome":["biome","check","{target}"],"prettier":["prettier","--check","{target}"],"shellcheck":["shellcheck","{target}"],"shfmt":["shfmt","-d","{target}"],"yamllint":["yamllint","{target}"],"markdownlint-cli2":["markdownlint-cli2","{target}"],"detect-secrets":["detect-secrets","scan","{target}"],"ggshield":["ggshield","secret","scan","path","{target}"],"tflint":["tflint","--chdir","{target}"],"kube-score":["kube-score","score","{target}"],"helm":["helm","lint","{target}"],"kustomize":["kustomize","build","{target}"],"checkmake":["checkmake","{target}"],"devskim":["devskim","analyze","--source-code","{target}"],"cargo-audit":["cargo","audit"],"cargo-deny":["cargo","deny","check"],"cargo-geiger":["cargo","geiger"],"pip-audit":["pip-audit","-r","{target}/requirements.txt"],"safety":["safety","scan","--target","{target}"],"phpstan":["phpstan","analyse","{target}"],"phpcs":["phpcs","{target}"],"phan":["phan","--directory","{target}"],"go-licenses":["go-licenses","check","./..."],"kics":["kics","scan","-p","{target}"]}

def make_local_adapter(binary):
    template = COMMANDS[binary]
    def scan(target, options=None):
        if os.environ.get("OPOSITE_LOCAL_ONLY", "").strip().lower() not in {"1", "true", "yes"}:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="This tool runs only inside OPOSITE local desktop or local MCP mode. No files were sent to a server.")
        if options:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="Extra command options are not supported.")
        raw = str(target or "").strip().strip('"')
        if not raw or "\n" in raw or "\r" in raw:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="Choose a local project folder or file.")
        path = Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
        image_tool = binary in {"dockle", "dive"}
        if image_tool:
            # Require a locally present image so no implicit registry pull can occur.
            try:
                inspect = subprocess.run(["docker", "image", "inspect", raw], capture_output=True, text=True, timeout=20, shell=False)
            except Exception:
                inspect = None
            if inspect is None or inspect.returncode != 0:
                return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="That image is not available in the local Docker daemon. OPOSITE will not pull remote images automatically.")
            local_target, cwd = raw, None
        else:
            if not path.exists():
                return ToolResult(tool=binary, target=target, ok=False, raw_output="", error=f"Local path not found: {raw}")
            local_target = str(path)
            cwd = local_target if path.is_dir() else str(path.parent)
        if binary in {"govulncheck", "cargo-audit", "cargo-deny", "cargo-geiger", "go-licenses", "pip-audit"} and not path.is_dir():
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="This tool requires a local project folder.")
        if binary in {"cyclonedx", "hadolint", "shellcheck", "shfmt", "checkmake"} and not path.is_file():
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="Select the specific input file this tool checks.")
        if binary == "pip-audit" and not (path / "requirements.txt").is_file():
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error="The selected project folder must contain requirements.txt.")
        argv = [part.replace("{target}", local_target) for part in template]
        try:
            result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=240, shell=False)
        except FileNotFoundError:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error=f"{binary} is not installed. Use the official source shown by OPOSITE.")
        except subprocess.TimeoutExpired:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error=f"{binary} exceeded the 240-second timeout.")
        except Exception as exc:
            return ToolResult(tool=binary, target=target, ok=False, raw_output="", error=f"{binary} could not run: {exc}")
        output = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
        findings = [line.strip() for line in output.splitlines() if line.strip()][:200] or ["No findings were reported."]
        ok = result.returncode in (0, 1)
        return ToolResult(tool=binary, target=target, ok=ok, raw_output=output, findings=findings, error="" if ok else f"{binary} exited with code {result.returncode}.")
    return scan
