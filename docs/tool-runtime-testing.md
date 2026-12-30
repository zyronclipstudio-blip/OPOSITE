# OPOSITE tool-runtime verification

OPOSITE's runtime lab tests actual executables against disposable targets. It is backend/CI infrastructure, not a desktop UI feature. The suite does not scan public third-party systems.

## Run before pushing

The local pre-push hook is opt-in for each checkout. Install it from the repository root:

    py -3 scripts/install_pre_push_hook.py

With Docker Desktop's Linux container engine running, every subsequent git push builds the real tools_service/Dockerfile (using Docker's local cache where possible), starts the pinned lab target on an internal Docker network, runs the configured cases, and verifies cleanup. On Git Bash or Linux, use python3 instead of py -3.

Run the suite manually:

    py -3 scripts/run_tool_runtime_lab.py

Validate the manifest and registry mapping without Docker:

    py -3 scripts/run_tool_runtime_lab.py --validate-only

Remove the local hook installed by this project:

    py -3 scripts/install_pre_push_hook.py --uninstall

The installer never overwrites a different pre-push hook.

## GitHub Actions

The tool-runtime workflow builds the actual tools image with Buildx, then invokes the same Python runner. It runs for relevant pull-request changes and can also be started manually. A short-lived JSON artifact records each case's exit code, expected-result match, output excerpt, cleanup status, and catalogue coverage.

## Safety model

- Each profile uses its own digest-pinned target image, Docker DNS alias, and HTTP readiness URL. The initial profile is OWASP Juice Shop; additional service profiles can be added without changing the runner.
- Target and scanner containers share a Docker bridge created with the internal flag. No target port is published to the host and the lab network has no external route.
- Scanner containers use a read-only root filesystem, a bounded temporary filesystem, a memory/process limit, dropped Linux capabilities, and no-new-privileges. Individual cases may request a narrowly allow-listed capability; currently only the Nmap TCP-connect case requests NET_RAW, while all other cases retain a fully dropped capability set.
- Test commands are argument arrays, never shell strings. Manifest validation requires the exact executable mapped by engine/registry.py and the lab's Docker DNS alias.
- Target containers and the temporary network are removed in a finally block; cleanup is checked before the run can pass.

## Current coverage and next profiles

The initial real integration cases exercise Nmap TCP connect scanning, WhatWeb fingerprinting, ProjectDiscovery httpx probing, HTTP security-header checks with shcheck, and WAF fingerprinting with wafw00f against Juice Shop. Multiple target profiles are supported, with profile-specific digest-pinned images and readiness checks; each case selects its own profile. The manifest is checked against the live tool registry, so renamed tools, changed binary mappings, stale cases, duplicate case IDs, paused tools, and non-lab destinations fail validation.

The report enumerates every registered tool and lists tools without a dedicated real lab case as not yet tested. Additional isolated profiles are needed for Windows host auditing, Active Directory, SQL Server, Android, cloud APIs, source/configuration analysis, and external OSINT services. A tool must not be marked verified until its own suitable target and expected-result test has been implemented and run.
