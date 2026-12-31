# OPOSITE tool-runtime verification

OPOSITE's runtime lab tests actual executables against disposable targets. It is backend/CI infrastructure, not a desktop UI feature. The suite does not scan public third-party systems.

## Run before pushing

The local pre-push hook is opt-in for each checkout. Install it from the repository root:

    py -3 scripts/install_pre_push_hook.py

By default, every push runs the focused tool-wiring, GUI-operation, tool-availability, and lab-manifest tests plus registry validation. Docker is not required for this fast pre-push gate.

To opt into the full Docker lab on a local push, set OPOSITE_FULL_LAB=1 for that push. In PowerShell:

    $env:OPOSITE_FULL_LAB = "1"; git push

In Git Bash or Linux:

    OPOSITE_FULL_LAB=1 git push

The full Docker-backed lab also runs in GitHub Actions for relevant pull requests, using the same Python runner.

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
- Target containers, individually named scanner containers, and the temporary network are removed and checked after each run. If a scanner times out, the runner force-removes its named container before attempting to remove the network.

## Current coverage and next profiles

The real integration cases exercise Nmap TCP connect scanning, WhatWeb fingerprinting, ProjectDiscovery httpx probing, HTTP security-header checks with shcheck, WAF fingerprinting with wafw00f, Katana same-origin crawling, and Nikto's restricted safe-baseline checks against Juice Shop. The isolated web fixture also supports a bounded depth-one Photon crawl; DNS, Wayback, and update modes are deliberately disabled. Retire.js scans a synthetic jQuery 1.8.3 source banner using a local copy of the vulnerability database, so the case makes no external advisory requests. The DNS toolkit case resolves only the Juice Shop Docker alias through the isolated network's embedded DNS service, reading its one-host input from a read-only fixture mount. Additional local web cases exercise Naabu's TCP-connect port discovery, ffuf's discovery of known Juice Shop routes from a tiny read-only wordlist, and Nuclei's custom HTTP matcher against the local Juice Shop title. Cases may combine a local target alias with a read-only fixture mount when a scanner needs both. Source-code and infrastructure scanners use a small synthetic fixture directory mounted read-only into each scanner container; those cases do not need public services or credentials. The local Go fixture exercises Gosec's SQL-concatenation rule, while the Node.js fixture passes request-controlled data into eval for njsscan's semantic rule. The final tools image also retains the pinned Go runtime because Gosec uses `go list` when analyzing local packages; the final-stage image smoke test verifies `go version`. Scanner-specific accepted exit codes let a tool report a finding without being mislabeled as a process failure. Multiple target profiles are supported, with profile-specific digest-pinned images and readiness checks; each case selects its own profile. The manifest is checked against the live tool registry, so renamed tools, changed binary mappings, stale cases, duplicate case IDs, paused tools, and non-lab destinations fail validation.

Secret-scanning cases store placeholders only. The runner copies the fixture into a temporary directory and generates random AWS-shaped dummy values at runtime, then removes that directory after each test. Gitleaks redacts output and is required to return its documented finding exit code; TruffleHog runs with verification and update checks disabled. Raw scanner output is withheld from CI artifacts. No credential values are committed or validated against a live account. The report enumerates every registered tool and lists tools without a dedicated real lab case as not yet tested. The TLS profile creates a short-lived self-signed certificate and a local HTTPS server inside the private Docker network. SSLScan and SSLyze inspect only that fixture. The SMTP fixture exposes synthetic VRFY responses, the FTP fixture provides a local test banner, and the SMB fixture exposes an anonymous read-only Impacket share. Their scanners only reach private Docker aliases. A separate disposable SMTP fixture exposes only synthetic VRFY responses and an HTTP health endpoint; smtp-user-enum tests a committed synthetic username list, never real accounts. Additional isolated profiles are needed for Windows host auditing, Active Directory, SQL Server, Android, cloud APIs, and external OSINT services. A tool must not be marked verified until its own suitable target and expected-result test has been implemented and run.
