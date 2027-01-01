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

The full Docker-backed lab also runs in GitHub Actions for relevant branch pushes, using the same Python runner. Its status is attached to the pushed commit and appears in the associated pull request. Manual dispatch is available for deliberate full runs.

Run the suite manually:

    py -3 scripts/run_tool_runtime_lab.py

Validate the manifest and registry mapping without Docker:

    py -3 scripts/run_tool_runtime_lab.py --validate-only

Remove the local hook installed by this project:

    py -3 scripts/install_pre_push_hook.py --uninstall

The installer never overwrites a different pre-push hook.

## GitHub Actions and independent CI lanes

The tool-runtime workflow builds the actual tools image with Buildx, then invokes the same Python runner. A short-lived JSON artifact records each case's exit code, expected-result match, output excerpt, cleanup status, and catalogue coverage.

CI is divided into independent lanes so unrelated changes do not rebuild every platform and image:

| Lane | Triggered by relevant changes to |
|---|---|
| Python regression | Backend, GUI, engine, parser, reporting, Guardian, shared modules, scripts, and tests |
| Tool runtime lab | Tool adapters/registry, tools-service runtime, and lab manifest/runner |
| ZAP worker image | ZAP Dockerfile and worker configuration |
| Backend image | Root Dockerfile, backend, engine, parser, reporting, Guardian, site, and security redaction |
| Website build | `site/**` |
| MCP checks | MCP/authentication code, tests, migrations, and integration UI |
| Windows GUI smoke | GUI, engine/parser integration, assets, and GUI tests |
| Windows installer build | Installer/build scripts, updater, installer tests, and packaged MCP utilities |
| Repository malware scan | Main-branch updates; manually dispatchable on a review branch |

These workflows use branch-push path filters rather than pull-request path filters. GitHub evaluates pull-request path filters against the entire PR diff from its base, so a small follow-up commit can otherwise restart every workflow whose path matched an earlier change in the PR. Push filters evaluate the files changed in that push instead. The checks remain visible on the PR commit. Each lane also supports manual dispatch where appropriate. The repository malware scan is kept off ordinary feature-branch pushes because it scans the whole repository; run it manually before merge or let it run on main.

Docker image lanes use separate Buildx cache scopes. A tools-image change does not itself trigger the website, backend, MCP, or Windows installer lanes.

## Safety model

- Each profile uses its own digest-pinned target image, Docker DNS alias, and HTTP readiness URL. The initial profile is OWASP Juice Shop; additional service profiles can be added without changing the runner.
- Target and scanner containers share a Docker bridge created with the internal flag. No target port is published to the host and the lab network has no external route.
- Scanner containers use a read-only root filesystem, a bounded temporary filesystem, a memory/process limit, dropped Linux capabilities, and no-new-privileges. Individual cases may request a narrowly allow-listed capability; currently only the Nmap TCP-connect case requests NET_RAW, while all other cases retain a fully dropped capability set.
- Test commands are argument arrays, never shell strings. Manifest validation requires the exact executable mapped by engine/registry.py and the lab's Docker DNS alias.
- Target containers, individually named scanner containers, and the temporary network are removed and checked after each run. If a scanner times out, the runner force-removes its named container before attempting to remove the network.

## Current coverage and next profiles

The first expanded coverage batch now contains 50 cases across 49 distinct tools. It adds bounded local checks for RustScan, Dirhunt, Wapiti, Droopescan, Schemathesis, Brakeman, Trivy filesystem misconfiguration scanning, MobSFScan, and Gobuster. WPScan remains pending: its scanner refuses to run without its vulnerability database, and this isolated lab has no database/API credential. The web fixture provides synthetic OpenAPI, WordPress, and Drupal routes; Ruby on Rails and Android source fixtures are mounted read-only. These are coverage definitions, not verified passes: the report marks a tool as tested only when its executable returns an accepted exit code and its expected result is observed.

The real integration cases exercise Nmap TCP connect scanning, WhatWeb fingerprinting, ProjectDiscovery httpx probing, HTTP security-header checks with shcheck, WAF fingerprinting with wafw00f, Katana same-origin crawling, and Nikto's restricted safe-baseline checks against Juice Shop. The isolated web fixture also supports a bounded depth-one Photon crawl; DNS, Wayback, and update modes are deliberately disabled. Retire.js scans a synthetic jQuery 1.8.3 source banner using a local copy of the vulnerability database, so the case makes no external advisory requests. The DNS toolkit case resolves only the Juice Shop Docker alias through the isolated network's embedded DNS service, reading its one-host input from a read-only fixture mount. Additional local web cases exercise Naabu's TCP-connect port discovery, ffuf's discovery of known Juice Shop routes from a tiny read-only wordlist, and Nuclei's custom HTTP matcher against the local Juice Shop title. Cases may combine a local target alias with a read-only fixture mount when a scanner needs both. Source-code and infrastructure scanners use a small synthetic fixture directory mounted read-only into each scanner container; those cases do not need public services or credentials. The local Go fixture exercises Gosec's SQL-concatenation rule, while the Node.js fixture passes request-controlled data into eval for njsscan's semantic rule. The final tools image also retains the pinned Go runtime because Gosec uses `go list` when analyzing local packages; the final-stage image smoke test verifies `go version`. Scanner-specific accepted exit codes let a tool report a finding without being mislabeled as a process failure. Multiple target profiles are supported, with profile-specific digest-pinned images and readiness checks; each case selects its own profile. The manifest is checked against the live tool registry, so renamed tools, changed binary mappings, stale cases, duplicate case IDs, paused tools, and non-lab destinations fail validation.

Secret-scanning cases store placeholders only. The runner copies the fixture into a temporary directory and generates random AWS-shaped dummy values at runtime, then removes that directory after each test. Gitleaks redacts output and is required to return its documented finding exit code; TruffleHog runs with verification and update checks disabled. Raw scanner output is withheld from CI artifacts. No credential values are committed or validated against a live account. The report enumerates every registered tool and lists tools without a dedicated real lab case as not yet tested. The TLS profile creates a short-lived self-signed certificate and a local HTTPS server inside the private Docker network. SSLScan and SSLyze inspect only that fixture. The SMTP fixture exposes synthetic VRFY responses, the FTP fixture provides a local test banner, and the SMB fixture exposes an anonymous read-only Impacket share. Their scanners only reach private Docker aliases. A separate disposable SMTP fixture exposes only synthetic VRFY responses and an HTTP health endpoint; smtp-user-enum tests a committed synthetic username list, never real accounts. Additional isolated profiles are needed for Windows host auditing, Active Directory, SQL Server, Android, cloud APIs, and external OSINT services. A tool must not be marked verified until its own suitable target and expected-result test has been implemented and run.


### Batch 3: 14 additional registered tools

This batch adds local fixture coverage for template injection, GraphQL and XML endpoint checks, Joomla fingerprinting, API route discovery, anonymous SMB enumeration, offline subdomain permutations, IAM policy analysis, exposed Git metadata, command-injection probing, NoSQL endpoint handling, screenshot capture, a synthetic JWT, and reflected-parameter discovery. Results are counted only after the real tool process returns the expected evidence. Cloud-account, real Active Directory, Windows-host, and device-dependent tools remain explicitly unverified until tested in their proper environments.


### Batch 4: seven additional distinct tools

This batch adds a synthetic HTTP Basic Auth target for a tightly bounded Hydra check, offline Hashcat potfile parsing with a synthetic hash, a Paramiko-backed SSH protocol fixture, a local WebSocket echo service, a container-scoped kube-bench invocation, a minimal RDP negotiation responder, and a closed-port IKE negative-result check. The Hashcat case verifies offline hash/potfile parsing, not GPU cracking; kube-bench is explicitly container-scoped and does not certify a Kubernetes cluster. The IKE case verifies bounded no-response handling, not a live VPN finding.


The exposed-Git fixture is a real disposable bare repository with a commit and dumb-HTTP metadata. Git-dumper must retrieve repository objects from that internal fixture, not merely encounter a lone config file.


### Batch 3 runtime corrections

The 70-tool run isolated missing runtime dependencies and fixture setup. The image now builds XXEExploiter from its upstream Node CLI, retains Git for Git-Dumper, installs the Perl Encoding::BER module for RDP-Sec-Check, and includes the pinned kube-bench configuration. Hashcat receives a writable, bounded session tmpfs. Altdns now uses an explicit local wordlist; CloudSplaining writes to an existing temporary directory; Commix uses supported flags; SSH-audit treats its weak-algorithm findings as valid scan evidence while skipping the rate test. kube-bench remains a container-scope local check, not a Kubernetes cluster certification.


### Batch 5: offline dependency scanning

The dependency scanner now has a real, network-isolated runtime case. The lab generates a synthetic npm advisory database in a disposable workspace, runs OSV-Scanner in offline mode, and requires the expected synthetic advisory ID in its JSON output. The generated database and package-lock fixture are read-only inside the scanner container and are removed after the case. Adapter result handling now distinguishes vulnerability findings (exit code 1) from scanner/setup errors and invalid JSON, so a failed scan cannot be reported as clean.
