# OPOSITE Red Team Catalogue Audit
Date: 2026-12-26
Base: `main` at `c11e92c05ea091b0ab16451366c4b570c2e5a087`
Working branch: `feat/150-red-team-catalogue-2026-12-26`

## Verified baseline

The original branch baseline registered 106 Standard tools. The current working branch registers 156 logical tools:

| Tier | Registered | Public-beta access |
|---|---:|---|
| Standard | 106 | Free |
| Pro | 50 | Free |
| Pro Max | 0 | Not released |
| **Total** | **156** | **156 released tools** |

All 106 tools from the previous catalogue remain in Standard. The public beta makes all 106 Standard and 50 Pro tools free for testing and feedback. Pro Max is deferred and must remain inaccessible. No catalogue growth target is active for this beta.

The current registry already contains a meaningful offensive-testing core: network/service discovery, subdomain and DNS enumeration, web/API testing, injection testing, directory and endpoint discovery, exposure validation, SMB/AD enumeration, Kerberos auditing, and controlled password/hash auditing.

However, the registry also counts multiple posture/compliance/static-analysis tools as catalogue entries. Those may be useful security engineering tools, but they do not meet the stated requirement that every catalogue slot be an offensive/Red Team capability. They must not be retained merely to preserve the current count.

## First paid-tier integration: WSHawk

- Tier: Pro.
- Capability: WebSocket endpoint security assessment, distinct from the existing HTTP-only scan adapters.
- Upstream: https://github.com/regaan/wshawk
- Windows support: upstream publishes Windows desktop packages; the OPOSITE installer path uses the documented Python CLI package.
- Invocation: `wshawk <ws:// or wss:// endpoint>`; OPOSITE passes only the validated endpoint and no user-supplied flags.
- Safety: parser marks the operation active; Guardian requires the exact endpoint to be in authorized scope and asks for confirmation. The adapter rejects non-WebSocket URLs and embedded URL credentials.
- Verification: local targeted suite passed 18 tests and 655 subtests; a direct parser check resolved the sample phrase to `websocket_scan`, preserved the endpoint, and classified it as active.
- Limitation: this verifies the adapter contract and parser wiring, not a live WSHawk scan. The WSHawk executable was not installed or run in this environment.

## Registered tools requiring classification or replacement

The following current entries are primarily defensive posture, hygiene, or code-quality checks and should be removed from the Red Team catalogue or replaced with genuine authorised assessment capabilities after dependency review:

- `secret_scan` (Gitleaks repository secret hygiene)
- `tls_scan`, `quick_tls_scan`, `cert_scan`, `ssl_grade_scan`, `dnssec_scan`, `security_grade_scan` (configuration/posture checks; retain only if explicitly framed as adversarial validation and implemented accordingly)
- `headers_scan` (security-header posture)
- `dependency_scan`, `python_code_scan`, `go_code_scan`, `node_code_scan`, `ruby_code_scan`, `code_scan` (dependency/static code analysis)
- `container_scan`, `docker_host_scan`, `k8s_compliance_scan`, `cloud_config_scan`, `iam_risk_scan`, `iac_scan` (configuration/compliance posture)
- `security_grade_scan` (external grade/report rather than an offensive test)

This is a preliminary classification based on the registry's adapter names and tool purpose. Each adapter's actual behavior must be inspected before any removal or replacement. No existing entry should be deleted as part of this audit.

## Adapter-module inventory correction

The earlier 21-module candidate list was generated from a repository-tree snapshot and is not reliable as a current unreferenced-module list. A direct fetch of the current working-branch `engine/registry.py` confirms that several names previously listed as candidates are already imported and registered, including `theharvester`, `getuserspns`, `git_dumper`, `gobuster_vhost`, `graphql_cop`, `ikescan`, `kiterunner`, and `smtpuserenum`. Do not use the earlier 21-module list to plan additions. Rebuild the inventory from the exact branch tree before selecting any unregistered adapters.

## Known integration requirements

Every catalogue entry must have all applicable pieces, not just a registry label:

1. A real adapter that invokes a legitimate upstream tool or a documented in-process implementation.
2. An accurate executable/binary mapping and supported-platform installation path, using official upstream release/package sources.
3. A strict plain-English parser phrase that resolves to exactly one registered tool and preserves the target.
4. A Studio operation label that maps back through the canonical parser.
5. MCP discovery/approval exposure, excluding file-workspace tools and paused tools according to existing policy.
6. Help text with a usable English example.
7. Scope/authorization enforcement, safe defaults, timeouts and rate limits appropriate to the operation.
8. Tests for registry coverage, parser round-trips, installer metadata, Studio mapping, MCP mapping, adapter argument safety and failure handling.

A registered name or successful import is not proof that the underlying executable is installed, the adapter works, or a scan has been tested.

## Known prior regression

The earlier 44-entry branch was not merged. Its additional entries were mainly linting, compliance, dependency and configuration-audit operations, and its CI failed because MCP request specs and Studio single-mode mappings were missing. That branch is not a valid shortcut to the offensive catalogue.

## Implementation rule

Do not merge or deploy from this branch. Do not delete existing catalogue entries without preserving a reviewed replacement plan. Additions must be genuinely offensive/recon/validation capabilities, safe for explicitly authorised targets, and must pass CI before being described as complete.

## Current status

- Verified tier assignment: 106 Standard, 50 Pro, 0 Pro Max (156 total).
- Pro entries: WSHawk WebSocket assessment; Certipy AD CS vulnerable-template discovery; BloodyAD writable-object discovery; BloodyAD trust enumeration; CloudFox IAM permissions, role trusts, resource trusts, public endpoints, network ports, EKS clusters, ECR repositories, IAM principals, access-key metadata and Organizations accounts; SharpHound DC-only Active Directory collection; New CloudFox Pro modules: bucket, CodeBuild, RDS database, ECS task, network-interface, EFS/FSx filesystem, EC2 instance, account inventory, Lambda, outbound assumed-role, RAM share, Route 53, resource-tag, workload, Directory Service, SNS, SQS, secret-metadata, cross-account path and PMapper graph analysis; bounded local WinPEAS system/user inventory; single-host Snaffler SMB file discovery; Impacket Kerberos delegation discovery; SQLRecon SQL Server instance, database, user, SPN, linked-server, audit, RPC, privilege and impersonation-permission enumeration.
- The twenty-six previously integrated Pro entries have registry adapters, binary mappings, Windows-compatible installation paths, strict English phrases, topic/help text, Studio labels, MCP exposure through the dynamic registry, local-only credential handling, and regression tests. This batch adds 20 additional CloudFox AWS inventory and attack-path analysis modules: buckets, CodeBuild, databases, ECS tasks, network interfaces, filesystems, EC2 instances, account inventory, Lambda, outbound assumed roles, RAM shares, Route 53, resource tags, workloads, Directory Service, SNS, SQS, secret metadata, cross-account path analysis, and local PMapper graph analysis. Each uses the selected local AWS CLI profile, is read-only, and does not retrieve secret values or resource contents.
- Certipy and BloodyAD require an existing local Kerberos ticket cache. CloudFox uses a named local AWS CLI profile. No passwords or bearer tokens are passed on command lines; no directory modifications, certificate requests, role assumption, or shared-worker execution are exposed. WinPEAS is restricted to local systeminfo/userinfo checks and does not run credential searches or remote/domain collection. Snaffler is restricted to one explicitly scoped host, uses no file-copy option, and can print sensitive matching snippets. Impacket delegation discovery uses an existing local Kerberos cache and only queries LDAP. SQLRecon exposes only Info, Links and Impersonate enumeration modules; it uses the current Windows token where authentication is needed and does not execute SQL commands or impersonate identities.
- Upstream project metadata checked 2026-12-26: Certipy, BloodyAD, CloudFox, SharpHound, PEASS-ng, Snaffler, Impacket and SQLRecon are non-archived and have recent commits/releases. AzureHound was not integrated because its documented JWT option would expose a bearer token in the child-process argument list.
- Focused Pro/catalogue/parser/Studio/tier tests previously passed: 82 passed, 861 subtests. The new 20-module batch has regression tests added but has not yet been executed in this environment. A broader selected suite passed 88 tests, 864 subtests, with the known unrelated download-page test deselected; that test expects the latest portable ZIP URL while `site/pages/download.js` pins v1.368.
- Live scans were not run: the external binaries and authorized test environments are not installed/provisioned here. Adapter argument, parser, installer metadata, license-gate and failure-path tests were run.
- Pro #48: Objection Android runtime Activity enumeration. Upstream: https://github.com/sensepost/objection. Latest checked release 1.12.5 (2026-06-02); latest upstream commit 2026-10-27; GPL-3.0. Installed separately through the upstream Python package (Python 3.11+), not bundled into OPOSITE. The adapter attaches only to a package already running on a locally USB-connected Android device and invokes the fixed read-only `android hooking list activities` command; it does not enable network mode, spawn an app, accept scripts, or expose arbitrary Objection commands. Live device execution was not run because no authorized Android device/Frida test target is provisioned.
- Pro #49: Crassus Windows local privilege-escalation trace analysis. Upstream: https://github.com/vu-ls/Crassus (MIT; updated 2026-12-21). Windows-only precompiled `Crassus.exe`; accepts one user-selected local Process Monitor `.PML` file. It checks privileged-process DLL loading and writable-path opportunities, writes `results.csv` and generated source templates into an isolated local report folder, and never compiles or executes the generated source. The adapter is local-only and uses a 600-second timeout. Eight focused adapter tests passed against a local working snapshot; the upstream executable itself was not installed or run.
- Pro #50: ConfigManBearPig 2.0 SCCM/MECM attack-path collection. Upstream: https://github.com/SpecterOps/ConfigManBearPig (Apache-2.0; official release v2.0.4; main commit 231575ae0c3ddab485f8aeae3d907c9e6af173be, committed 2026-10-07). Requires system Python 3.13/3.14 and OpenHound; Windows current-user Kerberos/SSPI authentication is supported. OPOSITE exposes only `collect sccm ... --run-all --dc-only`, forcing LDAP/DNS discovery against the authorized domain controller and skipping all per-host probing. It stores BloodHound OpenGraph output locally and never uploads it. The adapter is local-only, uses no credential arguments, and has a 1,800-second timeout. Adapter tests are added; runtime installation and live AD collection have not been run.
- Public-beta decision (2026-12-28): release the existing 106 Standard and 50 Pro tools free for testing and user feedback. Pro Max remains deferred, with zero registered tools and no access. Do not add catalogue entries or begin paid-tier work as part of this beta.
- No merge, main-branch change, or deployment was performed.


## Hosted worker egress gate (2026-12-28)
- Railway's current outbound-network documentation describes static outbound IPs and optional IPv6, not destination restrictions. Railway's own technical response says outbound connections to private, loopback, link-local and metadata-style addresses are not blocked by default and recommends filtering resolved IPv4/IPv6 addresses at connection time. References: https://docs.railway.com/networking/outbound-networking and https://station.railway.com/questions/technical-clarification-outbound-ipv6-80095c60
- The hosted tools worker now fails closed unless `OPOSITE_REMOTE_EGRESS_FILTER_VERIFIED=1` is explicitly set by an operator after verifying an independent, process-tree-wide egress filter. The flag is an acknowledgement only; it is not a firewall and must never be enabled on Railway without a separate enforced filter.
- While the gate is off, `/execute` returns HTTP 503 and `/has-tool` reports tools unavailable. Local Windows desktop execution is unaffected.
- Production Railway was inspected read-only on 2026-12-28: the `oposite-tools` and `oposite-backend` latest deployments were FAILED, and the tools service had no public domain. No Railway configuration or deployment was changed.
- A Windows CI step now installs the supported package-based Pro CLIs in an isolated virtual environment and runs only `--help` smoke tests for Certipy, BloodyAD, Objection and Impacket's `findDelegation.py`. It does not use credentials or contact targets. The remaining standalone Pro executables still require separately provisioned Windows binaries and authorised lab fixtures.

- Impacket Windows packaging fix: v0.13.1 installs `findDelegation.py` as a plain script from its `examples/*.py` files; it does not guarantee a `.exe` launcher. OPOSITE now resolves that adjacent script through the same Python interpreter that owns pip. Windows CI validates its real `--help` startup independently of Certipy, BloodyAD and Objection.


## Windows Pro runtime/install review (2026-12-28)

- Corrected the WinPEAS binary identity to the exact official any-CPU release asset, `winPEASany_ofs.exe`. The adapter, registry binary map, local-only routing list and installer use the same name; the installer prefers an exact matching Windows release asset instead of arbitrarily selecting another executable from the release.
- Added WSHawk to the isolated Windows CLI startup smoke tests. The smoke test invokes only `--help`; it does not connect to a WebSocket endpoint.
- ConfigManBearPig/OpenHound requires system Python 3.13 or 3.14 plus `uv`. OPOSITE's bundled desktop interpreter is Python 3.11, so the generic pip/GitHub release installer must not claim it can install this tool. The Install flow now states the external runtime prerequisite; the adapter retains the documented `uv tool install openhound --with configmanbearpig --prerelease=allow` command.
- Crassus remains a manual official-binary install from its upstream `binaries` directory; that URL is a repository folder, not a GitHub Releases endpoint. OPOSITE does not automatically execute or build its generated proxy-DLL templates.
- Windows CI now also downloads pinned official CloudFox v2.0.5, SharpHound v2.18.0, Snaffler v1.0.244, SQLRecon v4.0 and WinPEAS releases and verifies their published SHA-256 digests. It runs only the documented help screens for CloudFox, SharpHound and Snaffler; SQLRecon and WinPEAS are hash-verified but not executed in CI.
- These changes validate local installation metadata and CLI startup only. They do not claim live AD, AWS, SCCM, SMB, SQL Server, Android or ProcMon fixture execution. Those require user-owned lab resources and credentials that are not present in CI.


## Free public beta release gate (2026-12-28)

- Access policy: all 106 Standard and 50 Pro tools are free during the public beta; no license key or payment is required. Pro Max is not released and remains locked.
- Automated verification on branch head `ad9a39571ea1cd3b51dfd269471ad99aa84f373c`: Python safety checks, Windows desktop build, MCP authentication tests, integrations UI build, migration security checks, website build, backend image build, tools image build, ZAP tools image build, and malware scan all completed successfully.
- Windows workflow artifacts were produced for this exact commit: `OPOSITE-Setup.exe` and `OPOSITE-Portable.zip`. Artifact creation does not establish that the installer was manually launched or visually inspected.
- Registry integrity tests assert 156 registered tools, 106 Standard, 50 Pro, and zero Pro Max. Free-beta tests assert Standard and Pro unlock without a license and Pro Max remains locked. Tool-wiring tests assert help/example/parser/Studio coverage and installer/prerequisite metadata for each Pro tool.
- Runtime validation remains incomplete: external scanner binaries and the necessary authorized AD, AWS, SCCM, SMB, SQL Server, Android, and ProcMon fixtures are not provisioned in CI. Mocked adapter tests validate argument construction and failure handling, not successful live execution.
- No external MCP client session or visual Windows UI inspection has been completed.
- No merge, release publication, Railway/Vercel deployment, or production configuration change is authorized or included.

## Active catalogue cleanup (2027-01-01)

- Removed family-style presentation: the desktop catalogue has no tool-family data model; it is presented by the existing Standard/Pro access tiers only. No family metadata or family selector was found in the current GUI or registry.
- The registry still retains all 156 adapter definitions for audit and recovery, but the active catalogue now exposes only tools with a runtime-lab case and no defensive classification.
- 96 entries are hidden from the active catalogue and blocked at registry execution. This includes all 80 entries without a runtime-lab case, plus defensive entries identified above (overlap counted once).
- The visible catalogue is currently 60 tools: 59 Standard and 1 Pro. This is a temporary verified subset, not a target count. Do not re-enable hidden tools until the upstream project, Windows/runtime path, adapter behavior, and authorized-use controls have been verified.
- The desktop Tools panel now reads from `registry.list_registered()`, rather than directly exposing every internal adapter. Tests assert the visible-catalogue boundary and direct-execution block for hidden entries.
- No adapter source was deleted, no PR was merged, and no deployment was performed. Runtime CI still needs to run against this cleanup commit.
