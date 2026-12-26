# OPOSITE Red Team Catalogue Audit
Date: 2026-12-26
Base: `main` at `c11e92c05ea091b0ab16451366c4b570c2e5a087`
Working branch: `feat/150-red-team-catalogue-2026-12-26`

## Verified baseline

The current `engine/registry.py` registers 106 logical tools:

| Tier | Registered | Target |
|---|---:|---:|
| Standard | 50 | 50 |
| Pro | 35 | 50 |
| Pro Max | 21 | 50 |
| **Total** | **106** | **150** |

The current registry already contains a meaningful offensive-testing core: network/service discovery, subdomain and DNS enumeration, web/API testing, injection testing, directory and endpoint discovery, exposure validation, SMB/AD enumeration, Kerberos auditing, and controlled password/hash auditing.

However, the registry also counts multiple posture/compliance/static-analysis tools as catalogue entries. Those may be useful security engineering tools, but they do not meet the stated requirement that every catalogue slot be an offensive/Red Team capability. They must not be retained merely to preserve the current count.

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

- Audit baseline: current working-branch registry fetched and reviewed; baseline counts remain 50 Standard, 35 Pro, 21 Pro Max.
- Source-code changes: none in this audit commit.
- Runtime tests: not run in this environment.
- Next engineering step: rebuild the adapter inventory from the exact branch tree, inspect adapter behavior and installer paths, then implement one coherent tranche with parser, Studio, MCP and tests together.
