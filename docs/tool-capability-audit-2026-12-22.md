# OPOSITE tool capability audit

**Audit date:** 2026-12-22  
**Catalogue:** 106 tools  
**Tier split:** Standard 50 · Pro 35 · Pro Max 21  
**Guardian risk map:** 61 passive · 36 active · 9 intrusive  
**Tools with typed operation-option contracts:** 39  
**Remaining single-mode or restricted tools:** 67

A typed operation profile is counted only when the operation is wired through the English parser, option validation, adapter, registry, GUI operation selector, and tests. A help example or a phrase in the command dictionary does not count.

The 39 figure is a **tool count**, not a count of individual operations. The browser Help panel now exposes typed choices for all 39 option-capable tools; 11 choices that previously appeared only in the desktop selector were added to the website Help panel in this pass. The browser panel contains 12 generated option matrices (546 selectable configurations) and 27 fixed option lists (82 selectable configurations). These are distinct validated option configurations, not 546 separate scanner capabilities.

The other 67 tools retain one default adapter action. Their shared 10/25/50/100 findings limit changes only how many results are displayed; it does not create another scanner operation. A universal target of 50 genuine operations for every tool is not supported by the current adapters and would require inventing modes or expanding restricted behavior. The honest maximum varies by tool.

## Studio command expansion for the remaining 67

The Studio operation picker now exposes one named, tool-specific default action for each of the 67 adapters that do not have a custom operation-options contract. Each selection resolves to that exact registered adapter and preserves its existing target handling and risk classification. These are real default operations, not invented scanner flags or new scan modes. The remaining deferred credential tool stays paused. The former phone-number OSINT entry is now a local, read-only Android configuration check that requires explicit device-side ADB authorization and a human confirmation.

A regression test checks that all 67 non-option tools have exactly one mapped Studio action, that each action routes to the selected adapter, and that made-up operation names are rejected.

## Shared result-display control added for the 67 remaining tools

All tools now expose a safe findings display cap in the desktop operation selector: 10, 25, 50, or 100 findings. The English command parser also accepts an appended phrase such as `and limit findings to 25`. This is applied after the adapter returns and does not alter scanner flags, network behavior, target scope, or Guardian checks. It is a shared presentation control, not a new scanner-specific operation profile, so the tool-specific profile count remains 39.

This gives the 67 audited tools a consistent way to bound displayed results without inventing unsupported CLI flags. The 22 active/disruptive tools still do not receive more aggressive scan modes, and the 14 local/credential-dependent/privacy-sensitive tools remain restricted or deferred for the reasons below.

## Newly added typed operation profiles

The 11 additions in this pass are:

| Tool | Added operation |
|---|---|
| `ruby_code_scan` | Brakeman confidence threshold |
| `metadata_scan` | Metagoofil document types and result limit |
| `dependency_scan` | OSV-Scanner single-lockfile mode |
| `osint_scan` | theHarvester passive source selection and result limit |
| `jslib_scan` | Retire.js CycloneDX SBOM output |
| `typosquat_scan` | dnstwist WHOIS enrichment |
| `waf_scan` | WAFW00F find-all matching signatures |
| `cloud_bucket_scan` | CloudBrute storage/app mode and provider filter |
| `screenshot_scan` | Gowitness full-page and PNG modes |
| `subdomain_permutation_scan` | AltDNS candidate generation without DNS resolution |
| `ssh_audit_scan` | ssh-audit severity filter and custom port |

The other 28 typed profiles existed before this pass.

## Remaining tools and why no extra options were added

These tools retain their existing default operation. No arbitrary flags were invented just to increase the option count.

### Single-purpose or already bounded operations (31)

`secret_scan`, `verified_secret_scan`, `history_scan`, `takeover_scan`, `cors_scan`, `cms_scan`, `redirect_scan`, `bucket_scan`, `headers_scan`, `robots_scan`, `origin_ip_scan`, `cert_scan`, `graphql_scan`, `oob_scan`, `mobile_scan`, `js_endpoint_scan`, `js_secret_scan`, `node_code_scan`, `reflected_param_scan`, `github_leak_scan`, `whois_scan`, `exposure_scan`, `firebase_scan`, `ssl_grade_scan`, `exposed_files_scan`, `dnssec_scan`, `cert_transparency_scan`, `security_grade_scan`, `vpn_scan`, `rdp_scan`, `passive_param_scan`.

### Active or potentially disruptive testing (22)

`sqli_scan`, `xss_scan`, `cmdi_scan`, `jwt_scan`, `ssti_scan`, `api_scan`, `git_scan`, `nosqli_scan`, `xxe_scan`, `zap_scan`, `vhost_scan`, `smb_scan`, `bruteforce_scan`, `ssrf_scan`, `k8s_scan`, `ad_scan`, `api_fuzz_scan`, `webapp_fuzz_scan`, `smtp_enum_scan`, `dom_webapp_scan`, `waf_bypass_scan`, `proto_pollution_scan`.

These were not given extra aggressive modes, payload controls, credential attacks, or higher concurrency merely to create more settings.

### Local, credential-dependent, privacy-sensitive, or deferred (14)

`default_creds_scan`, `cloud_scan`, `hash_crack_scan`, `cloud_config_scan`, `ldap_dump_scan`, `secrets_dump_scan`, `ad_map_scan`, `username_scan`, `phone_scan`, `k8s_compliance_scan`, `iam_risk_scan`, `docker_host_scan`, `kerberoast_scan`, `email_scan`.

Some require local host state or customer-owned cloud/identity credentials; others perform sensitive identity lookups or credential operations. `default_creds_scan` remains deferred pending its isolation/maintenance review. `phone_scan` now inspects only a connected Android device explicitly authorized through ADB, using read-only system-property queries.

## Reliability and data-handling fixes in this pass

- Gitleaks output remains redacted; TruffleHog findings expose metadata rather than secret values.
- Metagoofil temporary document output is cleaned after each run.
- ParamSpider runs in a private per-run temporary directory. The Windows desktop executes the local ParamSpider package directly; hosted worker compatibility retains its isolated wrapper. Shared `results/` output cannot leak between requests.
- CloudBrute now receives its required version-matched configuration and small wordlist; provider and mode selection are bounded, and its output file is per-run.
- Retire.js now uses the installed browser-free CLI to scan static external and inline script content. It does **not** execute the page, so dynamically injected scripts are outside its coverage. Page/script requests and redirects are checked against Guardian's private/protected-target rules.
- Gowitness uses the v3 CLI and its `gorod` driver, which can fetch a browser at first use. Screenshot files are written to a per-run output directory.

## Scope

This audit does not mean all 106 tools have been live-tested against real targets. Verification is through unit tests, parser/GUI/registry wiring, and image-build checks. No real external scans were run. No merge or production deployment was performed.
