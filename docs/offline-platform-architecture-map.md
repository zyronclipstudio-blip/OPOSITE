# OPOSITE offline platform architecture map

**Baseline:** main at `0a1fce61b83104524a4273f980100c1f67b98455`
**Status:** architecture baseline. This document does not claim offline readiness or that all tools pass.

## 1. Verified current state

| Area | Existing | Gap |
|---|---|---|
| Catalogue | `engine/registry.py`: adapter registry, binary names, tiers, option-capable set | No platform compatibility/package manifest |
| Desktop | `gui/oposite_gui.py`, `gui/`, `build_exe.ps1`, Windows build workflow | Windows packaging exists; other desktop OS support unverified |
| Android | No Android project found in audited tree | No APK or Android runtime/tests |
| Web | `site/` Next.js app | README still describes browser-first cloud execution |
| Engine | `engine/adapters/`, local desktop execution, `tools_service/` | 106 tools are not all independently live-tested per platform |
| Safety | `guardian/`, parser confirmation, protected-target checks | Need platform and per-tool regression coverage |
| Licensing | `gui/licensing.py` verifies online and caches tiers | Hardcoded Vercel endpoint; signed offline licences not implemented |
| CI | Python, web, container and Windows build workflows | No Android or per-tool platform matrix |

Do not create a second tool catalogue or duplicate adapters. The existing registry remains authoritative until a tested migration proves otherwise.

## 2. Target repository boundaries

```text
shared/
  catalogue/       canonical IDs, help, tiers and capabilities
  contracts/       input/output, risk and platform contracts
  command-language/ English parsing and explanations
  guardian/        shared scope, approval and audit rules
engine/
  adapters/        existing real tool adapters
  runtime/         process execution, timeouts and output handling
  packages/        install, verify, update and remove
platforms/
  desktop/         existing GUI integration and OS-specific runtime
  android/         dedicated Android app and compatible local runtime
distribution/
  manifests/       signed per-tool and pack manifests
  standard/
  pro/
  pro-max/
tests/
  catalogue/ tools/ desktop/ android/ guardian/
.github/workflows/
  CI, platform builds, package verification and release gates
```

This is a target boundary map, not an instruction to move existing files wholesale. Preserve current imports and entry points; migrate incrementally after tests.

## 3. Runtime rules

### Desktop
- Reuse the existing Python engine and desktop GUI.
- Run supported tools on the user's machine, not through a cloud worker.
- Detect OS, architecture, binary version, permissions and dependencies before enabling a tool.
- Keep unsupported tools visible with a reason. Never silently route them to cloud execution.
- A Windows executable is not proof of Linux or macOS support.

### Android
- Build a dedicated Android application and local runtime. The current PWA is not a native Android runtime.
- Enable only tools that genuinely run within Android's sandbox and supported CPU/architecture.
- Keep privileged, desktop-only, kernel-dependent and unsupported binaries unavailable until a safe implementation is tested.
- Share IDs, help, tiers, Guardian rules and result contracts, not an assumption that every binary is portable.

### Offline-first meaning
The app, catalogue, help, installed packages and local-capable tools remain usable offline. Network reconnaissance cannot return fresh remote data without a network connection.

## 4. Canonical tool manifest

Each entry must eventually declare: stable ID/name; purpose and English examples; tier; supported platforms/architectures; execution mode (local/network-required/unavailable); binary/package name and pinned version; source, checksum and signature; permissions, dependencies and disk estimate; risk class and Guardian requirements; supported operations and validation schema; safe test fixture and observed test status.

CI must validate the manifest against `_REGISTRY`, `_BINARY_NAMES`, `_TIERS` and `_OPTION_CAPABLE_TOOLS`. Fail on missing, duplicate, unknown or contradictory entries. Never infer Android compatibility from Python registry membership.

## 5. Download/update model

- Separate Standard, Pro and Pro Max sections; allow individual tool and whole-pack installs.
- Resolve dependencies and show compatibility/size before download.
- Verify signatures and SHA-256 before extraction or execution.
- Support resumable downloads, atomic installation, version pinning and rollback.
- Never execute a partial or unverified package.
- Keep installed tools and metadata available offline; failed update checks must not block local launch.

## 6. Licence model

The current verifier points to Vercel. Do not replace it with a guessed Railway URL. Required design: Railway activation/renewal endpoint; server-signed claims; embedded public verification key; offline signature/expiry checks; defined grace period; revocation and device-transfer handling. Standard remains available without activation. Pro Max includes Pro only if the actual entitlement policy confirms it.

Before implementation, inspect the actual backend contract and confirm endpoint, grace period, device limit and payment integration. A cached unlocked-tier list alone is not a secure licence.

## 7. Verification and release gates

| Gate | Evidence required | Release condition |
|---|---|---|
| Catalogue | Every registry ID maps to one consistent manifest entry | No missing/duplicate entries |
| Tool execution | Safe fixture, actual exit code and output for each tool | Pass or documented blocked/unsupported state |
| Desktop | Per-OS package and runtime tests | Advertise only tested OS/architectures |
| Android | APK build/install/launch/permission and per-tool tests | Enable only verified tools |
| Guardian | Scope, protected-target, approval and audit regressions | All safety tests pass |
| Package manager | Install/update/interruption/hash failure/rollback/uninstall tests | Partial packages never execute |
| Licensing | Tamper, expiry, offline grace, renewal and revocation tests | Claims enforce the agreed policy |
| Release | Reproducible build, hashes, signatures, SBOM and manifest | Publish only after required gates pass |

Render container tests do not prove local desktop or Android execution. No production deployment is included.

## 8. Implementation order

1. Work on `feat/offline-platform-foundation`; preserve main.
2. Add catalogue/manifest consistency checks without changing runtime behaviour.
3. Audit all registered tools and record real platform compatibility, dependencies and safe test evidence.
4. Add desktop package management around the existing local engine.
5. Establish the Android project and prove a minimal local runtime before adding tools.
6. Implement signed package manifests and tiered individual/bulk downloads.
7. Implement licensing against the actual Railway backend contract.
8. Add platform-specific CI and release gates.
9. Update docs and UI only after the corresponding features exist.
10. Open a reviewable PR. Do not merge or deploy without approval.

## 9. Verified gaps to fix

- README describes browser-first cloud execution and Vercel-linked downloads.
- Desktop licence verification hardcodes a Vercel URL.
- No Android project or Android compatibility test suite was found.
- Tier and binary metadata are Python dictionaries, not a platform-aware signed package manifest.
- The existing 106-tool audit says the tools have not all been live-tested against real targets.
- CI does not establish Android support or per-tool local execution across desktop OSes.
- Windows release workflow does not establish package signatures, checksums or a cross-platform release index.

These are verified gaps, not proof that every tool is broken. Fixes require reproducible tests.