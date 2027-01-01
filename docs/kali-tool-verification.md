# Kali package verification register

**Scope:** the 42 packages approved in `docs/kali-tool-tier-audit.md`.

**CI result (1 January 2027):** all 42 packages passed APT metadata discovery, install simulation and actual installation in fresh official Kali rolling containers. 35 passed a non-networking help/version probe. Seven are marked for manual review because they require GUI/service/TTY validation or their startup probe can trigger external data retrieval. All 42 functional tests remain `Not run`.

This CI run does not prove Windows WSL2 compatibility, wireless USB, GPU support or desktop GUI/service startup on the user's PC.

## Per-package status

| Package | Tier | Installed version | Local APT metadata | Install simulation | Installed | Help/version probe | Safe functional test |
| `aircrack-ng` | Standard | `1:1.7+git20230807.4bf83f1a-5` | Passed | Passed | Passed | Passed | Not run |
| `dnsrecon` | Standard | `1.6.3-1` | Passed | Passed | Passed | Passed | Not run |
| `enum4linux-ng` | Standard | `1.3.10-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `ffuf` | Standard | `2.3.0-1` | Passed | Passed | Passed | Passed | Not run |
| `gobuster` | Standard | `3.8.2-1` | Passed | Passed | Passed | Passed | Not run |
| `nikto` | Standard | `1:2.6.1-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `nmap` | Standard | `7.993+dfsg-1kali1` | Passed | Passed | Passed | Passed | Not run |
| `sqlmap` | Standard | `1.10.12-1` | Passed | Passed | Passed | Passed | Not run |
| `subfinder` | Standard | `2.17.0-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `theharvester` | Standard | `4.11.1-0kali2` | Passed | Passed | Passed | Passed | Not run |
| `whatweb` | Standard | `0.6.4-1` | Passed | Passed | Passed | Passed | Not run |
| `wpscan` | Standard | `4.2.1-0kali2` | Passed | Passed | Passed | Passed | Not run |
| `amass` | Pro | `5.1.3-0kali1` | Passed | Passed | Passed | Manual review | Not run |
| `apktool` | Pro | `2.7.0+dfsg-7.2` | Passed | Passed | Passed | Passed | Not run |
| `arjun` | Pro | `2.2.7-1` | Passed | Passed | Passed | Passed | Not run |
| `bettercap` | Pro | `2.41.5-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `burpsuite` | Pro | `2026.12.4-0kali1` | Passed | Passed | Passed | Manual review | Not run |
| `dalfox` | Pro | `3.4.0-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `hashcat` | Pro | `8.1.0+ds1-1` | Passed | Passed | Passed | Passed | Not run |
| `hydra` | Pro | `9.9-1` | Passed | Passed | Passed | Passed | Not run |
| `jadx` | Pro | `1.5.7-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `john` | Pro | `1.9.0-Jumbo-1+git20261116-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `katana` | Pro | `1.9.0-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `masscan` | Pro | `2:1.3.2+ds1-2` | Passed | Passed | Passed | Passed | Not run |
| `mitmproxy` | Pro | `12.3.1-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `nuclei` | Pro | `3.11.1-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `radare2` | Pro | `6.0.4+dfsg-1` | Passed | Passed | Passed | Passed | Not run |
| `reaver` | Pro | `1.6.6-2+b1` | Passed | Passed | Passed | Passed | Not run |
| `zaproxy` | Pro | `2.17.1-0kali1` | Passed | Passed | Passed | Manual review | Not run |
| `adaptixc2` | Pro Max | `1.1~git20260208.6605760-0kali1+b2` | Passed | Passed | Passed | Manual review | Not run |
| `afl++` | Pro Max | `5.03c-1.1` | Passed | Passed | Passed | Passed | Not run |
| `beef-xss` | Pro Max | `0.6.0.0-0kali6` | Passed | Passed | Passed | Manual review | Not run |
| `bloodyad` | Pro Max | `2.5.7-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `certipy-ad` | Pro Max | `5.1.0-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `coercer` | Pro Max | `2.4.3-0kali2` | Passed | Passed | Passed | Passed | Not run |
| `evil-winrm` | Pro Max | `4.1-0kali3` | Passed | Passed | Passed | Passed | Not run |
| `ghidra` | Pro Max | `12.2+ds-0kali2` | Passed | Passed | Passed | Manual review | Not run |
| `impacket-scripts` | Pro Max | `1.10` | Passed | Passed | Passed | Passed | Not run |
| `metasploit-framework` | Pro Max | `6.5.15-0kali1` | Passed | Passed | Passed | Passed | Not run |
| `netexec` | Pro Max | `1.5.1-0kali2` | Passed | Passed | Passed | Passed | Not run |
| `penelope` | Pro Max | `0.21.0-1` | Passed | Passed | Passed | Manual review | Not run |
| `responder` | Pro Max | `3.2.2.0-0kali2` | Passed | Passed | Passed | Passed | Not run |











































## Automated Kali container checks

CI installs each catalogue package individually in a fresh official Kali rolling container. It runs a limited help/version probe only after disconnecting the container from its network. This checks Kali container package resolution and installation; it does **not** prove Windows WSL2, wireless USB, GPU, GUI/service or end-to-end functional compatibility.

- **Amass** is marked for manual review because its version command triggers an automatic Libpostal data update check.
- **Penelope** is marked for manual review because it requires a real terminal (TTY).
- **AdaptixC2** has an upstream packaging omission: its post-install script calls OpenSSL. OPOSITE supplies `openssl` explicitly when simulating, downloading or installing AdaptixC2.

## Running checks inside OPOSITE

1. Start Kali Linux Setup and wait for OPOSITE to report Kali WSL2 is ready.
2. In Tools catalogue, update package lists and sync the catalogue.
3. Select one or more packages and choose **Verify selected**.
4. OPOSITE checks each selected package separately: local APT candidate metadata, an APT install simulation, installed package/version state, and a fixed help/version probe where one is known to be safe.
5. The report is saved on Windows at `%USERPROFILE%\.oposite\kali-tool-verification.json`. Selecting and verifying a package again updates that package's latest result.

**Verification does not install anything.** It does not update APT indexes, run scanners, contact targets or start services. Install each package separately using **Install / update selected**, then run verification again. The install button accepts one package at a time.

GUI/service-only packages such as Burp Suite, ZAP, AdaptixC2, BeEF and Ghidra are marked for manual review where no safe CLI help/version probe is defined. Hardware and GPU capability checks also require manual testing on the actual PC.

## Test sequence

1. Refresh APT metadata in the target Kali environment and confirm the exact package name, candidate version, architecture and repository.
2. Run an APT install simulation for this package alone. Record resolver errors and dependency changes.
3. Install this package alone. Record success/failure and installed version.
4. Inspect the package's actual executable names from Kali package metadata and `dpkg -L`. Run only a non-networking help or version probe where supported. Some GUI or service packages need a package-specific probe instead.
5. Run a functional test only against a deliberately vulnerable local lab or a target explicitly owned and authorized for testing. Do not treat a help probe as a functional test.

## Rules for recording results

- Mark each of the five checks independently as `Passed`, `Failed`, `Blocked` or `Not run`.
- A package install does not certify every executable bundled in it. In particular, validate important Impacket entry points individually.
- Hardware-dependent checks stay `Blocked` until the actual adapter and WSL2 USB pass-through are tested.
- GPU-dependent Hashcat support stays separate from CPU-mode checks.
- Do not run active scans, password attempts, poisoning, exploitation or C2 actions as part of an automatic CI smoke test.
- Keep package/version, OS/WSL version, test date and failure output with each result.
