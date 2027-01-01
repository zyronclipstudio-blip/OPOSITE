# Kali package verification register

**Scope:** the 42 packages approved in `docs/kali-tool-tier-audit.md`.

**Current status:** package installation and limited help/version checks are being run in official Kali rolling containers in CI. No real Windows WSL2/Kali installation, wireless USB, GPU, GUI/service or functional test has been completed on the user's PC.

## Per-package status

| Package | Tier | Local APT metadata | Install simulation | Installed | Help/version probe | Safe functional test |
|---|---|---|---|---|---|---|
| `nmap` | Standard | Not run | Not run | Not run | Not run | Not run |
| `dnsrecon` | Standard | Not run | Not run | Not run | Not run | Not run |
| `theharvester` | Standard | Not run | Not run | Not run | Not run | Not run |
| `enum4linux-ng` | Standard | Not run | Not run | Not run | Not run | Not run |
| `gobuster` | Standard | Not run | Not run | Not run | Not run | Not run |
| `ffuf` | Standard | Not run | Not run | Not run | Not run | Not run |
| `sqlmap` | Standard | Not run | Not run | Not run | Not run | Not run |
| `nikto` | Standard | Not run | Not run | Not run | Not run | Not run |
| `wpscan` | Standard | Not run | Not run | Not run | Not run | Not run |
| `whatweb` | Standard | Not run | Not run | Not run | Not run | Not run |
| `aircrack-ng` | Standard | Not run | Not run | Not run | Not run | Not run |
| `subfinder` | Standard | Not run | Not run | Not run | Not run | Not run |
| `burpsuite` | Pro | Not run | Not run | Not run | Not run | Not run |
| `hydra` | Pro | Not run | Not run | Not run | Not run | Not run |
| `john` | Pro | Not run | Not run | Not run | Not run | Not run |
| `hashcat` | Pro | Not run | Not run | Not run | Not run | Not run |
| `masscan` | Pro | Not run | Not run | Not run | Not run | Not run |
| `mitmproxy` | Pro | Not run | Not run | Not run | Not run | Not run |
| `bettercap` | Pro | Not run | Not run | Not run | Not run | Not run |
| `radare2` | Pro | Not run | Not run | Not run | Not run | Not run |
| `jadx` | Pro | Not run | Not run | Not run | Not run | Not run |
| `apktool` | Pro | Not run | Not run | Not run | Not run | Not run |
| `amass` | Pro | Not run | Not run | Not run | Not run | Not run |
| `reaver` | Pro | Not run | Not run | Not run | Not run | Not run |
| `nuclei` | Pro | Not run | Not run | Not run | Not run | Not run |
| `katana` | Pro | Not run | Not run | Not run | Not run | Not run |
| `arjun` | Pro | Not run | Not run | Not run | Not run | Not run |
| `dalfox` | Pro | Not run | Not run | Not run | Not run | Not run |
| `zaproxy` | Pro | Not run | Not run | Not run | Not run | Not run |
| `metasploit-framework` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `netexec` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `certipy-ad` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `impacket-scripts` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `evil-winrm` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `coercer` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `adaptixc2` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `responder` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `bloodyad` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `beef-xss` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `ghidra` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `afl++` | Pro Max | Not run | Not run | Not run | Not run | Not run |
| `penelope` | Pro Max | Not run | Not run | Not run | Not run | Not run |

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
