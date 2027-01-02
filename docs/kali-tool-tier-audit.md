# Kali tool tier audit

**Status:** 42-package curated starter set selected from Kali's current package index. This selection does not certify upstream maintenance, WSL2 compatibility, installation or runtime; those checks remain per-tool work.

**Reference snapshot:** Kali's official `kali-meta` tool index, version `2026.4.4`, checked 1 January 2027. The live catalogue remains sourced from the user's local Kali APT metadata.

## Selection rules

- Include offensive assessment, penetration-testing, red-team, exploitation, fuzzing, password-auditing and reverse-engineering tools.
- Exclude defensive monitoring, antivirus, incident response, forensics-only products, generic utilities, libraries, development dependencies and GUI/automation wrappers that merely duplicate a selected tool.
- Keep one package record per Kali package. A package being present in a Kali metapackage is not enough to qualify.
- Only package names in OPOSITE's explicit reviewed allowlist can enter the catalogue. A new package is not auto-approved merely because its APT description contains words such as "scanner" or "security testing"; review and add it deliberately first.
- Tier is a product decision, not a claim that one tool is objectively more powerful.
- Hardware, GPU, Windows-only and heavy-service requirements must be disclosed separately.
- A package appearing in the catalogue does not mean its install or runtime has passed. Each package and each important executable still requires individual verification.

## Initial tier set

### Standard

| Kali package | Purpose |
|---|---|
| `nmap` | Network and service discovery |
| `dnsrecon` | DNS reconnaissance |
| `theharvester` | Public-source information gathering |
| `enum4linux-ng` | SMB and Windows-domain enumeration |
| `gobuster` | Directory, DNS and virtual-host discovery |
| `ffuf` | HTTP content and parameter fuzzing |
| `sqlmap` | SQL-injection testing |
| `nikto` | Web-server testing |
| `wpscan` | WordPress security testing |
| `whatweb` | Web-technology fingerprinting |
| `aircrack-ng` | Wireless security assessment; requires compatible monitor-mode hardware |
| `subfinder` | Passive subdomain discovery |

### Pro

| Kali package | Purpose |
|---|---|
| `burpsuite` | Interactive web-application testing platform |
| `hydra` | Network authentication testing |
| `john` | Offline password-hash auditing |
| `hashcat` | CPU/GPU password-hash auditing |
| `masscan` | High-speed TCP port scanning |
| `mitmproxy` | Interactive HTTP(S) proxy and traffic inspection |
| `bettercap` | Network and wireless reconnaissance / MITM testing |
| `radare2` | Binary analysis and reverse engineering |
| `jadx` | Android application decompilation and analysis |
| `apktool` | Android package reverse engineering |
| `amass` | In-depth DNS enumeration and attack-surface mapping |
| `reaver` | Wi-Fi Protected Setup (WPS) security testing; requires monitor-mode hardware |
| `nuclei` | Template-based vulnerability scanning across supported protocols |
| `katana` | Crawling and endpoint discovery for modern web applications |
| `arjun` | HTTP parameter discovery |
| `dalfox` | Specialized reflected, stored and DOM XSS testing |
| `zaproxy` | Open-source web-application penetration-testing proxy and scanner |

### Pro Max

| Kali package | Purpose |
|---|---|
| `metasploit-framework` | Exploit development and validation framework |
| `netexec` | Network-service and Windows-domain assessment |
| `certipy-ad` | Active Directory Certificate Services assessment |
| `impacket-scripts` | Network-protocol and Windows-domain assessment scripts |
| `evil-winrm` | Windows Remote Management assessment shell |
| `coercer` | Windows authentication-coercion testing |
| `adaptixc2` | Command-and-control and post-exploitation framework |
| `responder` | Local-network name-resolution and authentication-poisoning tests |
| `bloodyad` | Active Directory privilege-escalation assessment |
| `beef-xss` | Browser-side application security testing framework |
| `ghidra` | Advanced binary reverse engineering and decompilation |
| `afl++` | Instrumented coverage-guided binary fuzzing |
| `penelope` | Reverse/bind shell session handler for controlled post-exploitation labs |

## Compatibility and resource holds

These caveats are important for OPOSITE's Windows + WSL2 runtime:

- **Aircrack-ng and Reaver:** wireless monitor mode generally requires a compatible USB Wi-Fi adapter and working USB pass-through. Do not advertise this as supported until tested on WSL2 hardware.
- **Bettercap:** some network and wireless functions depend on interface, raw-packet and privilege capabilities that may differ under WSL2.
- **Hashcat:** CPU mode and GPU acceleration have different requirements. GPU support must be verified on the user's WSL2/driver combination.
- **Masscan:** high scan rates can disrupt networks; test only against explicitly authorized targets and verify raw-packet behavior under WSL2.
- **Nuclei:** template-based requests can be intrusive; begin with reviewed templates and controlled test targets. At approximately 136 MB installed, make it an optional install.
- **Amass:** broad recon can make many external queries and may require API-provider keys for some data sources. Keep active enumeration scoped and explicit. Its version command also checks for Libpostal data updates, so OPOSITE requires manual review rather than invoking the probe automatically.
- **Subfinder:** passive sources may have service terms and rate limits; some providers need API keys.
- **Burp Suite:** approximately 365 MB installed and Java-based; optional install, not part of a default bulk install.
- **OWASP ZAP:** approximately 275 MB installed and Java-based; optional install, not part of a default bulk install.
- **Metasploit Framework:** approximately 594 MB installed and uses supporting services; optional install, not a default bulk install.
- **Ghidra:** approximately 828 MB installed and requires OpenJDK 25; optional specialist install, not suitable for a default bulk install.
- **AFL++:** needs a suitable target program, source/instrumentation or a compatible binary-only mode, and can consume significant CPU and disk while fuzzing.
- **Penelope:** opens listener ports and manages interactive shell sessions; use only in an isolated, explicitly authorized lab.
- **AdaptixC2:** approximately 129 MB installed and includes client/server components; requires a separate setup and service test. Its Kali post-install script calls `openssl` without declaring it as a package dependency, so OPOSITE supplies `openssl` explicitly.
- **Impacket scripts:** one Debian package exposes multiple separate commands. Verify the important commands individually; a package install or one help check does not certify all of them.
- **BeEF, Responder and Coercer:** require isolated test environments and explicit authorization. Do not run them against public networks or unrelated users.
- **Windows-native tools** such as Mimikatz, OllyDbg, Shellter and Windows-only helper bundles are deferred until execution from the supported Kali/WSL2 environment is proven.

## Deliberate exclusions

- `wireshark`, `tcpdump`, `gvm`, `lynis`, antivirus, endpoint protection, defensive monitoring and incident-response packages: not offensive catalogue entries.
- `wifite` and `airgeddon`: automation wrappers over other wireless tools; avoid duplicate entries.
- `zenmap`, `hydra-gtk`, `johnny` and `armitage`: GUI front ends for tools already represented.
- `bloodhound`, `bloodhound.py` and `bloodhound-ce-python`: server/ingestor components are not a complete standalone tool workflow in OPOSITE; NetExec's APT dependencies can still install what it requires.
- `naabu` and `assetfinder`: held out of the initial set because their basic port-scanning / passive subdomain-discovery roles substantially overlap Nmap/Masscan and Subfinder respectively.
- `feroxbuster`: not included while Gobuster and ffuf cover the current directory/content-discovery need; reconsider only if a distinct capability is demonstrated.
- `mimikatz`, `nishang`, `powersploit`, `ollydbg`, `shellter`, `ncat-w32`, `tftpd32`, `windows-binaries`, `wce`, `regripper` and `hyperion`: deferred for platform compatibility or scope reasons.
- BloodHound CE's `bloodhound` server package is not in the initial set: it is explicitly dual-use and pulls in Neo4j and PostgreSQL. The CE ingestor alone is not a complete standalone tool experience.

## Verification status

| Check | Status |
|---|---|
| Kali metapackage membership / package pages | Reviewed against the official Kali index |
| Local APT package availability on a user's Kali install | Not yet checked |
| APT install simulation on a real WSL2/Kali environment | Not yet checked |
| Actual installation | Not yet checked |
| Individual executable help/version checks | Not yet checked |
| Safe functional test in an isolated lab | Not yet checked |
| WSL2 hardware / GPU compatibility | Not yet checked |

The app must keep these states separate. Do not mark a tool as tested because its name appears in APT metadata or because a unit test mocked APT output.
