# OPOSITE Android runtime

## Product boundary

Android is a native, phone-sized version of the OPOSITE desktop workspace. It uses the existing black-and-gold OPOSITE logo and presents the terminal, tool explorer, authorized scope, history, dashboard and settings in a mobile layout.

The Android runtime is native Kotlin. It does not embed the Windows GUI, execute desktop Python adapters, or send commands to a hosted scanner. The desktop registry remains authoritative for desktop tools; Android exposes only the operations implemented and tested for its own runtime.

## Android tool catalogue

The Android preview contains 16 implemented tools:

### Offline tools (11)

- JSON formatter and validator
- Base64 encoder and decoder
- SHA-256 text hash
- URL component inspector (parses only; does not open the URL)
- IPv4 CIDR subnet calculator
- IPv4 address validator
- JWT header and payload decoder (does not verify signatures)
- URL component encoder and decoder
- Hex encoder and decoder
- Text statistics (characters, UTF-8 bytes, words and lines)
- Local pasted-text secret-pattern check (small pattern set; not a substitute for Gitleaks)

These operations process input on the phone and do not require an account, server or internet connection.

### Network tools (5)

- DNS lookup through the phone's configured resolver
- Basic HTTPS security-header inspection
- TLS certificate inspection using Android's normal certificate validation
- HTTPS robots.txt reader
- Limited TCP connect-check against ten fixed common ports

These operations require a network connection and are sent directly from the phone to the exact target saved in local Scope. The port check is active and has a separate confirmation. The port check is not Nmap; the other checks are also deliberately narrower than the desktop scanner tools with similar purposes.

## Safety and privacy

- No cloud execution path is present in the Android app.
- Scope and history are saved locally in Android app storage.
- Network commands require an exact target match in Scope.
- Adding a target requires an explicit user attestation that the user owns it or has written permission.
- The port check requires a separate confirmation for the active connections it makes.
- The app does not request storage, contacts, SMS, microphone, accessibility or device-administrator permissions.
- Network requests use Android's ordinary network stack. A network tool cannot return fresh remote data when the phone is offline.
- The text secret checker reports matching pattern names and line numbers, not the matched secret values. It is intentionally a small local helper and not a full source scanner.

## Platform compatibility

The desktop catalogue contains 106 registered tools. That does not make all 106 Android-compatible. Many require Linux/Windows executables, package managers, privileged network access, Docker, cloud credentials, or operating-system facilities that an ordinary Android app cannot assume. They are not shown as working Android tools. Android compatibility should be expanded only when a native implementation or Android package is actually built and verified.

The current Android count is 11 offline operations and 5 network operations. It is a tested native subset, not a claim that the entire desktop suite has been ported.

## Download status

The Android workflow builds a debug-signed preview APK and retains its GitHub Actions artifact for 90 days. On the download website, select the Android preview link, open the latest successful run, download OPOSITE-Android-preview, extract the ZIP, and install the APK.

The debug APK is for preview/testing, not the permanent public Android release. A stable release requires a protected signing key and a release-signing process. Do not publish the debug signing key or use it as the long-term production signing identity.

## Build and test

The Android workflow runs JVM unit tests and builds the debug APK with JDK 17, Gradle 8.9 and Android SDK 35. It verifies that the APK exists, that the original OPOSITE launcher logo is present, and that only the expected network permissions are requested.

CI tests the offline tools, command routing, exact-scope checks and hostname validation. A successful CI build does not replace installation and interaction testing on physical Android devices. Network checks also need to be tested only against a target the tester owns or is authorized to assess.
