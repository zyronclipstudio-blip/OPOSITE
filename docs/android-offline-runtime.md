# OPOSITE Android offline runtime

## First Android build

The native Android project lives in `app/` and is separate from the Windows desktop runtime. It uses a local Android Activity and the Android platform APIs; it does not reuse desktop scanner adapters or call the hosted backend.

The first Android build contains five offline utilities:

- JSON formatting and validation
- Base64 text encoding and decoding
- SHA-256 text hashing
- URL component inspection without opening the URL
- IPv4 CIDR subnet calculations

These are local utilities, not replacements for the desktop scanner catalogue. The first release deliberately excludes root-dependent scanners, packet capture, credential attacks, and tools that require desktop Linux binaries.

## Offline and permission boundary

The Android manifest does not request the Android `INTERNET` permission. The utility logic performs local string, byte, URI, and address calculations. No target is contacted, and no data is uploaded.

## Build and tests

The Android workflow installs JDK 17, Gradle 8.9, and Android SDK 35, runs the JVM unit tests, builds the debug APK, checks that the manifest contains no internet permission, and uploads the APK as a short-lived GitHub Actions artifact.

The APK is not a public release. Do not add a public Android download link until a release build, device installation, launch, and offline behavior have been verified.
