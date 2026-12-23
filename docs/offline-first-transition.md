# OPOSITE offline-first transition

## Runtime boundaries

- The Windows desktop application sets `OPOSITE_LOCAL_EXECUTION_ONLY=1` before loading the parser and adapters.
- In local-only mode, adapter availability checks ignore hosted worker URLs. Tool commands run through the local subprocess path, and temporary workspaces are never staged for remote transfer.
- Missing tools remain unavailable locally until installed. OPOSITE may download dependencies after user approval when an internet connection is available.
- The public website is a static download and information portal. The former browser workspace route now explains that scanning runs in the desktop app.
- The root Dockerfile builds and serves only the static website. It no longer installs scanners or runs the FastAPI execution backend.

The `backend/`, `tools_service/`, and `supabase/` source directories remain in the repository for existing regression tests and migration history. They are not included in the static website image and are not part of the Windows desktop execution path.

## What still needs the internet

- Downloading the installer, application updates, and missing tool dependencies.
- Scans that need to contact a remote target, DNS resolver, public data source, or callback service.

Once required tools are installed, local file and code analysis can run without internet. A network scan cannot produce fresh remote results without network access.

## Platform availability

The Windows desktop app is the supported local runtime in this repository. A native Android application and Android local tool runtime have not been released. Saving the download portal to an Android home screen does not make the security tools run on Android.

## Verification limits

Automated tests can prove the adapter's local-only routing guard and build the static portal image. They do not prove every registered security tool works on a real Windows machine. Each tool still needs an installed-binary check and a safe, tool-specific execution test on the supported platform.
