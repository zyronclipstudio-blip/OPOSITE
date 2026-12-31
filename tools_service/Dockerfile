# ---------------------------------------------------------------------------
# STAGE 1: builder - everything needed to COMPILE/INSTALL the tools, but
# none of which is needed to RUN them. The entire Go toolchain,
# build-essential, dev headers, git, curl/wget/unzip/gnupg etc. only exist
# in this stage and never reach the final image. This is the fix for the
# tools-service image being too heavy to actually deploy (it built and
# pushed fine every time, but Railway could never start the container -
# confirmed by a minimal test image deploying fine on the same service).
# ---------------------------------------------------------------------------
FROM python:3.14-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    perl \
    git \
    curl \
    wget \
    unzip \
    gnupg \
    ca-certificates \
    build-essential \
    ruby \
    ruby-dev \
    rubygems-integration \
    xz-utils \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Node 24 for the two Node-based registered tools.
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in amd64) NODE_ARCH=x64 ;; arm64) NODE_ARCH=arm64 ;; *) echo "Unsupported Node architecture: ${TARGETARCH}" >&2; exit 1 ;; esac; \
    NODE_VERSION="$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c 'import json,sys; print(next(x["version"][1:] for x in json.load(sys.stdin) if x["version"].startswith("v24.")))')"; \
    mkdir -p /opt/node24; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" | tar -xJ -C /opt/node24 --strip-components=1; \
    /opt/node24/bin/node --version

# Pinned Go compiler and uv are required by the reproducible source builds
# and the isolated Python tool environments below.
RUN curl -fsSL https://go.dev/dl/go1.27.5.linux-amd64.tar.gz | tar -C /usr/local -xz
ENV PATH="/opt/node24/bin:/usr/local/go/bin:${PATH}"
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
ENV PATH="/root/.local/bin:${PATH}"
ENV GOBIN=/usr/local/bin
ENV GOFLAGS="-buildvcs=false"

COPY tools_service/build_go_tools.sh /tmp/build_go_tools.sh
RUN chmod +x /tmp/build_go_tools.sh \
    && /tmp/build_go_tools.sh \
    && rm -f /tmp/build_go_tools.sh


# CloudBrute's release archive contains only the binary in this image.
# Its runtime also needs the matching provider configuration and wordlists.
RUN git clone --depth 1 --branch v1.0.7 https://github.com/0xsha/CloudBrute.git /tmp/cloudbrute-assets \
    && mkdir -p /opt/cloudbrute \
    && cp -a /tmp/cloudbrute-assets/config /opt/cloudbrute/config \
    && cp -a /tmp/cloudbrute-assets/data /opt/cloudbrute/data \
    && rm -rf /tmp/cloudbrute-assets

# phoneinfoga: its module embeds a prebuilt web frontend ("client/dist/*")
# that isn't included in the published Go module, so "go install" can't
# build it at all - skipped, this one genuinely needs its own release
# binary or Docker image, not a straight Go build.








# Download the official installer to a file first: piping curl into sh can
# hide a transient HTTP failure because the shell may still exit successfully.
RUN set -eux; \
    curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh -o /tmp/install-trufflehog.sh; \
    sh /tmp/install-trufflehog.sh -b /usr/local/bin; \
    test -x /usr/local/bin/trufflehog; \
    /usr/local/bin/trufflehog --version; \
    rm -f /tmp/install-trufflehog.sh

# Dalfox 3 is Rust-based; use the upstream release asset with its published
# SHA-256 digest rather than the legacy Go-based v2 line.
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) DALFOX_ARCH=x86_64; DALFOX_SHA=7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c ;; \
      arm64) DALFOX_ARCH=aarch64; DALFOX_SHA=2af849a6fbeb28326d6e52d0f3e3684e5afd0b789302d84717aa64fe50d752e5 ;; \
      *) echo "Unsupported Dalfox architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    archive="/tmp/dalfox.tar.gz"; \
    curl -fsSL "https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-linux-${DALFOX_ARCH}.tar.gz" -o "$archive"; \
    echo "${DALFOX_SHA}  $archive" | sha256sum -c -; \
    mkdir -p /tmp/dalfox; \
    tar -xzf "$archive" -C /tmp/dalfox; \
    binary="$(find /tmp/dalfox -type f -name dalfox -perm /111 | head -n 1)"; \
    test -n "$binary"; \
    install -m 0755 "$binary" /usr/local/bin/dalfox; \
    /usr/local/bin/dalfox --help >/dev/null; \
    rm -rf /tmp/dalfox "$archive"


# Trivy is rebuilt from its pinned source tag in build_go_tools.sh.


WORKDIR /app

# ---------------------------------------------------------------------------
# Python/pip-installable tools - the biggest batch.
#
# These all install into their OWN virtualenv (/opt/toolsenv), never into
# the system pip, so a tool's pinned dependency versions can never
# conflict with anything else. One RUN per tool, same reasoning as the
# Go section above: an individual bad/renamed package name fails that
# line only.
# ---------------------------------------------------------------------------
RUN python3 -m venv /opt/toolsenv
ENV TOOLSENV_PIP=/opt/toolsenv/bin/pip
ENV TOOLSENV_BIN=/opt/toolsenv/bin

RUN $TOOLSENV_PIP install --no-cache-dir --upgrade "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0"
# WSHawk backs the registered WebSocket assessment adapter. Install the
# official v4.0.4 wheel directly because the package index mirror lags the release.
RUN set -eux; \
    curl -fsSL "https://github.com/regaan/wshawk/releases/download/v4.0.4/wshawk-4.0.4-py3-none-any.whl" -o /tmp/wshawk-4.0.4-py3-none-any.whl; \
    echo "12a79c553170390f6f8f7012878b7d0d980e8fef545ca0a0c87d4a0f4e13aff2  /tmp/wshawk-4.0.4-py3-none-any.whl" | sha256sum -c -; \
    $TOOLSENV_PIP install --no-cache-dir /tmp/wshawk-4.0.4-py3-none-any.whl; \
    rm -f /tmp/wshawk-4.0.4-py3-none-any.whl; \
    ln -sf /opt/toolsenv/bin/wshawk /usr/local/bin/wshawk; \
    /usr/local/bin/wshawk --help >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir sqlmap \
    && ln -sf /opt/toolsenv/bin/sqlmap /usr/local/bin/sqlmap
# Install the real upstream theHarvester project. The similarly named PyPI
# package is an unrelated 0.0.1 stub and does not contain the security tool.
RUN mkdir -p /opt/tools \
    && git clone --depth 1 https://github.com/laramies/theHarvester.git /opt/tools/theHarvester \
    && UV_PROJECT_ENVIRONMENT=/opt/theharvester-venv uv sync --project /opt/tools/theHarvester --locked --no-dev --no-editable \
    && test -x /opt/theharvester-venv/bin/theHarvester \
    && ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester \
    && /usr/local/bin/theHarvester -h >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir wafw00f \
    && ln -sf /opt/toolsenv/bin/wafw00f /usr/local/bin/wafw00f
# DNSRecon 1.6.0+ fixed its Python 3.14 FancyURLopener removal regression.
RUN git init /opt/tools/dnsrecon \
    && git -C /opt/tools/dnsrecon remote add origin https://github.com/darkoperator/dnsrecon.git \
    && git -C /opt/tools/dnsrecon fetch --depth 1 origin 9b3e87c5c144d1bd3e3b04f335bc5a33f5c8d4ce \
    && git -C /opt/tools/dnsrecon checkout --detach FETCH_HEAD \
    && UV_PROJECT_ENVIRONMENT=/opt/dnsrecon-venv uv sync --project /opt/tools/dnsrecon --locked --no-dev --no-editable \
    && ln -sf /opt/dnsrecon-venv/bin/dnsrecon /usr/local/bin/dnsrecon \
    && /usr/local/bin/dnsrecon -h >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir arjun \
    && ln -sf /opt/toolsenv/bin/arjun /usr/local/bin/arjun
RUN $TOOLSENV_PIP install --no-cache-dir sslyze \
    && ln -sf /opt/toolsenv/bin/sslyze /usr/local/bin/sslyze
RUN $TOOLSENV_PIP install --no-cache-dir corsy \
    && ln -sf /opt/toolsenv/bin/corsy /usr/local/bin/corsy
RUN $TOOLSENV_PIP install --no-cache-dir oralyzer \
    && ln -sf /opt/toolsenv/bin/oralyzer /usr/local/bin/oralyzer
RUN $TOOLSENV_PIP install --no-cache-dir shcheck \
    && ln -sf /opt/toolsenv/bin/shcheck.py /usr/local/bin/shcheck
# Droopescan's legacy Cement 2.6 pin imports imp, removed in Python 3.12.
# The compatible 2.10 line replaces those imports; keep this change explicit and pinned.
RUN git init /opt/tools/droopescan \
    && git -C /opt/tools/droopescan remote add origin https://github.com/SamJoan/droopescan.git \
    && git -C /opt/tools/droopescan fetch --depth 1 origin 7d61a537e2c2f9b794c0ce7f94f6a5c4f059bbd4 \
    && git -C /opt/tools/droopescan checkout --detach FETCH_HEAD \
    && sed -i 's/cement>=2.6,<2.6.99/cement>=2.10,<2.10.99/' /opt/tools/droopescan/setup.py \
    && sed -i 's/from distutils.util import strtobool/from setuptools._distutils.util import strtobool/' /opt/tools/droopescan/dscan/plugins/internal/human_base_plugin.py /opt/tools/droopescan/dscan/common/release_api.py \
    && $TOOLSENV_PIP install --no-cache-dir /opt/tools/droopescan \
    && uv pip check --python /opt/toolsenv/bin/python \
    && ln -sf /opt/toolsenv/bin/droopescan /usr/local/bin/droopescan \
    && /usr/local/bin/droopescan --help >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir parsero \
    && ln -sf /opt/toolsenv/bin/parsero /usr/local/bin/parsero
RUN $TOOLSENV_PIP install --no-cache-dir dnstwist \
    && ln -sf /opt/toolsenv/bin/dnstwist /usr/local/bin/dnstwist
RUN $TOOLSENV_PIP install --no-cache-dir holehe \
    && ln -sf /opt/toolsenv/bin/holehe /usr/local/bin/holehe
# Semgrep is isolated because its older dependency pins must not constrain the shared tool environment.
# Use the current upstream release; its MCP dependency was updated after the 1.23.3 security issue.
RUN uv venv --python /usr/local/bin/python3 /opt/semgrep-venv \
    && uv pip install --python /opt/semgrep-venv/bin/python --no-cache "semgrep==1.190.0" \
    && ln -sf /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep \
    && /usr/local/bin/semgrep --version

# Semgrep 1.190.0 still pins two dependencies below security-fixed releases.
# Apply narrow compatibility overrides and validate the actual CLI afterwards.
RUN set -eux; \
    /opt/semgrep-venv/bin/python -c 'import importlib.metadata as md, re; from pathlib import Path; p = Path(md.distribution("semgrep")._path) / "METADATA"; text = p.read_text(); text, mcp_count = re.subn(r"(?m)^Requires-Dist: mcp\s*==\s*1\.29\.0\s*$", "Requires-Dist: mcp==1.30.0", text); text, wcmatch_count = re.subn(r"(?m)^Requires-Dist: wcmatch\s*~=\s*8\.3\s*$", "Requires-Dist: wcmatch>=13.0.0,<14", text); assert mcp_count == 1 and wcmatch_count == 1, (mcp_count, wcmatch_count); p.write_text(text)'; \
    uv pip install --python /opt/semgrep-venv/bin/python --no-cache --upgrade "mcp==1.30.0" "wcmatch==13.0.0" "click==8.4.2" "jsonschema==4.25.1"; \
    uv pip check --python /opt/semgrep-venv/bin/python
RUN $TOOLSENV_PIP install --no-cache-dir kube-hunter \
    && ln -sf /opt/toolsenv/bin/kube-hunter /usr/local/bin/kube-hunter
# Prowler is intentionally excluded from this base image: its cloud-provider SDK
# dependency tree exceeds Railway's image-build deadline. The adapter checks
# binary availability and will report it unavailable rather than pretending it works.
# Move Prowler to a dedicated worker image/service before re-enabling it.
RUN python3 -m venv /opt/netexec-venv \
    && /opt/netexec-venv/bin/pip install --no-cache-dir "git+https://github.com/Pennyw0rth/NetExec.git" \
    && /opt/netexec-venv/bin/pip check \
    && test -x /opt/netexec-venv/bin/nxc \
    && ln -sf /opt/netexec-venv/bin/nxc /usr/local/bin/nxc \
    && ln -sf /opt/netexec-venv/bin/nxc /usr/local/bin/crackmapexec \
    && /usr/local/bin/nxc smb -h >/dev/null

# NetExec bundles Certipy-NXC 5.1.0.post1, whose upstream metadata pins
# vulnerable crypto/DNS/HTTP libraries. Keep the audited upstream code commit,
# but relax only those dependency bounds so the environment can receive fixes.
RUN set -eux; \
    git init /tmp/certipy-nxc-src; \
    git -C /tmp/certipy-nxc-src remote add origin https://github.com/Pennyw0rth/Certipy.git; \
    git -C /tmp/certipy-nxc-src fetch --depth 1 origin a47c2fdf1b7067d1120c90f33593514b342d8ee8; \
    git -C /tmp/certipy-nxc-src checkout --detach FETCH_HEAD; \
    grep -F '"cryptography~=42.0.8"' /tmp/certipy-nxc-src/pyproject.toml; \
    grep -F '"dnspython~=2.7.0"' /tmp/certipy-nxc-src/pyproject.toml; \
    grep -F '"requests~=2.32.3"' /tmp/certipy-nxc-src/pyproject.toml; \
    sed -i 's/"cryptography~=42\.0\.8"/"cryptography>=49.0.0"/; s/"dnspython~=2\.7\.0"/"dnspython>=2.9.2"/; s/"requests~=2\.32\.3"/"requests>=2.33.0"/' /tmp/certipy-nxc-src/pyproject.toml; \
    grep -F '"cryptography>=49.0.0"' /tmp/certipy-nxc-src/pyproject.toml; \
    grep -F '"dnspython>=2.9.2"' /tmp/certipy-nxc-src/pyproject.toml; \
    grep -F '"requests>=2.33.0"' /tmp/certipy-nxc-src/pyproject.toml; \
    uv pip install --python /opt/netexec-venv/bin/python --no-cache --no-deps --reinstall /tmp/certipy-nxc-src; \
    rm -rf /tmp/certipy-nxc-src

# ScoutSuite is deferred to a dedicated cloud-audit worker image. Its dependency
# installation currently exceeds the Railway tools-image build budget.

# Checkov 3.4.3 pins asteval 1.0.6, which has CVE-2026-55244.
# Build the verified upstream source with only that dependency pin updated to 1.0.9.
RUN set -eux; \
    git init /tmp/checkov-src; \
    git -C /tmp/checkov-src remote add origin https://github.com/bridgecrewio/checkov.git; \
    git -C /tmp/checkov-src fetch --depth 1 origin dd3d9cd799c60b87cfad38793353f09bd93282ea; \
    git -C /tmp/checkov-src checkout --detach FETCH_HEAD; \
    grep -F '"asteval==1.0.6"' /tmp/checkov-src/setup.py; \
    sed -i 's/"asteval==1\.0\.6"/"asteval==1.0.9"/' /tmp/checkov-src/setup.py; \
    uv venv --python /usr/local/bin/python3 /opt/checkov-venv; \
    uv pip install --python /opt/checkov-venv/bin/python --no-cache /tmp/checkov-src; \
    uv pip check --python /opt/checkov-venv/bin/python; \
    ln -sf /opt/checkov-venv/bin/checkov /usr/local/bin/checkov; \
    /usr/local/bin/checkov --version; \
    rm -rf /tmp/checkov-src
RUN $TOOLSENV_PIP install --no-cache-dir schemathesis \
    && ln -sf /opt/toolsenv/bin/schemathesis /usr/local/bin/schemathesis
# MobSFScan pins Semgrep 1.172.0; isolate it so it cannot downgrade the
# OpenTelemetry packages required by WSHawk/FastAPI in /opt/toolsenv.
RUN uv venv --python /usr/local/bin/python3 /opt/mobsfscan-venv \
    && uv pip install --python /opt/mobsfscan-venv/bin/python --no-cache "mobsfscan==1.2.0" \
    && uv pip check --python /opt/mobsfscan-venv/bin/python \
    && ln -sf /opt/mobsfscan-venv/bin/mobsfscan /usr/local/bin/mobsfscan
RUN $TOOLSENV_PIP install --no-cache-dir ldapdomaindump \
    && ln -sf /opt/toolsenv/bin/ldapdomaindump /usr/local/bin/ldapdomaindump
RUN $TOOLSENV_PIP install --no-cache-dir impacket \
    && for s in secretsdump.py GetUserSPNs.py GetNPUsers.py psexec.py smbexec.py wmiexec.py ntlmrelayx.py; do \
         [ -e "/opt/toolsenv/bin/$s" ] && ln -sf "/opt/toolsenv/bin/$s" "/usr/local/bin/$s" || true; \
       done
RUN $TOOLSENV_PIP install --no-cache-dir bloodhound \
    && ln -sf /opt/toolsenv/bin/bloodhound-python /usr/local/bin/bloodhound-python
RUN $TOOLSENV_PIP install --no-cache-dir sherlock-project \
    && ln -sf /opt/toolsenv/bin/sherlock /usr/local/bin/sherlock
RUN $TOOLSENV_PIP install --no-cache-dir bandit \
    && ln -sf /opt/toolsenv/bin/bandit /usr/local/bin/bandit
RUN $TOOLSENV_PIP install --no-cache-dir cloudsplaining \
    && ln -sf /opt/toolsenv/bin/cloudsplaining /usr/local/bin/cloudsplaining
# njsscan pins Semgrep 1.172.0. Keep that dependency set isolated from \
# the shared tools environment and its security upgrades. \
RUN uv venv --python /usr/local/bin/python3 /opt/njsscan-venv \
    && uv pip install --python /opt/njsscan-venv/bin/python --no-cache njsscan \
    && uv pip check --python /opt/njsscan-venv/bin/python \
    && ln -sf /opt/njsscan-venv/bin/njsscan /usr/local/bin/njsscan \
    && /usr/local/bin/njsscan --help >/dev/null
# MobSFScan and njsscan use libsast to call the shared /usr/local/bin/semgrep CLI.
# Remove only their bundled Semgrep Python dependency; the scanner venvs remain isolated.
RUN set -eux; \
    strip_bundled_semgrep() { \
      interpreter="$1"; \
      package="$2"; \
      "$interpreter" -c 'import importlib.metadata as md, re, sys; from pathlib import Path; p = Path(md.distribution(sys.argv[1])._path) / "METADATA"; text = p.read_text(); text, count = re.subn(r"(?m)^Requires-Dist: semgrep\s*==\s*1\.172\.0\s*$", "", text); assert count == 1, (p, count); p.write_text(text)' "$package"; \
      uv pip uninstall --python "$interpreter" semgrep; \
    }; \
    strip_bundled_semgrep /opt/mobsfscan-venv/bin/python mobsfscan; \
    strip_bundled_semgrep /opt/njsscan-venv/bin/python njsscan

RUN $TOOLSENV_PIP install --no-cache-dir snallygaster \
    && ln -sf /opt/toolsenv/bin/snallygaster /usr/local/bin/snallygaster
# AltDNS is legacy and requires the LOG symbol removed by newer tldextract releases.
# Keep its compatibility pin isolated from the shared tools environment.
RUN uv venv --python /usr/local/bin/python3 /opt/altdns-venv \
    && uv pip install --python /opt/altdns-venv/bin/python --no-cache "py-altdns" "tldextract==3.4.4" \
    && uv pip check --python /opt/altdns-venv/bin/python \
    && ln -sf /opt/altdns-venv/bin/altdns /usr/local/bin/altdns \
    && /usr/local/bin/altdns --help >/dev/null
# Dirhunt is old and requires Click <8. Keep its legacy dependency isolated.
# Python 3.13+ removed cgi; legacy-cgi restores that import for this tool only.
RUN uv venv --python /usr/local/bin/python3 /opt/dirhunt-venv \
    && uv pip install --python /opt/dirhunt-venv/bin/python --no-cache "dirhunt==1.0.0" "legacy-cgi==2.6.4" \
    && uv pip check --python /opt/dirhunt-venv/bin/python \
    && /opt/dirhunt-venv/bin/python -c "import cgi" \
    && ln -sf /opt/dirhunt-venv/bin/dirhunt /usr/local/bin/dirhunt \
    && /usr/local/bin/dirhunt --help >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir ssh-audit \
    && ln -sf /opt/toolsenv/bin/ssh-audit /usr/local/bin/ssh-audit
RUN $TOOLSENV_PIP install --no-cache-dir wapiti3 \
    && ln -sf /opt/toolsenv/bin/wapiti /usr/local/bin/wapiti
RUN $TOOLSENV_PIP install --no-cache-dir "git+https://github.com/devanshbatham/ParamSpider.git" \
    && ln -sf /opt/toolsenv/bin/paramspider /usr/local/bin/paramspider
RUN $TOOLSENV_PIP install --no-cache-dir git-dumper \
    && ln -sf /opt/toolsenv/bin/git-dumper /usr/local/bin/git-dumper
# Several of the plain-script tools below (firebase-scanner, graphql-cop,
# metagoofil, origin-ip lookup, github-leak-scan) assume `requests` is
# just available, and linkfinder/secretfinder assume `jsbeautifier` is -
# neither was ever installed on its own, so those tools were crashing
# with ModuleNotFoundError. Install both once, system-wide in toolsenv,
# so every script that imports them can find them.
RUN $TOOLSENV_PIP install --no-cache-dir requests jsbeautifier simplejson requests-file termcolor PySocks
# whatwaf's own setup.py interactively prompts (raw_input) and can't run
# non-interactively, so skip it and just clone the repo + run the script
# directly instead of installing it as a package. Deps go into toolsenv too.
RUN git clone --depth 1 https://github.com/Ekultek/WhatWaf /opt/tools/whatwaf \
    && mkdir -p /root/.whatwaf/files /root/.whatwaf/plugins /root/.whatwaf/tampers \
    && cp -a /opt/tools/whatwaf/content/files/. /root/.whatwaf/files/ \
    && cp -a /opt/tools/whatwaf/content/plugins/. /root/.whatwaf/plugins/ \
    && cp -a /opt/tools/whatwaf/content/tampers/. /root/.whatwaf/tampers/ \
    && $TOOLSENV_PIP install --no-cache-dir -r /opt/tools/whatwaf/requirements.txt \
    && printf '#!/bin/sh\ncd /opt/tools/whatwaf\nexec /opt/toolsenv/bin/python3 /opt/tools/whatwaf/whatwaf "$@"\n' > /usr/local/bin/whatwaf \
    && chmod +x /usr/local/bin/whatwaf \
    && /usr/local/bin/whatwaf -h >/dev/null

# ---------------------------------------------------------------------------
# Ruby gems and Node/npm global tools.
# ---------------------------------------------------------------------------
RUN gem install wpscan --no-document
RUN gem install brakeman --no-document
RUN npm install -g retire \
    && test -x /opt/node24/bin/retire
# MDN's documented CLI requires Node.js 24 or newer.
# Pin its production runtime and override the affected transitive glob release.
# Trivy reports CVE-2026-162268 fixed in glob 15.0.14; pin that patched release.
WORKDIR /opt/tools
RUN git clone --depth 1 https://github.com/luisfontes19/xxexploiter xxexploiter
WORKDIR /opt/tools/xxexploiter
# The upstream CLI ships with stale Axios/Express dependency locks.
# Update its supported top-level packages and pin the affected production
# transitives before building, then prune dev packages from the final image.
RUN node - <<'NODE'
const fs = require("node:fs");
const packageJson = JSON.parse(fs.readFileSync("package.json", "utf8"));
packageJson.dependencies.axios = "1.22.0";
packageJson.dependencies.express = "4.21.2";
packageJson.overrides = {
  ...(packageJson.overrides || {}),
  axios: {
    "follow-redirects": "1.16.2",
    "form-data": "4.0.6",
  },
  express: {
    "body-parser": "1.20.9",
    cookie: "0.7.2",
    "path-to-regexp": "0.1.13",
    "proxy-addr": "2.0.8",
    qs: "6.16.1",
    send: "0.19.0",
    "serve-static": "1.16.0",
  },
};
fs.writeFileSync("package.json", JSON.stringify(packageJson, null, 2));
NODE
RUN npm install --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev --no-audit --no-fund \
    && npm ls --omit=dev axios express body-parser cookie follow-redirects form-data path-to-regexp proxy-addr qs send serve-static \
    && printf '#!/bin/sh\nexec /opt/node24/bin/node /opt/tools/xxexploiter/dist/cli.js "$@"\n' > /usr/local/bin/xxexploiter \
    && chmod +x /usr/local/bin/xxexploiter
WORKDIR /

RUN mkdir -p /opt/node24/lib/node_modules/oposite-mdn-observatory-runtime \
    && printf '%s\n' '{"private":true,"dependencies":{"@mdn/mdn-http-observatory":"1.7.2"},"overrides":{"glob":"15.0.14"}}' > /opt/node24/lib/node_modules/oposite-mdn-observatory-runtime/package.json \
    && npm install --prefix /opt/node24/lib/node_modules/oposite-mdn-observatory-runtime --omit=dev --no-audit --no-fund \
    && test -x /opt/node24/lib/node_modules/oposite-mdn-observatory-runtime/node_modules/.bin/mdn-http-observatory-scan \
    && test "$(node -p "require('/opt/node24/lib/node_modules/oposite-mdn-observatory-runtime/node_modules/glob/package.json').version")" = "15.0.14" \
    && ln -sf /opt/node24/lib/node_modules/oposite-mdn-observatory-runtime/node_modules/.bin/mdn-http-observatory-scan /usr/local/bin/observatory \
    && /usr/local/bin/observatory --help >/dev/null \
    && rm -rf /opt/node24/lib/node_modules/npm \
    && rm -f /opt/node24/bin/npm /opt/node24/bin/npx

# ---------------------------------------------------------------------------
# Tools that are a plain script repo (no PyPI package, no compiled
# release) - clone the repo and wire up a tiny launcher under the exact
# binary name OPOSITE's registry expects.
# ---------------------------------------------------------------------------
RUN mkdir -p /opt/tools

RUN git clone --depth 1 https://github.com/sullo/nikto /opt/tools/nikto \
    && printf '#!/bin/sh\nexec perl /opt/tools/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

RUN git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/tools/testssl \
    && ln -s /opt/tools/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && chmod +x /opt/tools/testssl/testssl.sh

RUN git clone --depth 1 https://github.com/m0rtem/CloudFail /opt/tools/cloudfail \
    && printf '#!/bin/sh\nexec python3 /opt/tools/cloudfail/cloudfail.py "$@"\n' > /usr/local/bin/cloudfail \
    && chmod +x /usr/local/bin/cloudfail

RUN git clone --depth 1 https://github.com/Tuhinshubhra/CMSeeK /opt/tools/cmseek \
    && printf '#!/bin/sh\nworkdir=$(mktemp -d /tmp/oposite-cmseek.XXXXXX) || exit 1\ncd "$workdir" || exit 1\n/opt/toolsenv/bin/python3 /opt/tools/cmseek/cmseek.py "$@"\nstatus=$?\nrm -rf "$workdir"\nexit "$status"\n' > /usr/local/bin/cmseek \
    && chmod +x /usr/local/bin/cmseek \
    && /usr/local/bin/cmseek --help >/dev/null

RUN git clone --depth 1 https://github.com/hisxo/gitGraber /opt/tools/gitgraber \
    && printf '#!/bin/sh\nexec python3 /opt/tools/gitgraber/gitGraber.py "$@"\n' > /usr/local/bin/gitgraber \
    && chmod +x /usr/local/bin/gitgraber

RUN git clone --depth 1 https://github.com/GerbenJavado/LinkFinder /opt/tools/linkfinder \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/linkfinder/linkfinder.py "$@"\n' > /usr/local/bin/linkfinder \
    && chmod +x /usr/local/bin/linkfinder \
    && /usr/local/bin/linkfinder -h >/dev/null

RUN git clone --depth 1 https://github.com/m4ll0k/SecretFinder /opt/tools/secretfinder \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/secretfinder/SecretFinder.py "$@"\n' > /usr/local/bin/secretfinder \
    && chmod +x /usr/local/bin/secretfinder \
    && /usr/local/bin/secretfinder -h >/dev/null

RUN git clone --depth 1 https://github.com/codingo/NoSQLMap /opt/tools/nosqlmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/nosqlmap/nosqlmap.py "$@"\n' > /usr/local/bin/nosqlmap \
    && chmod +x /usr/local/bin/nosqlmap

RUN git clone --depth 1 https://github.com/arxenix/firebase-scanner /opt/tools/firebase-scanner \
    && printf '#!/bin/sh\nexec python3 /opt/tools/firebase-scanner/scanner.py "$@"\n' > /usr/local/bin/firebase-scanner \
    && chmod +x /usr/local/bin/firebase-scanner

RUN test -s /opt/tools/xxexploiter/dist/cli.js && test -x /usr/local/bin/xxexploiter

RUN git clone --depth 1 https://github.com/laramies/metagoofil /opt/tools/metagoofil \
    && printf '#!/bin/sh\nexec python3 /opt/tools/metagoofil/metagoofil.py "$@"\n' > /usr/local/bin/metagoofil \
    && chmod +x /usr/local/bin/metagoofil

RUN git clone --depth 1 https://github.com/dolevf/graphql-cop /opt/tools/graphql-cop \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 "/opt/tools/graphql-cop/graphql-cop.py" "$@"\n' > /usr/local/bin/graphql-cop \
    && chmod +x /usr/local/bin/graphql-cop \
    && /usr/local/bin/graphql-cop --help >/dev/null

RUN git clone --depth 1 https://github.com/swisskyrepo/SSRFmap /opt/tools/ssrfmap \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/ssrfmap/ssrfmap.py "$@"\n' > /usr/local/bin/ssrfmap \
    && chmod +x /usr/local/bin/ssrfmap \
    && /usr/local/bin/ssrfmap --help >/dev/null

RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/tools/jwt_tool \
    && printf '#!/bin/sh\nexec python3 /opt/tools/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool

RUN git -c http.version=HTTP/1.1 clone --depth 1 --branch v1.3.10 https://github.com/cddmp/enum4linux-ng.git /opt/tools/enum4linux-ng \
    && uv pip install --python /opt/toolsenv/bin/python --no-cache -r /opt/tools/enum4linux-ng/requirements.txt \
    && uv pip check --python /opt/toolsenv/bin/python \
    && /opt/toolsenv/bin/python -c 'from impacket import nmb, smb, smbconnection, smb3; from ldap3 import Server, Connection, DSA; import yaml' \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 "/opt/tools/enum4linux-ng/enum4linux-ng.py" "$@"\n' > /usr/local/bin/enum4linux-ng \
    && chmod +x /usr/local/bin/enum4linux-ng

RUN git clone --depth 1 https://github.com/epinna/tplmap /opt/tools/tplmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/tplmap/tplmap.py "$@"\n' > /usr/local/bin/tplmap \
    && chmod +x /usr/local/bin/tplmap

RUN git clone --depth 1 https://github.com/s0md3v/Photon /opt/tools/photon \
    && $TOOLSENV_PIP install --no-cache-dir -r /opt/tools/photon/requirements.txt \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/photon/photon.py "$@"\n' > /usr/local/bin/photon \
    && chmod +x /usr/local/bin/photon

RUN git clone --depth 1 https://github.com/OWASP/joomscan /opt/tools/joomscan \
    && printf '#!/bin/sh\nexec perl /opt/tools/joomscan/joomscan.pl "$@"\n' > /usr/local/bin/joomscan \
    && chmod +x /usr/local/bin/joomscan

RUN git clone --depth 1 https://github.com/pentestmonkey/smtp-user-enum /opt/tools/smtp-user-enum \
    && printf '#!/bin/sh\nexec perl /opt/tools/smtp-user-enum/smtp-user-enum.pl "$@"\n' > /usr/local/bin/smtp-user-enum \
    && chmod +x /usr/local/bin/smtp-user-enum

# whatweb (ruby, repo vendors its own deps - no gem install needed)
RUN git clone --depth 1 https://github.com/urbanadventurer/WhatWeb /opt/tools/whatweb \
    && printf '#!/bin/sh\nexec ruby /opt/tools/whatweb/whatweb "$@"\n' > /usr/local/bin/whatweb \
    && chmod +x /usr/local/bin/whatweb

# commix (python)
RUN git clone --depth 1 https://github.com/commixproject/commix /opt/tools/commix \
    && printf '#!/bin/sh\nexec python3 /opt/tools/commix/commix.py "$@"\n' > /usr/local/bin/commix \
    && chmod +x /usr/local/bin/commix

# rdp-sec-check (perl)
RUN git clone --depth 1 https://github.com/CiscoCXSecurity/rdp-sec-check /opt/tools/rdp-sec-check \
    && printf '#!/bin/sh\nexec perl /opt/tools/rdp-sec-check/rdp-sec-check.pl "$@"\n' > /usr/local/bin/rdp-sec-check \
    && chmod +x /usr/local/bin/rdp-sec-check

# ppmap - prototype pollution scanner (python)
RUN git clone --depth 1 https://github.com/kleiton0x00/ppmap /opt/tools/ppmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/ppmap/ppmap.py "$@"\n' > /usr/local/bin/ppmap \
    && chmod +x /usr/local/bin/ppmap

RUN set -eux; \
    curl -fsSL https://github.com/bee-san/RustScan/releases/download/2.4.1/x86_64-linux-rustscan.tar.gz.zip -o /tmp/rustscan.zip; \
    unzip -p /tmp/rustscan.zip "*.tar.gz" > /tmp/rustscan.tar.gz; \
    mkdir -p /tmp/rustscan; \
    tar -xzf /tmp/rustscan.tar.gz -C /tmp/rustscan; \
    binary="$(find /tmp/rustscan -type f -name rustscan | head -n 1)"; \
    test -n "$binary"; \
    install -m 0755 "$binary" /usr/local/bin/rustscan; \
    /usr/local/bin/rustscan --version; \
    rm -rf /tmp/rustscan /tmp/rustscan.zip /tmp/rustscan.tar.gz


# Upgrade vulnerable dependencies without overriding another tool's dependency contract.
# Semgrep has its own virtualenv and is resolved independently from the shared tools environment.
RUN set -eux; \
    upgrade_if_installed() { \
      interpreter="$1"; \
      spec="$2"; \
      package="${spec%%==*}"; \
      if "$interpreter" -c 'import importlib.metadata,sys; importlib.metadata.version(sys.argv[1])' "$package" >/dev/null 2>&1; then \
        uv pip install --python "$interpreter" --no-cache --upgrade "$spec"; \
      fi; \
    }; \
    for spec in \
      "PyJWT==2.15.1" \
      "cryptography==51.0.1" \
      "dnspython==2.9.2" \
      "pyOpenSSL==26.5.1" \
      "requests==2.33.0" \
      "wcmatch==13.0.0"; do \
      upgrade_if_installed /opt/toolsenv/bin/python "$spec"; \
      upgrade_if_installed /opt/checkov-venv/bin/python "$spec"; \
      upgrade_if_installed /opt/dirhunt-venv/bin/python "$spec"; \
      upgrade_if_installed /opt/theharvester-venv/bin/python "$spec"; \
      upgrade_if_installed /opt/netexec-venv/bin/python "$spec"; \
    done; \
    # These scanners use the shared Semgrep CLI, so their own venvs can receive patched dependencies. \
    for env in /opt/mobsfscan-venv /opt/njsscan-venv; do \
      for spec in \
        "PyJWT==2.15.1" \
        "mcp==1.30.0" \
        "wcmatch==13.0.0" \
        "opentelemetry-api==1.46.2" \
        "opentelemetry-sdk==1.46.2" \
        "opentelemetry-exporter-otlp-proto-http==1.46.2" \
        "opentelemetry-instrumentation==0.67b2" \
        "opentelemetry-instrumentation-logging==0.67b2" \
        "opentelemetry-instrumentation-requests==0.67b2" \
        "opentelemetry-instrumentation-threading==0.67b2" \
        "opentelemetry-semantic-conventions==0.67b2"; do \
        upgrade_if_installed "$env/bin/python" "$spec"; \
      done; \
    done; \
    upgrade_if_installed /opt/toolsenv/bin/python "asteval==1.0.9"; \
    upgrade_if_installed /opt/toolsenv/bin/python "mcp==1.30.0"; \
    uv pip install --python /opt/toolsenv/bin/python --no-cache --upgrade \
      "opentelemetry-api==1.46.2" \
      "opentelemetry-sdk==1.46.2" \
      "opentelemetry-exporter-otlp-proto-http==1.46.2" \
      "opentelemetry-instrumentation==0.67b2" \
      "opentelemetry-instrumentation-logging==0.67b2" \
      "opentelemetry-instrumentation-requests==0.67b2" \
      "opentelemetry-instrumentation-threading==0.67b2" \
      "opentelemetry-semantic-conventions==0.67b2"; \
    uv pip install --python /opt/toolsenv/bin/python --no-cache requests-file; \
    /opt/toolsenv/bin/python -c 'from requests_file import FileAdapter'; \
    uv pip check --python /opt/toolsenv/bin/python; \
    /opt/semgrep-venv/bin/python -c 'import click, jsonschema, mcp, wcmatch; from opentelemetry import trace; from opentelemetry.sdk.trace import TracerProvider; print("Semgrep dependency imports passed")'; \
    uv pip check --python /opt/semgrep-venv/bin/python; \
    /usr/local/bin/semgrep --version; \
    /usr/local/bin/semgrep mcp --help >/dev/null; \
    printf 'rules:\n  - id: oposite-smoke-eval\n    pattern: eval($X)\n    message: smoke test\n    languages: [python]\n    severity: WARNING\n' > /tmp/oposite-semgrep-smoke.yml; \
    printf 'eval("1 + 1")\n' > /tmp/oposite-semgrep-smoke.py; \
    /usr/local/bin/semgrep scan --config /tmp/oposite-semgrep-smoke.yml --quiet /tmp/oposite-semgrep-smoke.py; \
    /opt/checkov-venv/bin/python -c 'from asteval import Interpreter; assert Interpreter().eval("1 + 1") == 2'; \
    uv pip check --python /opt/checkov-venv/bin/python; \
    uv pip check --python /opt/dirhunt-venv/bin/python; \
    uv pip check --python /opt/theharvester-venv/bin/python; \
    uv pip check --python /opt/netexec-venv/bin/python; \
    /opt/netexec-venv/bin/python -c 'import certipy; print("Certipy import passed")'; \
    uv pip check --python /opt/njsscan-venv/bin/python; \
    uv pip check --python /opt/mobsfscan-venv/bin/python; \
    /opt/mobsfscan-venv/bin/python -c 'import importlib.metadata as md; from pathlib import Path; from libsast.core_sgrep.helpers import invoke_semgrep; assert md.version("mobsfscan") == "1.2.0"; assert not any(d.metadata.get("Name", "").lower() == "semgrep" for d in md.distributions()); r = invoke_semgrep([Path("/tmp/oposite-semgrep-smoke.py")], "/tmp/oposite-semgrep-smoke.yml"); assert not r["errors"] and r["results"]; print("MobSFScan shared Semgrep CLI passed")'; \
    /opt/njsscan-venv/bin/python -c 'import importlib.metadata as md; from pathlib import Path; from libsast.core_sgrep.helpers import invoke_semgrep; assert md.version("njsscan"); assert not any(d.metadata.get("Name", "").lower() == "semgrep" for d in md.distributions()); r = invoke_semgrep([Path("/tmp/oposite-semgrep-smoke.py")], "/tmp/oposite-semgrep-smoke.yml"); assert not r["errors"] and r["results"]; print("njsscan shared Semgrep CLI passed")'; \
    /usr/local/bin/njsscan --help >/dev/null; \
    /usr/local/bin/mobsfscan --help >/dev/null

# Reinstall and verify Impacket after the shared-environment security upgrades.
# enum4linux-ng imports Impacket directly; keep it available in the launcher's interpreter.
RUN set -eux; \
    uv pip install --python /opt/toolsenv/bin/python --no-cache impacket; \
    uv pip check --python /opt/toolsenv/bin/python; \
    /opt/toolsenv/bin/python -c 'from impacket import nmb, smb, smbconnection, smb3; from ldap3 import Server, Connection, DSA; import yaml'

RUN git clone --depth 1 --branch v0.17.0 https://github.com/aquasecurity/kube-bench /opt/kube-bench-config

RUN set -eux; \
    mkdir -p /opt/perl5; \
    PERL_MM_USE_DEFAULT=1 PERL_MM_OPT="INSTALL_BASE=/opt/perl5" cpan -T Encoding::BER; \
    PERL5LIB=/opt/perl5/lib/perl5 perl -MEncoding::BER -e 'exit 0'

# pip is build-only. Remove its vendored SBOM and launchers from every runtime
# virtualenv, and remove the builder's global pip before copying executables.
RUN set -eux; \
    for env in /opt/toolsenv /opt/semgrep-venv /opt/checkov-venv /opt/dirhunt-venv /opt/theharvester-venv /opt/netexec-venv /opt/mobsfscan-venv /opt/njsscan-venv; do \
      test -x "$env/bin/python"; \
      site="$("$env/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
      rm -rf "$site/pip" "$site"/pip-*.dist-info "$site"/pip-*.egg-info; \
      rm -f "$env/bin/pip" "$env/bin/pip3" "$env/bin/pip3.14"; \
    done; \
    python3 -m pip uninstall -y pip; \
    rm -rf /usr/local/lib/python3.14/ensurepip /usr/local/lib/python3.14/site-packages/pip /usr/local/lib/python3.14/site-packages/pip-*.dist-info; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14

# Trim everything in this stage that the FINAL stage won't bother copying
# anyway (this only shrinks builder-stage layers/cache, not the final
# image, but keeps the copy step below faster and cleaner).
RUN find /opt/tools -maxdepth 2 -type d -name ".git" -exec rm -rf {} + \
    && go clean -cache -modcache -fuzzcache -testcache \
    && rm -rf /root/.cache/go-build /root/go/pkg/mod /usr/local/go/pkg/mod/cache \
    && rm -rf /var/cache/apt /root/.cache/pip /opt/toolsenv/.cache

# ---------------------------------------------------------------------------
# STAGE 2: final - a fresh slim image with ONLY what's needed to run the
# tools: their runtime interpreters/libs (perl, ruby, nodejs - no -dev
# packages, no build-essential, no Go toolchain, no curl/wget/unzip; git is retained for git-dumper),
# plus the compiled binaries, the isolated Python venv, and the cloned
# script repos copied over from the builder stage above.
# ---------------------------------------------------------------------------
RUN timeout 180s env XDG_CACHE_HOME=/root/.cache wpscan --update \
    && test -d /root/.cache/wpscan/db

FROM python:3.14-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    perl \
    git \
    ruby \
    libcurl4 \
    ca-certificates \
    smbclient \
    samba-common-bin \
    nmap \
    sslscan \
    whois \
    dnsutils \
    hydra \
    ike-scan \
    hashcat \
    bsdextrautils \
    libwww-perl \
    libconvert-asn1-perl \
    libxml-writer-perl \
    libcap2-bin \
    && setcap cap_net_raw+eip /usr/bin/nmap \
    && useradd --system --create-home --home-dir /home/oposite --shell /usr/sbin/nologin oposite \
    && mkdir -p /home/oposite/.local/share/hashcat/sessions \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# This service only needs FastAPI/uvicorn for its own tiny executor app -
# none of the public backend's own requirements.txt.
RUN python3 -m pip install --no-cache-dir fastapi "uvicorn[standard]" \
    && python3 -m pip install --no-cache-dir --upgrade "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0" \
    && python3 -m pip check \
    && python3 -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip /usr/local/lib/python3.14/site-packages/pip /usr/local/lib/python3.14/site-packages/pip-*.dist-info \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14

COPY --from=builder /usr/local/bin /usr/local/bin
COPY --from=builder /opt/cloudbrute /opt/cloudbrute
COPY --from=builder /opt/node24 /opt/node24
COPY --from=builder /opt/perl5 /opt/perl5
COPY --from=builder /opt/kube-bench-config/cfg /etc/kube-bench/cfg
COPY --from=builder /usr/local/go /usr/local/go
COPY --from=builder /opt/toolsenv /opt/toolsenv
COPY --from=builder /opt/semgrep-venv /opt/semgrep-venv
COPY --from=builder /opt/checkov-venv /opt/checkov-venv
COPY --from=builder /opt/dirhunt-venv /opt/dirhunt-venv
COPY --from=builder /opt/dnsrecon-venv /opt/dnsrecon-venv
COPY --from=builder /opt/altdns-venv /opt/altdns-venv
COPY --from=builder /opt/theharvester-venv /opt/theharvester-venv
COPY --from=builder /opt/netexec-venv /opt/netexec-venv
COPY --from=builder /opt/mobsfscan-venv /opt/mobsfscan-venv
COPY --from=builder /opt/njsscan-venv /opt/njsscan-venv
COPY --from=builder /opt/tools /opt/tools
COPY --from=builder /root/.whatwaf /home/oposite/.whatwaf
COPY --from=builder /root/.cache/wpscan /home/oposite/.cache/wpscan
COPY --from=builder /var/lib/gems /var/lib/gems

COPY guardian /app/guardian
COPY tools_service/app.py .
COPY tools_service/allowed_commands.json /app/allowed_commands.json
COPY tools_service/paramspider_wrapper.py /usr/local/bin/paramspider-isolated
RUN chmod +x /usr/local/bin/paramspider-isolated

ENV PATH="/opt/node24/bin:/usr/local/go/bin:${PATH}"
ENV PERL5LIB="/opt/perl5/lib/perl5"

# enum4linux-ng checks its four Samba client executables before it parses
# arguments, including --help. Keep this smoke check in the final image,
# where those runtime commands are installed, not in the builder stage.
RUN for dependency in nmblookup net rpcclient smbclient; do \
        command -v "$dependency" >/dev/null || { echo "Missing enum4linux-ng dependency: $dependency" >&2; exit 1; }; \
    done \
    && /opt/toolsenv/bin/python -c 'from impacket import nmb, smb, smbconnection, smb3; from ldap3 import Server, Connection, DSA; import yaml' \
    && /usr/local/bin/enum4linux-ng --help >/dev/null

# Smoke-test key tools in the FINAL runtime image, not just the builder stage.
RUN /usr/local/go/bin/go version >/dev/null \
    && /usr/local/bin/trufflehog --version >/dev/null \
    && /usr/local/bin/nxc smb -h >/dev/null \
    && /usr/local/bin/theHarvester -h >/dev/null \
    && /usr/local/bin/observatory --help >/dev/null \
    && /usr/local/bin/rustscan --version >/dev/null \
    && /usr/local/bin/trivy --version >/dev/null \
    && /usr/local/bin/wshawk --help >/dev/null \
    && git --version >/dev/null \
    && /usr/local/bin/xxexploiter --help >/dev/null \
    && perl -MEncoding::BER -e 'exit 0' \
    && /usr/local/bin/semgrep --version >/dev/null \
    && /usr/local/bin/njsscan --help >/dev/null \
    && /usr/local/bin/mobsfscan --help >/dev/null \
    && /usr/local/bin/checkov --version >/dev/null \
    && /usr/local/bin/dirhunt --help >/dev/null \
    && /usr/local/bin/paramspider-isolated --help >/dev/null \
    && /usr/local/bin/dalfox --help >/dev/null \
    && /usr/local/bin/ssllabs-scan -h >/dev/null \
    && /usr/local/bin/amass -h >/dev/null \
    && /usr/local/bin/cloudbrute -h >/dev/null \
    && /usr/local/bin/dnsx -h >/dev/null \
    && /usr/local/bin/ffuf -h >/dev/null \
    && /usr/local/bin/gau -h >/dev/null \
    && /usr/local/bin/gitleaks -h >/dev/null \
    && /usr/local/bin/gobuster -h >/dev/null \
    && /usr/local/bin/gosec -h >/dev/null \
    && /usr/local/bin/dnsrecon -h >/dev/null \
    && /usr/local/bin/altdns --help >/dev/null \
    && /usr/local/bin/droopescan --help >/dev/null \
    && /usr/local/bin/graphql-cop --help >/dev/null \
    && /usr/local/bin/wpscan --version >/dev/null \
    && test -d /home/oposite/.cache/wpscan/db \
    && perl -MXML::Writer -e 'exit 0' \
    && /usr/local/bin/gospider -h >/dev/null \
    && /usr/local/bin/gowitness -h >/dev/null \
    && /usr/local/bin/httpx -h >/dev/null \
    && /usr/local/bin/interactsh-client -h >/dev/null \
    && /usr/local/bin/katana -h >/dev/null \
    && /usr/local/bin/kr -h >/dev/null \
    && /usr/local/bin/kube-bench -h >/dev/null \
    && /usr/local/bin/naabu -h >/dev/null \
    && /usr/local/bin/nuclei -h >/dev/null \
    && /usr/local/bin/osv-scanner -h >/dev/null \
    && /usr/local/bin/s3scanner -h >/dev/null \
    && /usr/local/bin/subfinder -h >/dev/null \
    && test -s /opt/cloudbrute/data/storage_small.txt \
    && test -f /opt/cloudbrute/config/config.yaml

RUN chown -R oposite:oposite /app /home/oposite

ENV PORT=8080
ENV HOME=/home/oposite
EXPOSE 8080
USER oposite
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]

CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
