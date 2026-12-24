# ---------------------------------------------------------------------------
# STAGE 1: builder - everything needed to COMPILE/INSTALL the tools, but
# none of which is needed to RUN them. The entire Go toolchain,
# build-essential, dev headers, git, curl/wget/unzip/gnupg etc. only exist
# in this stage and never reach the final image. This is the fix for the
# tools-service image being too heavy to actually deploy (it built and
# pushed fine every time, but Railway could never start the container -
# confirmed by a minimal test image deploying fine on the same service).
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    perl \
    cpanminus \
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

RUN cpanm --notest --local-lib-contained /opt/perl5 Encoding::BER

# Keep Go only for the two tools without published Linux release binaries.
# All other Go-based tools are installed from upstream, versioned release assets.
# This removes 22 source builds from the Railway image build.
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in amd64) NODE_ARCH=x64 ;; arm64) NODE_ARCH=arm64 ;; *) echo "Unsupported Node architecture: ${TARGETARCH}" >&2; exit 1 ;; esac; \
    NODE_VERSION="$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c 'import json,sys; print(next(x["version"][1:] for x in json.load(sys.stdin) if x["version"].startswith("v24.")))')"; \
    mkdir -p /opt/node24; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" | tar -xJ -C /opt/node24 --strip-components=1; \
    /opt/node24/bin/node --version
RUN curl -fsSL https://go.dev/dl/go1.27.5.linux-amd64.tar.gz | tar -C /usr/local -xz
ENV PATH="/opt/node24/bin:/usr/local/go/bin:${PATH}"
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
ENV PATH="/root/.local/bin:${PATH}"
ENV GOBIN=/usr/local/bin
ENV GOFLAGS="-buildvcs=false"

RUN set -eux; \
    install_archive_tool() { \
      tool="$1"; url="$2"; kind="$3"; dir="$(mktemp -d)"; \
      curl -fsSL "$url" -o "$dir/archive"; \
      mkdir "$dir/out"; \
      if [ "$kind" = "zip" ]; then unzip -q "$dir/archive" -d "$dir/out"; \
      else tar -xzf "$dir/archive" -C "$dir/out"; fi; \
      binary="$(find "$dir/out" -type f -iname "$tool" | head -n 1)"; \
      if [ -z "$binary" ]; then binary="$(find "$dir/out" -type f -perm /111 | head -n 1)"; fi; \
      test -n "$binary"; \
      install -m 0755 "$binary" "/usr/local/bin/$tool"; \
      rm -rf "$dir"; \
    }; \
    install_binary_tool() { \
      tool="$1"; url="$2"; \
      curl -fsSL "$url" -o "/usr/local/bin/$tool"; \
      chmod 0755 "/usr/local/bin/$tool"; \
    }; \
    install_archive_tool subfinder "https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip" zip; \
    install_archive_tool nuclei "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip" zip; \
    install_archive_tool naabu "https://github.com/projectdiscovery/naabu/releases/download/v2.8.0/naabu_2.8.0_linux_amd64.zip" zip; \
    install_archive_tool httpx "https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip" zip; \
    install_archive_tool katana "https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_linux_amd64.zip" zip; \
    install_archive_tool interactsh-client "https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-client_1.4.1_linux_amd64.zip" zip; \
    install_archive_tool dnsx "https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/dnsx_1.3.1_linux_amd64.zip" zip; \
    install_archive_tool ffuf "https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz" tar; \
    install_archive_tool waybackurls "https://github.com/tomnomnom/waybackurls/releases/download/v0.1.0/waybackurls-linux-amd64-0.1.0.tgz" tar; \
    install_binary_tool gowitness "https://github.com/sensepost/gowitness/releases/download/3.2.2/gowitness-3.2.2-linux-amd64"; \
    install_archive_tool gau "https://github.com/lc/gau/releases/download/v2.2.4/gau_2.2.4_linux_amd64.tar.gz" tar; \
    install_archive_tool gospider "https://github.com/jaeles-project/gospider/releases/download/v1.1.6/gospider_v1.1.6_linux_x86_64.zip" zip; \
    install_archive_tool gosec "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz" tar; \
    install_binary_tool osv-scanner "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64"; \
    install_archive_tool dalfox "https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-linux-x86_64.tar.gz" tar; \
    install_archive_tool gitleaks "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz" tar; \
    install_archive_tool cloudbrute "https://github.com/0xsha/CloudBrute/releases/download/v1.0.7/cloudbrute_1.0.7_Linux_x86_64.tar.gz" tar; \
    install_archive_tool ssllabs-scan "https://github.com/ssllabs/ssllabs-scan/releases/download/v1.4.0/ssllabs-scan_1.4.0-linux64.tgz" tar; \
    install_archive_tool gobuster "https://github.com/OJ/gobuster/releases/download/v3.8.2/gobuster_Linux_x86_64.tar.gz" tar; \
    install_archive_tool amass "https://github.com/owasp-amass/amass/releases/download/v4.2.0/amass_Linux_amd64.zip" zip; \
    install_archive_tool s3scanner "https://github.com/sa7mon/S3Scanner/releases/download/v3.1.1/S3Scanner_Linux_x86_64.tar.gz" tar; \
    go install -v github.com/PentestPad/subzy@latest; \
    go install -v github.com/Emoe/kxss@latest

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







# Kiterunner ships versioned Linux release archives. Use the upstream
# release instead of the invalid "go install .../cmd/kr" module path.
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) KR_ARCH="amd64" ;; \
      arm64) KR_ARCH="arm64" ;; \
      *) echo "Unsupported Kiterunner architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /tmp/kiterunner; \
    curl -fsSL "https://github.com/assetnote/kiterunner/releases/download/v1.0.2/kiterunner_1.0.2_linux_${KR_ARCH}.tar.gz" -o /tmp/kiterunner.tar.gz; \
    tar -xzf /tmp/kiterunner.tar.gz -C /tmp/kiterunner; \
    KR_BIN="$(find /tmp/kiterunner -type f -name kr -perm /111 | head -n 1)"; \
    test -n "$KR_BIN"; \
    install -m 0755 "$KR_BIN" /usr/local/bin/kr; \
    rm -rf /tmp/kiterunner /tmp/kiterunner.tar.gz
# trufflehog's go.mod has "replace" directives, which "go install pkg@ver"
# refuses to honor (same category of issue as Trivy below) - it ships its
# own official install script instead.
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | \
    sh -s -- -b /usr/local/bin

# Trivy ships its own install script that fetches the right prebuilt binary.
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | \
    sh -s -- -b /usr/local/bin

WORKDIR /app

# ---------------------------------------------------------------------------
# Python/pip-installable tools - the biggest batch.
#
# Most tools share /opt/toolsenv. Packages with incompatible dependency
# pins are isolated in dedicated virtualenvs below so they cannot downgrade
# dependencies used by other scanners. Keep one RUN per tool for clear failures.
# ---------------------------------------------------------------------------
RUN python3 -m venv /opt/toolsenv
ENV TOOLSENV_PIP=/opt/toolsenv/bin/pip
ENV TOOLSENV_BIN=/opt/toolsenv/bin

RUN $TOOLSENV_PIP install --no-cache-dir --upgrade pip wheel "setuptools<81"
RUN $TOOLSENV_PIP install --no-cache-dir sqlmap \
    && ln -sf /opt/toolsenv/bin/sqlmap /usr/local/bin/sqlmap
# Install the real upstream theHarvester project. The similarly named PyPI
# package is an unrelated 0.0.1 stub and does not contain the security tool.
RUN mkdir -p /opt/tools /opt/uv-python \
    && git clone --depth 1 https://github.com/laramies/theHarvester.git /opt/tools/theHarvester \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python uv python install 3.14 \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python UV_PROJECT_ENVIRONMENT=/opt/theharvester-venv uv sync --project /opt/tools/theHarvester --python 3.14 --python-preference only-managed --locked --no-dev --no-editable \
    && test "$(/opt/theharvester-venv/bin/python -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')" = "3.14" \
    && test -x /opt/theharvester-venv/bin/theHarvester \
    && ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester \
    && /usr/local/bin/theHarvester -h >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir wafw00f \
    && ln -sf /opt/toolsenv/bin/wafw00f /usr/local/bin/wafw00f
RUN $TOOLSENV_PIP install --no-cache-dir dnsrecon \
    && ln -sf /opt/toolsenv/bin/dnsrecon /usr/local/bin/dnsrecon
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
# Droopescan's published dependency range pins Cement below 2.6.99, whose
# Python 3.12 startup path imports the removed `imp` module. Keep it isolated
# on Python 3.11 rather than overriding its declared dependencies.
RUN UV_PYTHON_INSTALL_DIR=/opt/uv-python uv python install 3.11 \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python uv venv --python 3.11 --python-preference only-managed /opt/droopescan-venv \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python uv pip install --python /opt/droopescan-venv/bin/python droopescan \
    && UV_PYTHON_INSTALL_DIR=/opt/uv-python uv pip check --python /opt/droopescan-venv/bin/python \
    && test "$(/opt/droopescan-venv/bin/python -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')" = "3.11" \
    && printf '#!/bin/sh\\nexec /opt/droopescan-venv/bin/python /opt/droopescan-venv/bin/droopescan "$@"\\n' > /usr/local/bin/droopescan \
    && chmod +x /usr/local/bin/droopescan \
    && /usr/local/bin/droopescan --help >/dev/null
RUN $TOOLSENV_PIP install --no-cache-dir parsero \
    && ln -sf /opt/toolsenv/bin/parsero /usr/local/bin/parsero
RUN $TOOLSENV_PIP install --no-cache-dir dnstwist \
    && ln -sf /opt/toolsenv/bin/dnstwist /usr/local/bin/dnstwist
RUN $TOOLSENV_PIP install --no-cache-dir holehe \
    && ln -sf /opt/toolsenv/bin/holehe /usr/local/bin/holehe
RUN python3 -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir semgrep \
    && /opt/semgrep-venv/bin/pip check \
    && ln -sf /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep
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
# ScoutSuite is deferred to a dedicated cloud-audit worker image. Its dependency
# installation currently exceeds the Railway tools-image build budget.

RUN python3 -m venv /opt/checkov-venv \
    && /opt/checkov-venv/bin/pip install --no-cache-dir checkov \
    && /opt/checkov-venv/bin/pip check \
    && ln -sf /opt/checkov-venv/bin/checkov /usr/local/bin/checkov
RUN python3 -m venv /opt/schemathesis-venv \
    && /opt/schemathesis-venv/bin/pip install --no-cache-dir schemathesis \
    && /opt/schemathesis-venv/bin/pip check \
    && ln -sf /opt/schemathesis-venv/bin/schemathesis /usr/local/bin/schemathesis
RUN python3 -m venv /opt/mobsfscan-venv \
    && /opt/mobsfscan-venv/bin/pip install --no-cache-dir mobsfscan \
    && /opt/mobsfscan-venv/bin/pip check \
    && ln -sf /opt/mobsfscan-venv/bin/mobsfscan /usr/local/bin/mobsfscan
# Impacket remains a library dependency for the hosted enum4linux-ng scanner.
RUN $TOOLSENV_PIP install --no-cache-dir impacket ldap3 PyYAML

RUN $TOOLSENV_PIP install --no-cache-dir sherlock-project \
    && ln -sf /opt/toolsenv/bin/sherlock /usr/local/bin/sherlock
RUN $TOOLSENV_PIP install --no-cache-dir bandit \
    && ln -sf /opt/toolsenv/bin/bandit /usr/local/bin/bandit
RUN $TOOLSENV_PIP install --no-cache-dir njsscan \
    && ln -sf /opt/toolsenv/bin/njsscan /usr/local/bin/njsscan
RUN $TOOLSENV_PIP install --no-cache-dir snallygaster \
    && ln -sf /opt/toolsenv/bin/snallygaster /usr/local/bin/snallygaster
RUN python3 -m venv /opt/altdns-venv \
    && /opt/altdns-venv/bin/pip install --no-cache-dir "py-altdns==1.0.2" "tldextract==2.2.0" \
    && /opt/altdns-venv/bin/pip check \
    && /opt/altdns-venv/bin/python -c 'from tldextract.tldextract import LOG; import altdns' \
    && printf '#!/bin/sh\\nexec /opt/altdns-venv/bin/python /opt/altdns-venv/bin/altdns "$@"\\n' > /usr/local/bin/altdns \
    && chmod +x /usr/local/bin/altdns \
    && /usr/local/bin/altdns --help >/dev/null
RUN python3 -m venv /opt/dirhunt-venv \
    && /opt/dirhunt-venv/bin/pip install --no-cache-dir dirhunt legacy-cgi \
    && /opt/dirhunt-venv/bin/pip check \
    && /opt/dirhunt-venv/bin/python -c "import cgi; from dirhunt.management import main" \
    && ln -sf /opt/dirhunt-venv/bin/dirhunt /usr/local/bin/dirhunt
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
RUN $TOOLSENV_PIP install --no-cache-dir requests jsbeautifier ratelimit urllib3 pymongo termcolor \
    beautifulsoup4 colorama dnspython PySocks win-inet-pton \
    requests-file lxml argcomplete python-crontab httplib2 pypcapkit \
    CouchDB pbkdf2 pdfminer.six cprint pycryptodomex ipcalc
# whatwaf's own setup.py interactively prompts (raw_input) and can't run
# non-interactively, so skip it and just clone the repo + run the script
# directly instead of installing it as a package. Deps go into toolsenv too.
RUN git clone --depth 1 https://github.com/Ekultek/WhatWaf /opt/tools/whatwaf \
    && test -s /opt/tools/whatwaf/content/files/default_payloads.lst \
    && mkdir -p /root/.whatwaf/files \
    && cp /opt/tools/whatwaf/content/files/default_payloads.lst /root/.whatwaf/files/default_payloads.lst \
    && $TOOLSENV_PIP install --no-cache-dir -r /opt/tools/whatwaf/requirements.txt \
    && printf '#!/bin/sh\\ncd /opt/tools/whatwaf\\nexport HOME=/root\\nexec /opt/toolsenv/bin/python3 /opt/tools/whatwaf/whatwaf "$@"\\n' > /usr/local/bin/whatwaf \
    && chmod +x /usr/local/bin/whatwaf

# ---------------------------------------------------------------------------
# Ruby gems and Node/npm global tools.
# ---------------------------------------------------------------------------
RUN gem install wpscan --no-document
RUN gem install brakeman --no-document
RUN npm install -g retire \
    && test -x /opt/node24/bin/retire
# MDN's documented CLI requires Node.js 24 or newer.
RUN npm install -g @mdn/mdn-http-observatory \
    && test -x /opt/node24/bin/mdn-http-observatory-scan \
    && ln -sf /opt/node24/bin/mdn-http-observatory-scan /usr/local/bin/observatory \
    && /usr/local/bin/observatory --help >/dev/null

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
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/cloudfail/cloudfail.py "$@"\n' > /usr/local/bin/cloudfail \
    && chmod +x /usr/local/bin/cloudfail

RUN git clone --depth 1 https://github.com/Tuhinshubhra/CMSeeK /opt/tools/cmseek \
    && printf '#!/bin/sh\nexec python3 /opt/tools/cmseek/cmseek.py "$@"\n' > /usr/local/bin/cmseek \
    && chmod +x /usr/local/bin/cmseek

RUN git clone --depth 1 https://github.com/hisxo/gitGraber /opt/tools/gitgraber \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/gitgraber/gitGraber.py "$@"\n' > /usr/local/bin/gitgraber \
    && chmod +x /usr/local/bin/gitgraber

RUN git clone --depth 1 https://github.com/GerbenJavado/LinkFinder /opt/tools/linkfinder \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/linkfinder/linkfinder.py "$@"\n' > /usr/local/bin/linkfinder \
    && chmod +x /usr/local/bin/linkfinder

RUN git clone --depth 1 https://github.com/m4ll0k/SecretFinder /opt/tools/secretfinder \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/secretfinder/SecretFinder.py "$@"\n' > /usr/local/bin/secretfinder \
    && chmod +x /usr/local/bin/secretfinder

RUN git clone --depth 1 https://github.com/codingo/NoSQLMap /opt/tools/nosqlmap \
    && find /opt/tools/nosqlmap -type f -name '*.py' -print0 | xargs -0 python3 -m lib2to3 -w -n >/dev/null \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/nosqlmap/nosqlmap.py "$@"\n' > /usr/local/bin/nosqlmap \
    && chmod +x /usr/local/bin/nosqlmap

RUN git clone --depth 1 https://github.com/arxenix/firebase-scanner /opt/tools/firebase-scanner \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/firebase-scanner/scanner.py "$@"\n' > /usr/local/bin/firebase-scanner \
    && chmod +x /usr/local/bin/firebase-scanner

RUN git clone --depth 1 https://github.com/luisfontes19/xxexploiter /opt/tools/xxexploiter \
    && cd /opt/tools/xxexploiter \
    && npm ci --no-audit --no-fund \
    && npm run build \
    && npm prune --omit=dev --no-audit --no-fund \
    && printf '#!/bin/sh\nexec /opt/node24/bin/node /opt/tools/xxexploiter/dist/cli.js "$@"\n' > /usr/local/bin/xxexploiter \
    && chmod +x /usr/local/bin/xxexploiter

# Metagoofil stays registered but paused in hosted execution. Its maintained
# fork was archived after its Google-search backend stopped returning results;
# do not ship a CLI-only pass for a scanner whose search path is unavailable.
RUN git clone --depth 1 https://github.com/dolevf/graphql-cop /opt/tools/graphql-cop \
    && python3 -m venv /opt/graphql-cop-venv \
    && /opt/graphql-cop-venv/bin/pip install --no-cache-dir -r /opt/tools/graphql-cop/requirements.txt \
    && /opt/graphql-cop-venv/bin/pip check \
    && printf '#!/bin/sh\nexec /opt/graphql-cop-venv/bin/python /opt/tools/graphql-cop/graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop \
    && chmod +x /usr/local/bin/graphql-cop

RUN git clone --depth 1 https://github.com/swisskyrepo/SSRFmap /opt/tools/ssrfmap \
    && python3 -m venv /opt/ssrfmap-venv \
    && /opt/ssrfmap-venv/bin/pip install --no-cache-dir dnslib==0.9.24 dnspython==2.6.1 flask==3.0.3 requests==2.31.0 tldextract==5.1.2 \
    && /opt/ssrfmap-venv/bin/pip check \
    && printf '#!/bin/sh\nexec /opt/ssrfmap-venv/bin/python /opt/tools/ssrfmap/ssrfmap.py "$@"\n' > /usr/local/bin/ssrfmap \
    && chmod +x /usr/local/bin/ssrfmap

RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/tools/jwt_tool \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool

RUN git clone --depth 1 https://github.com/cddmp/enum4linux-ng /opt/tools/enum4linux-ng \
    && printf '#!/bin/sh\nexec /opt/toolsenv/bin/python3 /opt/tools/enum4linux-ng/enum4linux-ng.py "$@"\n' > /usr/local/bin/enum4linux-ng \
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

# Trim everything in this stage that the FINAL stage won't bother copying
# anyway (this only shrinks builder-stage layers/cache, not the final
# image, but keeps the copy step below faster and cleaner).
RUN find /opt/tools -maxdepth 2 -type d -name ".git" -exec rm -rf {} + \
    && go clean -cache -modcache -fuzzcache -testcache \
    && rm -rf /root/.cache/go-build /root/go/pkg/mod /usr/local/go/pkg/mod/cache \
    && rm -rf /var/cache/apt /root/.cache/pip /opt/toolsenv/.cache

# Fail the image build if the shared tool environment has unresolved package conflicts.
RUN $TOOLSENV_PIP check

# ---------------------------------------------------------------------------
# STAGE 2: final - a fresh slim image with ONLY what's needed to run the
# tools: their runtime interpreters/libs (perl, ruby, nodejs - no -dev
# packages, no build-essential, no Go toolchain, no git/curl/wget/unzip),
# plus the compiled binaries, the isolated Python venvs, and the cloned
# script repos copied over from the builder stage above.
# ---------------------------------------------------------------------------
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    perl \
    ruby \
    libcurl4-openssl-dev \
    libxml-writer-perl \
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
    && rm -rf /var/lib/apt/lists/*

# enum4linux-ng requires the Samba client utilities in addition to smbclient.
RUN command -v nmblookup && command -v net && command -v rpcclient && command -v smbclient

WORKDIR /app

# This service only needs FastAPI/uvicorn for its own tiny executor app -
# none of the public backend's own requirements.txt.
RUN pip install --no-cache-dir fastapi "uvicorn[standard]"

COPY --from=builder /usr/local/bin /usr/local/bin
COPY --from=builder /opt/cloudbrute /opt/cloudbrute
COPY --from=builder /opt/node24 /opt/node24
COPY --from=builder /opt/toolsenv /opt/toolsenv
COPY --from=builder /opt/perl5 /opt/perl5
COPY --from=builder /opt/graphql-cop-venv /opt/graphql-cop-venv
COPY --from=builder /opt/ssrfmap-venv /opt/ssrfmap-venv
COPY --from=builder /opt/checkov-venv /opt/checkov-venv
COPY --from=builder /opt/semgrep-venv /opt/semgrep-venv
COPY --from=builder /opt/schemathesis-venv /opt/schemathesis-venv
COPY --from=builder /opt/dirhunt-venv /opt/dirhunt-venv
COPY --from=builder /opt/mobsfscan-venv /opt/mobsfscan-venv
COPY --from=builder /opt/droopescan-venv /opt/droopescan-venv
COPY --from=builder /opt/altdns-venv /opt/altdns-venv
COPY --from=builder /opt/theharvester-venv /opt/theharvester-venv
COPY --from=builder /opt/uv-python /opt/uv-python
# TheHarvester currently requires Python >=3.14; uv installs that runtime in its cache.
COPY --from=builder /opt/netexec-venv /opt/netexec-venv
RUN ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester \
    && test -x /usr/local/bin/theHarvester
COPY --from=builder /opt/tools /opt/tools
COPY --from=builder /root/.whatwaf /root/.whatwaf
COPY --from=builder /var/lib/gems /var/lib/gems

COPY guardian /app/guardian
COPY tools_service/app.py .
COPY tools_service/paramspider_wrapper.py /usr/local/bin/paramspider-isolated
RUN chmod +x /usr/local/bin/paramspider-isolated

ENV PATH="/usr/bin:/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/opt/node24/bin:${PATH}"
ENV UV_PYTHON_INSTALL_DIR=/opt/uv-python
ENV PERL5LIB="/opt/perl5/lib/perl5:${PERL5LIB}"

# Smoke-test key tools in the FINAL runtime image, not just the builder stage.
# Keep one marker per launcher so a missing target is immediately attributable.
RUN set -eux; \
    for binary in nxc theHarvester observatory rustscan paramspider-isolated checkov schemathesis mobsfscan dirhunt semgrep xxexploiter graphql-cop ssrfmap; do \
      echo "Checking final runtime executable: $binary"; \
      test -x "/usr/local/bin/$binary"; \
    done; \
    echo "Smoke: nxc"; /usr/local/bin/nxc smb -h >/dev/null; \
    echo "Smoke: theHarvester Python runtime"; /opt/theharvester-venv/bin/python --version; \
    echo "Smoke: theHarvester"; /usr/local/bin/theHarvester -h >/dev/null; \
    echo "Smoke: observatory"; /usr/local/bin/observatory --help >/dev/null; \
    echo "Smoke: rustscan"; /usr/local/bin/rustscan --version >/dev/null; \
    echo "Smoke: paramspider"; /usr/local/bin/paramspider-isolated --help >/dev/null; \
    echo "Smoke: CloudBrute assets"; test -s /opt/cloudbrute/data/storage_small.txt; test -f /opt/cloudbrute/config/config.yaml; \
    echo "Smoke: WhatWaf payload data"; test -s /root/.whatwaf/files/default_payloads.lst; \
    echo "Smoke: checkov"; /usr/local/bin/checkov --help >/dev/null; \
    echo "Smoke: schemathesis"; /usr/local/bin/schemathesis --help >/dev/null; \
    echo "Smoke: mobsfscan"; /usr/local/bin/mobsfscan --help >/dev/null; \
    echo "Smoke: dirhunt"; /usr/local/bin/dirhunt --help >/dev/null; \
    echo "Smoke: semgrep"; /usr/local/bin/semgrep --version >/dev/null; \
    echo "Smoke: xxexploiter"; /usr/local/bin/xxexploiter --help >/dev/null; \
    echo "Smoke: graphql-cop"; /usr/local/bin/graphql-cop --help >/dev/null; \
    echo "Smoke: ssrfmap"; /usr/local/bin/ssrfmap --help >/dev/null

ENV PORT=8080
EXPOSE 8080

CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
