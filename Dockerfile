FROM python:3.11-slim

# ---------------------------------------------------------------------------
# 1. System packages (apt) - base OS tools plus a few that only ever come
#    as native packages (compilers/runtimes the later stages need).
# ---------------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    whois \
    dnsutils \
    sslscan \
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
    nodejs \
    npm \
    libssl-dev \
    libffi-dev \
    smbclient \
    hydra \
    ike-scan \
    hashcat \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# 2. Go toolchain + Go-based tools. Installing Go's own official tarball
#    instead of Debian's (often ancient) "golang-go" package, since several
#    of these projects need a modern Go to build at all.
# ---------------------------------------------------------------------------
RUN curl -fsSL https://go.dev/dl/go1.22.5.linux-amd64.tar.gz | tar -C /usr/local -xz
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOBIN=/usr/local/bin
ENV GOFLAGS="-buildvcs=false"

# Each tool installs on its own line (not one giant &&-chain) so a single
# broken module path fails loudly on its own tool instead of silently
# taking every tool after it down with it.
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
RUN go install -v github.com/ffuf/ffuf/v2@latest
RUN go install -v github.com/projectdiscovery/katana/cmd/katana@latest
RUN go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install -v github.com/tomnomnom/waybackurls@latest
RUN go install -v github.com/PentestPad/subzy@latest
RUN go install -v github.com/sensepost/gowitness@latest
RUN go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
RUN go install -v github.com/lc/gau/v2/cmd/gau@latest
RUN go install -v github.com/jaeles-project/gospider@latest
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install github.com/securego/gosec/v2/cmd/gosec@latest
RUN go install github.com/google/osv-scanner/cmd/osv-scanner@latest
RUN go install github.com/Emoe/kxss@latest
RUN go install -v github.com/hahwul/dalfox/v2@latest
RUN go install -v github.com/zricethezav/gitleaks/v8@latest
# phoneinfoga: its module embeds a prebuilt web frontend ("client/dist/*")
# that isn't included in the published Go module, so "go install" can't
# build it at all - skipped, this one genuinely needs its own release
# binary or Docker image, not a straight Go build.
RUN go install -v github.com/0xsha/cloudbrute@latest
RUN go install -v github.com/aquasecurity/kube-bench@latest
RUN go install -v github.com/ssllabs/ssllabs-scan@latest
RUN go install -v github.com/OJ/gobuster/v3@latest
RUN go install -v github.com/owasp-amass/amass/v4/...@master
RUN go install -v github.com/sa7mon/s3scanner@latest

# Trivy ships its own install script that fetches the right prebuilt binary.
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | \
    sh -s -- -b /usr/local/bin

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# 3. Python/pip-installable tools - the biggest batch. One RUN per tool,
#    same reasoning as the Go section: an individual bad/renamed package
#    name fails that line only.
# ---------------------------------------------------------------------------
RUN pip install --no-cache-dir sqlmap
RUN pip install --no-cache-dir theHarvester
RUN pip install --no-cache-dir wafw00f
RUN pip install --no-cache-dir dnsrecon
RUN pip install --no-cache-dir arjun
RUN pip install --no-cache-dir sslyze
RUN pip install --no-cache-dir corsy
RUN pip install --no-cache-dir oralyzer
RUN pip install --no-cache-dir shcheck \
    && ln -sf "$(command -v shcheck.py)" /usr/local/bin/shcheck
RUN pip install --no-cache-dir droopescan
RUN pip install --no-cache-dir parsero
RUN pip install --no-cache-dir dnstwist
RUN pip install --no-cache-dir holehe
RUN pip install --no-cache-dir semgrep
RUN pip install --no-cache-dir kube-hunter
RUN pip install --no-cache-dir prowler
RUN pip install --no-cache-dir "git+https://github.com/Porchetta-Industries/CrackMapExec.git"
RUN pip install --no-cache-dir scoutsuite
RUN pip install --no-cache-dir checkov
RUN pip install --no-cache-dir schemathesis
RUN pip install --no-cache-dir mobsfscan
RUN pip install --no-cache-dir ldapdomaindump
RUN pip install --no-cache-dir impacket
RUN pip install --no-cache-dir bloodhound
RUN pip install --no-cache-dir sherlock-project
RUN pip install --no-cache-dir bandit
RUN pip install --no-cache-dir cloudsplaining
RUN pip install --no-cache-dir njsscan
RUN pip install --no-cache-dir snallygaster
RUN pip install --no-cache-dir py-altdns
RUN pip install --no-cache-dir dirhunt
RUN pip install --no-cache-dir ssh-audit
RUN pip install --no-cache-dir wapiti3
RUN pip install --no-cache-dir "git+https://github.com/devanshbatham/ParamSpider.git"
RUN pip install --no-cache-dir git-dumper
# whatwaf's own setup.py interactively prompts (raw_input) and can't run
# non-interactively, so skip it and just clone the repo + run the script
# directly instead of installing it as a package.
RUN git clone --depth 1 https://github.com/Ekultek/WhatWaf /opt/tools/whatwaf \
    && pip install --no-cache-dir -r /opt/tools/whatwaf/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/tools/whatwaf/whatwaf.py "$@"\n' > /usr/local/bin/whatwaf \
    && chmod +x /usr/local/bin/whatwaf

# ---------------------------------------------------------------------------
# 4. Ruby gems and Node/npm global tools.
# ---------------------------------------------------------------------------
RUN gem install wpscan --no-document
RUN gem install brakeman --no-document
RUN npm install -g retire
RUN npm install -g @mdn/mdn-http-observatory

# ---------------------------------------------------------------------------
# 5. Tools that are a plain script repo (no PyPI package, no compiled
#    release) - clone the repo and wire up a tiny launcher under the exact
#    binary name OPOSITE's registry expects, same as the Nikto fix.
# ---------------------------------------------------------------------------
RUN mkdir -p /opt/tools

# nikto (perl)
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/tools/nikto \
    && printf '#!/bin/sh\nexec perl /opt/tools/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

# testssl.sh (bash script, repo IS the tool)
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/tools/testssl \
    && ln -s /opt/tools/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && chmod +x /opt/tools/testssl/testssl.sh

# cloudfail (python)
RUN git clone --depth 1 https://github.com/m0rtem/CloudFail /opt/tools/cloudfail \
    && printf '#!/bin/sh\nexec python3 /opt/tools/cloudfail/cloudfail.py "$@"\n' > /usr/local/bin/cloudfail \
    && chmod +x /usr/local/bin/cloudfail

# cmseek (python)
RUN git clone --depth 1 https://github.com/Tuhinshubhra/CMSeeK /opt/tools/cmseek \
    && printf '#!/bin/sh\nexec python3 /opt/tools/cmseek/cmseek.py "$@"\n' > /usr/local/bin/cmseek \
    && chmod +x /usr/local/bin/cmseek

# gitgraber (python)
RUN git clone --depth 1 https://github.com/hisxo/gitGraber /opt/tools/gitgraber \
    && printf '#!/bin/sh\nexec python3 /opt/tools/gitgraber/gitGraber.py "$@"\n' > /usr/local/bin/gitgraber \
    && chmod +x /usr/local/bin/gitgraber

# linkfinder (python)
RUN git clone --depth 1 https://github.com/GerbenJavado/LinkFinder /opt/tools/linkfinder \
    && printf '#!/bin/sh\nexec python3 /opt/tools/linkfinder/linkfinder.py "$@"\n' > /usr/local/bin/linkfinder \
    && chmod +x /usr/local/bin/linkfinder

# secretfinder (python)
RUN git clone --depth 1 https://github.com/m4ll0k/SecretFinder /opt/tools/secretfinder \
    && printf '#!/bin/sh\nexec python3 /opt/tools/secretfinder/SecretFinder.py "$@"\n' > /usr/local/bin/secretfinder \
    && chmod +x /usr/local/bin/secretfinder

# nosqlmap (python)
RUN git clone --depth 1 https://github.com/codingo/NoSQLMap /opt/tools/nosqlmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/nosqlmap/nosqlmap.py "$@"\n' > /usr/local/bin/nosqlmap \
    && chmod +x /usr/local/bin/nosqlmap

# firebase-scanner (python)
RUN git clone --depth 1 https://github.com/arxenix/firebase-scanner /opt/tools/firebase-scanner \
    && printf '#!/bin/sh\nexec python3 /opt/tools/firebase-scanner/scanner.py "$@"\n' > /usr/local/bin/firebase-scanner \
    && chmod +x /usr/local/bin/firebase-scanner

# xxexploiter (python)
RUN git clone --depth 1 https://github.com/luisfontes19/xxexploiter /opt/tools/xxexploiter \
    && printf '#!/bin/sh\nexec python3 /opt/tools/xxexploiter/xxexploiter.py "$@"\n' > /usr/local/bin/xxexploiter \
    && chmod +x /usr/local/bin/xxexploiter

# metagoofil (python) - not on PyPI
RUN git clone --depth 1 https://github.com/laramies/metagoofil /opt/tools/metagoofil \
    && printf '#!/bin/sh\nexec python3 /opt/tools/metagoofil/metagoofil.py "$@"\n' > /usr/local/bin/metagoofil \
    && chmod +x /usr/local/bin/metagoofil

# graphql-cop (python) - not on PyPI
RUN git clone --depth 1 https://github.com/dolevf/graphql-cop /opt/tools/graphql-cop \
    && printf '#!/bin/sh\nexec python3 "/opt/tools/graphql-cop/graphql-cop.py" "$@"\n' > /usr/local/bin/graphql-cop \
    && chmod +x /usr/local/bin/graphql-cop

# ssrfmap (python) - not on PyPI
RUN git clone --depth 1 https://github.com/swisskyrepo/SSRFmap /opt/tools/ssrfmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/ssrfmap/ssrfmap.py "$@"\n' > /usr/local/bin/ssrfmap \
    && chmod +x /usr/local/bin/ssrfmap

# jwt_tool (python) - not on PyPI
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/tools/jwt_tool \
    && printf '#!/bin/sh\nexec python3 /opt/tools/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool

# enum4linux-ng (python) - not on PyPI
RUN git clone --depth 1 https://github.com/cddmp/enum4linux-ng /opt/tools/enum4linux-ng \
    && printf '#!/bin/sh\nexec python3 "/opt/tools/enum4linux-ng/enum4linux-ng.py" "$@"\n' > /usr/local/bin/enum4linux-ng \
    && chmod +x /usr/local/bin/enum4linux-ng

# tplmap (python) - not on PyPI
RUN git clone --depth 1 https://github.com/epinna/tplmap /opt/tools/tplmap \
    && printf '#!/bin/sh\nexec python3 /opt/tools/tplmap/tplmap.py "$@"\n' > /usr/local/bin/tplmap \
    && chmod +x /usr/local/bin/tplmap

# photon (python) - no setup.py/pyproject.toml, not pip-installable from git
RUN git clone --depth 1 https://github.com/s0md3v/Photon /opt/tools/photon \
    && pip install --no-cache-dir -r /opt/tools/photon/requirements.txt \
    && printf '#!/bin/sh\nexec python3 /opt/tools/photon/photon.py "$@"\n' > /usr/local/bin/photon \
    && chmod +x /usr/local/bin/photon

# joomscan (perl)
RUN git clone --depth 1 https://github.com/OWASP/joomscan /opt/tools/joomscan \
    && printf '#!/bin/sh\nexec perl /opt/tools/joomscan/joomscan.pl "$@"\n' > /usr/local/bin/joomscan \
    && chmod +x /usr/local/bin/joomscan

# smtp-user-enum (perl)
RUN git clone --depth 1 https://github.com/pentestmonkey/smtp-user-enum /opt/tools/smtp-user-enum \
    && printf '#!/bin/sh\nexec perl /opt/tools/smtp-user-enum/smtp-user-enum.pl "$@"\n' > /usr/local/bin/smtp-user-enum \
    && chmod +x /usr/local/bin/smtp-user-enum

COPY . .

ENV PORT=8080
EXPOSE 8080

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080"]
