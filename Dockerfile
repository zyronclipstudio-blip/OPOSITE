FROM python:3.11-slim

# System packages: nmap and friends can't be "auto-installed" at request
# time on Railway (no sudo/root prompt to answer), so they're baked into
# the image here instead - built once at deploy time, not on first use.
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    whois \
    dnsutils \
    sslscan \
    perl \
    git \
    curl \
    ca-certificates \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# nikto isn't in Debian's repos anymore - it's just a perl script, so
# grab it straight from its own repo and wire up a short launcher.
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# A first, safe batch of the most commonly-used tools that install
# cleanly from PyPI. More tools get added here as they're verified.
RUN pip install --no-cache-dir \
    sqlmap \
    theHarvester \
    wafw00f \
    dnsrecon \
    arjun \
    sslyze

COPY . .

ENV PORT=8080
EXPOSE 8080

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080"]
