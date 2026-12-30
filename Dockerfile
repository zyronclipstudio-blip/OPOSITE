# Build the Next.js website as static files for the existing Railway backend.
FROM node:24-bookworm-slim AS site-build
WORKDIR /app/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
RUN npm run build

FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap whois dnsutils sslscan perl git curl ca-certificates build-essential libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Keep raw-socket port scans working after dropping root privileges.
RUN setcap cap_net_raw+eip /usr/bin/nmap


# Nikto is a Perl script; install it and expose a stable command.
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

WORKDIR /app
# The Python slim image ships an older packaging toolchain. Upgrade it before
# installing runtime dependencies so the final image does not retain vulnerable
# pip, setuptools, wheel, or setuptools-vendored jaraco.context metadata.
RUN python -m pip install --no-cache-dir --upgrade \
    "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0"
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
RUN python -m pip install --no-cache-dir sqlmap wafw00f dnsrecon arjun sslyze
RUN python -m pip install --no-cache-dir --upgrade \
    "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0" \
    && python -m pip check \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.11/ensurepip /usr/local/lib/python3.11/site-packages/pip /usr/local/lib/python3.11/site-packages/pip-*.dist-info \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.11

# Compiler headers are needed only while installing Python dependencies.
# Remove them from the runtime image; Trivy flagged the unused kernel headers.
RUN apt-get update \
    && apt-get purge -y --auto-remove build-essential linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .
COPY --from=site-build /app/site/out /app/site-out

RUN useradd --system --create-home --home-dir /home/oposite --shell /usr/sbin/nologin oposite \
    && chown -R oposite:oposite /app /home/oposite

ENV PORT=8080
ENV HOME=/home/oposite
EXPOSE 8080
USER oposite
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=2)"]
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080"]
