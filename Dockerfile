# Build the Next.js website as static files for the existing Railway backend.
FROM node:20-bookworm-slim AS site-build
WORKDIR /app/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
RUN npm run build

FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap whois dnsutils sslscan perl git curl ca-certificates build-essential \
    && rm -rf /var/lib/apt/lists/*

# Nikto is a Perl script; install it and expose a stable command.
RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
    && printf '#!/bin/sh\\nexec perl /opt/nikto/program/nikto.pl \"$@\"\\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir sqlmap theHarvester wafw00f dnsrecon arjun sslyze

COPY . .
COPY --from=site-build /app/site/out /app/site-out

ENV PORT=8080
EXPOSE 8080
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080"]
