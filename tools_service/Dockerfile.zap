# Dedicated OWASP ZAP worker. Keep this separate from the lightweight
# general-purpose worker: ZAP needs Java and a larger memory budget.
FROM ghcr.io/zaproxy/zaproxy:stable

USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/oposite-venv \
    && /opt/oposite-venv/bin/pip install --no-cache-dir fastapi "uvicorn[standard]" \
    && test -f /zap/plugin/spider-release-0.21.0.zap \
    && test -n "$(find /zap/plugin -maxdepth 1 -type f -name 'network-*.zap' -print -quit)"

# The packaged scan scripts run ZAP inline with -cmd. In that mode ZAP 2.17
# rejects daemon-only -port/-host flags. Keep those flags for daemon mode only.
RUN python3 - <<'PY'
from pathlib import Path
path = Path("/zap/zap_common.py")
source = path.read_text(encoding="utf-8")
old = """    params = [
        '/zap/zap-x.sh', mode,
        '-port', str(port),
        '-host', '0.0.0.0',
        '-config', 'database.recoverylog=false',
        '-config', 'api.disablekey=true',
        '-config', 'api.addrs.addr.name=.*',
        '-config', 'api.addrs.addr.regex=true']"""
new = """    params = ['/zap/zap-x.sh', mode]
    if mode != '-cmd':
        params.extend(['-port', str(port), '-host', '0.0.0.0'])
    params.extend([
        '-config', 'database.recoverylog=false',
        '-config', 'api.disablekey=true',
        '-config', 'api.addrs.addr.name=.*',
        '-config', 'api.addrs.addr.regex=true'])"""
if source.count(old) != 1:
    raise SystemExit("Expected upstream ZAP create_start_options block was not found exactly once")
path.write_text(source.replace(old, new), encoding="utf-8")
PY

WORKDIR /app
COPY --chown=zap:zap guardian/ /app/guardian/
COPY --chown=zap:zap tools_service/app.py /app/app.py
COPY --chown=zap:zap tools_service/allowed_commands.json /app/allowed_commands.json

ENV PATH="/zap:${PATH}" \
    PORT=8080 \
    OPOSITE_MAX_TIMEOUT=380 \
    HOME=/home/zap

# Health-check the authenticated worker API process, not the upstream ZAP UI.
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --retries=3 \
    CMD ["/opt/oposite-venv/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]

USER zap
EXPOSE 8080
CMD ["/opt/oposite-venv/bin/python3", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
