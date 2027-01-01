# Dedicated OWASP ZAP worker. Keep this separate from the lightweight
# general-purpose worker: ZAP needs Java and a larger memory budget.
FROM ghcr.io/zaproxy/zaproxy:stable

USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/oposite-venv \
    && /opt/oposite-venv/bin/pip install --no-cache-dir fastapi "uvicorn[standard]" \
    && test -f /zap/plugin/spider-release-0.21.0.zap \
    && if ! find /zap/plugin -maxdepth 1 -type f -name 'network-*.zap' -print -quit | grep -q .; then \
        zap.sh -cmd -silent -addoninstall network \
        && cp /home/zap/.ZAP/plugin/network-*.zap /zap/plugin/; \
    fi \
    && test -n "$(find /zap/plugin -maxdepth 1 -type f -name 'network-*.zap' -print -quit)"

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
