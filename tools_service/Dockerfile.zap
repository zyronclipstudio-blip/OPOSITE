# Dedicated OWASP ZAP worker. Keep this separate from the lightweight
# general-purpose worker: ZAP needs Java and a larger memory budget.
FROM ghcr.io/zaproxy/zaproxy:stable

USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/oposite-venv \
    && /opt/oposite-venv/bin/pip install --no-cache-dir fastapi "uvicorn[standard]"

WORKDIR /app
COPY --chown=zap:zap guardian/ /app/guardian/
COPY --chown=zap:zap tools_service/app.py /app/app.py
COPY --chown=zap:zap tools_service/allowed_commands.json /app/allowed_commands.json

ENV PATH="/zap:${PATH}" \
    PORT=8080 \
    OPOSITE_MAX_TIMEOUT=380 \
    HOME=/home/zap

# The upstream image's health check targets the ZAP UI port. This service
# exposes only the authenticated OPOSITE worker API on 8080.
HEALTHCHECK NONE

USER zap
EXPOSE 8080
CMD ["/opt/oposite-venv/bin/python3", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
