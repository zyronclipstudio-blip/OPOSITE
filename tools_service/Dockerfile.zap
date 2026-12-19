# Dedicated OWASP ZAP worker. Keep this separate from the lightweight
# general-purpose worker: ZAP needs Java and a larger memory budget.
FROM ghcr.io/zaproxy/zaproxy:stable

USER root
RUN python3 -m pip install --no-cache-dir --break-system-packages fastapi "uvicorn[standard]"

WORKDIR /app
COPY --chown=zap:zap guardian/ /app/guardian/
COPY --chown=zap:zap tools_service/app.py /app/app.py

ENV PATH="/zap:${PATH}" \
    PORT=8080 \
    HOME=/home/zap

# The upstream image's health check targets the ZAP UI port. This service
# exposes only the authenticated OPOSITE worker API on 8080.
HEALTHCHECK NONE

USER zap
EXPOSE 8080
CMD ["python3", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
