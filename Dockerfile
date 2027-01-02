# Build the website as static files.
FROM node:24-bookworm-slim AS site-build
WORKDIR /app/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
RUN npm run build

# The hosted service only delivers the website and licence API.
# It contains no scanner executables, worker service, parser or raw-socket capability.
FROM python:3.11-slim
WORKDIR /app
RUN python -m pip install --no-cache-dir --upgrade "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0"
COPY backend/requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip install --no-cache-dir --upgrade "pip==26.3.1" "setuptools==84.2.1" "wheel==0.48.0" \
    && python -m pip check \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.11/ensurepip /usr/local/lib/python3.11/site-packages/pip /usr/local/lib/python3.11/site-packages/pip-*.dist-info \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.11

COPY backend/ ./backend/
COPY --from=site-build /app/site/out ./site-out
RUN useradd --system --create-home --home-dir /home/oposite --shell /usr/sbin/nologin oposite \
    && chown -R oposite:oposite /app /home/oposite

ENV PORT=8080
ENV HOME=/home/oposite
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
USER oposite
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=2)"]
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8080"]
