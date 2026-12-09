# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    WG_BIND_HOST=0.0.0.0 \
    WG_BIND_PORT=9000 \
    WG_MANAGER_DB=/data/manager.db

WORKDIR /opt/global-vpn

# Install dependencies first for better layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy only the application source.
COPY global_vpn/ ./global_vpn/
COPY wg_manager/ ./wg_manager/
COPY README.md LICENSE ./

# Data volume for the SQLite database.
RUN mkdir -p /data && chown -R nobody:nogroup /data
VOLUME ["/data"]

# Security: run as an unprivileged user.
USER nobody:nogroup
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/api/health', timeout=3)" || exit 1

ENTRYPOINT ["python", "-m", "wg_manager"]
CMD ["--host", "0.0.0.0", "--port", "9000"]
