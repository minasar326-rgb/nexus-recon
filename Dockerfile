# NEXUS Recon - authorized security reconnaissance platform.
# Runs as an unprivileged user with no Linux capabilities. The scanner uses
# unprivileged TCP connect() only, so it needs neither root nor CAP_NET_RAW.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Real tools used by the platform modules. NOT built or tested by the author (no Docker in the dev sandbox).
RUN apt-get update && apt-get install -y --no-install-recommends nmap dnsutils openssl curl file binutils iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/nexus

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md ./
COPY nexus ./nexus
RUN pip install --no-cache-dir .

# unprivileged runtime user
RUN groupadd --system nexus && useradd --system --gid nexus --home /srv/nexus nexus \
    && mkdir -p /srv/nexus/data && chown -R nexus:nexus /srv/nexus
USER nexus

# SQLite default lives here; mount a volume to persist it
VOLUME ["/srv/nexus/data"]
ENV NEXUS_DATABASE_URL=sqlite:////srv/nexus/data/nexus.db

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=4)"

# First run: create the admin account with
#   docker compose exec nexus python -m nexus admin create-user admin
CMD ["python", "-m", "nexus", "serve", "--host", "0.0.0.0", "--port", "8000"]
