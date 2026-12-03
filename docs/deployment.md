# Deployment

## Docker (recommended)

```bash
cp .env.example .env
$EDITOR .env                       # set NEXUS_SECRET (openssl rand -hex 32)
docker compose up -d --build
docker compose exec nexus python -m nexus admin create-user admin
```

The dashboard is at `http://127.0.0.1:8000/app/`. The compose file binds to
localhost only; put a TLS-terminating reverse proxy (nginx, Caddy, Traefik) in
front for remote access.

The container:
- runs as the unprivileged `nexus` user (never root);
- drops **all** Linux capabilities - the engine uses unprivileged TCP `connect()` only;
- mounts the root filesystem read-only (writes go to the `nexus-data` volume and a small `/tmp` tmpfs);
- sets `no-new-privileges`;
- has a `/health` healthcheck.

### PostgreSQL (optional)

SQLite is the default and needs no extra service. For multi-worker or heavier
deployments:

```bash
# in .env:
NEXUS_DATABASE_URL=postgresql+psycopg://nexus:CHANGE_ME@postgres:5432/nexus
PGPASSWORD=CHANGE_ME
pip install "psycopg[binary]"        # add to the image when using postgres
docker compose --profile postgres up -d --build
```

The schema is created automatically on first start. The same code path runs on
SQLite and PostgreSQL; SQLite enables WAL and foreign keys via PRAGMAs.

## Bare metal / VM

```bash
python3.12 -m venv /opt/nexus/.venv
/opt/nexus/.venv/bin/pip install -r requirements.txt
/opt/nexus/.venv/bin/pip install .
NEXUS_DATABASE_URL=sqlite:////var/lib/nexus/nexus.db \
NEXUS_SECRET=$(openssl rand -hex 32) \
  /opt/nexus/.venv/bin/python -m nexus serve --host 127.0.0.1 --port 8000
```

Run it under systemd as a dedicated user with `NoNewPrivileges=yes`,
`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, and a
`ReadWritePaths=/var/lib/nexus`. No `CAP_NET_RAW`, no `CAP_SYS_ADMIN`, no root.

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `NEXUS_DATABASE_URL` | `sqlite:///nexus.db` | SQLAlchemy URL. |
| `NEXUS_SECRET` | generated into `.nexus_secret` | JWT + report-signature secret (min 32 chars). Set explicitly in production. |
| `NEXUS_SECRET_FILE` | `.nexus_secret` | Where a generated secret is persisted. |
| `NEXUS_TOKEN_TTL_MIN` | `60` | Access-token lifetime. |
| `NEXUS_ADMIN_IPS` | empty | Comma-separated CIDRs allowed to call admin endpoints. Empty = no IP restriction. |
| `NEXUS_CORS_ORIGINS` | empty | Extra CORS origins (the dashboard is same-origin and needs none). |
| `NEXUS_VIEWER_EXPORT` | `0` | `1` lets viewers export reports. |

## Reverse proxy sketch (nginx)

```nginx
server {
    listen 443 ssl;
    server_name nexus.example.com;
    # ssl_certificate / ssl_certificate_key ...
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 120s;
    }
}
```

## Backup

- SQLite: stop writes (or use `sqlite3 nexus.db ".backup ..."`) and copy the file from the volume.
- PostgreSQL: `pg_dump`.
- Back up `NEXUS_SECRET` too: without it, issued report signatures and existing sessions cannot be verified.
