# syntax=docker/dockerfile:1.7
# Reproduzierbares Multi-Stage Dockerfile fuer den lokalen ZeroLog Migrate Runner.
#
# Sicherheitseigenschaften:
# - Kein proprietaeres VMware/Broadcom VDDK gebuendelt.
# - Kein privilegierter Modus erforderlich.
# - Ausfuehrung als Non-Root-Benutzer `migrate` (UID/GID 10001).
# - Internes Bind auf 0.0.0.0:8080; Host-Publishing muss in der Doku und Compose
#   auf 127.0.0.1:8080:8080 beschraenkt bleiben (ausser im expliziten LAN-Modus mit TLS+Auth).
#
# Vor einem Release muessen alle Base-Image-Tags durch feste SHA-256-Digests gepinnt werden.

# -----------------------------------------------------------------------------
# Stage 1: Web-UI (Offline-Planer / Runner-UI) bauen
# -----------------------------------------------------------------------------
# Digest-Pin vor Release ersetzen, z.B.: node:24-slim@sha256:<pinned-digest>
FROM node:24-slim AS web-builder

WORKDIR /src/web

# Zuerst nur Manifeste kopieren, um Docker-Layer-Caching reproduzierbar zu nutzen.
COPY web/package.json web/package-lock.json* ./
RUN if [ -f package-lock.json ]; then \
      npm ci --no-audit --no-fund; \
    elif [ -f package.json ]; then \
      npm install --no-audit --no-fund; \
    else \
      echo "web/package.json nicht gefunden" >&2 && exit 1; \
    fi

COPY web/ ./
RUN npm run build:runner

# -----------------------------------------------------------------------------
# Stage 2: Rust-Workspace (`migrate-runner` und `migrate-cli`) im Release-Modus bauen
# -----------------------------------------------------------------------------
# Digest-Pin vor Release ersetzen, z.B.: rust:1-bookworm@sha256:<pinned-digest>
FROM rust:1-bookworm AS rust-builder

WORKDIR /src

# Workspace-Definitionen und Quellen kopieren.
COPY Cargo.toml Cargo.lock* ./
COPY schemas/ ./schemas/
COPY crates/ ./crates/

# Gebaute Web-Assets fuer Einbettung (rust-embed erwartet web/dist-runner) bereitstellen.
COPY --from=web-builder /src/web/dist-runner ./web/dist-runner

# Beide Runner- und CLI-Crates im Release-Modus kompilieren.
# Sobald Cargo.lock eingecheckt ist, erzwingt `--locked` identische Abhaengigkeiten.
RUN if [ -f Cargo.lock ]; then \
      cargo build --release --locked -p migrate-runner -p migrate-cli; \
    else \
      cargo build --release -p migrate-runner -p migrate-cli; \
    fi \
 && strip /src/target/release/zerolog-migrate

# -----------------------------------------------------------------------------
# Stage 3: Minimales Non-Root-Runtime-Image (debian:bookworm-slim)
# -----------------------------------------------------------------------------
# Digest-Pin vor Release ersetzen, z.B.: debian:bookworm-slim@sha256:<pinned-digest>
FROM debian:bookworm-slim AS runtime

# Gepinnte Paketversionen koennen ueber Build-Args fuer reproduzierbare Releases
# ueberschrieben werden (z.B. ca-certificates=20230311+deb12u1).
ARG PKG_CA_CERTIFICATES=ca-certificates
ARG PKG_QEMU_UTILS=qemu-utils
ARG PKG_TINI=tini

ENV DEBIAN_FRONTEND=noninteractive \
    MIGRATE_LISTEN_ADDR=0.0.0.0:8080 \
    MIGRATE_DATA_DIR=/data \
    MIGRATE_STAGING_DIR=/staging \
    MIGRATE_STATIC_WEB_DIR=/usr/share/zerolog-migrate/web

# Nur zwingend benoetigte Runtime-Pakete installieren (kein curl, kein ssh-client, kein VDDK).
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      "${PKG_CA_CERTIFICATES}" \
      "${PKG_QEMU_UTILS}" \
      "${PKG_TINI}" \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 --system migrate \
 && useradd --uid 10001 --gid 10001 --system --home-dir /data --shell /usr/sbin/nologin migrate \
 && mkdir -p /data /staging /backup /usr/share/zerolog-migrate/web \
 && chown -R 10001:10001 /data /staging /backup /usr/share/zerolog-migrate

COPY --from=rust-builder --chown=0:0 /src/target/release/zerolog-migrate /usr/local/bin/zerolog-migrate
COPY --from=web-builder --chown=0:0 /src/web/dist-runner /usr/share/zerolog-migrate/web
RUN chmod 0755 /usr/local/bin/zerolog-migrate

VOLUME ["/data", "/staging"]

EXPOSE 8080

USER 10001:10001
WORKDIR /data

# Healthcheck prueft /api/v1/health lokal ohne zusaetzliches curl/wget im Image.
# Host-Header entspricht der Loopback-Whitelist (ADR-0004).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /api/v1/health HTTP/1.1\\r\\nHost: 127.0.0.1:8080\\r\\nConnection: close\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q '200'"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/zerolog-migrate"]
CMD ["serve", "--listen", "0.0.0.0:8080", "--data-dir", "/data", "--staging-dir", "/staging"]
