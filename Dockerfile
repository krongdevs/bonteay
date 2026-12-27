# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Build Bonteay Spring Boot Backend JAR once on host ($BUILDPLATFORM)
# ==============================================================================
FROM --platform=$BUILDPLATFORM maven:3.9.9-eclipse-temurin-21 AS backend-builder

WORKDIR /build/backend
COPY backend/pom.xml ./pom.xml
RUN --mount=type=cache,id=m2-bonteay,target=/root/.m2 \
    mvn -B -q dependency:go-offline

COPY backend/src ./src
RUN --mount=type=cache,id=m2-bonteay,target=/root/.m2 \
    mvn -B -q package -DskipTests \
    && cp target/bonteay-backend-0.1.0.jar /build/bonteay-backend.jar

# ==============================================================================
# Stage 2: Build Bonteay Next.js Standalone Frontend once on host ($BUILDPLATFORM)
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend-builder

WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,id=npm-bonteay-frontend,target=/root/.npm \
    npm ci --no-audit --no-fund --maxsockets=4 --fetch-retries=5

COPY frontend/ ./

# Build with same-origin sentinel so one image works on any host, port, or reverse proxy.
# Runtime OIDC settings are injected at boot via /runtime-config.js (docker/entrypoint.sh).
ENV NEXT_TELEMETRY_DISABLED=1 \
    NODE_OPTIONS="--max-old-space-size=1536" \
    NEXT_PUBLIC_API_URL=__SAME_ORIGIN__

RUN npm run build

# ==============================================================================
# Stage 3: Single-Container Node runtime binary (per $TARGETPLATFORM)
# ==============================================================================
FROM node:22-bookworm-slim AS node-runtime

# ==============================================================================
# Stage 4: Single-Container Runtime (Java 21 + Node 22 + Python 3.12 + Nginx)
# ==============================================================================
FROM eclipse-temurin:21-jre-noble AS runtime

RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        nginx-light \
        tini \
        curl \
        ca-certificates \
        python3 \
        python3-venv \
        libstdc++6 \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Copy target-arch Node.js runtime only (no npm/yarn needed in production runtime)
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node

WORKDIR /app

# 1. Spring Boot Backend JAR
COPY --from=backend-builder /build/bonteay-backend.jar /app/backend/bonteay-backend.jar

# 2. Next.js Standalone Frontend + static assets + public stub
COPY --from=frontend-builder /build/frontend/.next/standalone /app/frontend
COPY --from=frontend-builder /build/frontend/.next/static /app/frontend/.next/static
COPY --from=frontend-builder /build/frontend/public /app/frontend/public

# 3. Python 3.12 Malware & Spoofed-File Scanner Core (loopback-only inside container)
COPY scanner/requirements.txt /app/scanner/requirements.txt
RUN --mount=type=cache,id=pip-bonteay-scanner,target=/root/.cache/pip \
    python3 -m venv /app/scanner/.venv \
    && /app/scanner/.venv/bin/pip install --no-cache-dir -r /app/scanner/requirements.txt
COPY scanner/app.py scanner/cli.py /app/scanner/
COPY scanner/core /app/scanner/core
COPY scanner/rules /app/scanner/rules

# 4. Nginx reverse proxy template & single-container entrypoint
COPY docker/nginx.conf.template /etc/nginx/bonteay.conf.template
COPY docker/entrypoint.sh /usr/local/bin/bonteay-entrypoint.sh
RUN chmod +x /usr/local/bin/bonteay-entrypoint.sh \
    && mkdir -p /data/file-store /run/bonteay

ENV PORT=8080 \
    NEXT_TELEMETRY_DISABLED=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=20s --timeout=5s --start-period=40s --retries=5 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8080}/api/v1/health" >/dev/null \
   && curl -fsS -o /dev/null "http://127.0.0.1:${PORT:-8080}/" \
   && curl -fsS "http://127.0.0.1:8082/internal/v1/health" >/dev/null

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/bonteay-entrypoint.sh"]
CMD ["start-dev"]
