# Build arguments for Python version
ARG PYTHON_VERSION=3.15

# Stage 1: Build the frontend
FROM node:lts-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS frontend-build

# Baked into the bundle so a running tab can detect that the server has since
# been redeployed with a different build (see lib/buildVersion.ts).
ARG BUILD_COMMIT=unknown
ENV VITE_BUILD_COMMIT=$BUILD_COMMIT

WORKDIR /app/frontend

# Copy frontend package files
COPY frontend/package*.json ./

# Install frontend dependencies, including native optional packages used by Vite/Rolldown.
RUN npm ci --include=optional

# Copy frontend source code
COPY frontend/ ./

# vue-tsc type-checks frontend test sources, which import the canonical rules.
COPY data/rescore_rules.json /app/data/rescore_rules.json
# The logo the frontend bundles (src/lib/brand.ts).
COPY data/mosa-favicon.svg /app/data/
# Shared artwork imported by the login and About screens.
COPY data/melo-mascot.svg /app/data/
COPY docs/images/mosa-ecosystem.svg /app/docs/images/
COPY mosa/resources/ssvc /app/mosa/resources/ssvc
COPY mosa/resources/theme.css /app/mosa/resources/theme.css

# Build the frontend for production
RUN npm run build

# The upload program for CI pipelines
FROM docker.io/library/golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS cli-build
WORKDIR /src
COPY cli/mosa-upload/go.mod cli/mosa-upload/main.go ./
COPY pyproject.toml /src/pyproject.toml
RUN version=$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml | head -n 1) \
    && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$version" -o /out/mosa-upload .

# Stage 2: Build the backend and include frontend assets
FROM python:${PYTHON_VERSION}-alpine

ARG BUILD_COMMIT=unknown
ARG BUILD_NUMBER=unknown
ENV MOSA_BUILD_COMMIT=$BUILD_COMMIT \
    MOSA_BUILD_NUMBER=$BUILD_NUMBER

WORKDIR /app

# gpg verifies the detached OpenPGP signatures of the BSI WID advisory feed (ADR 0009).
RUN apk add --no-cache gnupg

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv

# Copy dependency files
COPY pyproject.toml uv.lock ./

# Install dependencies using uv
# --frozen ensures we use the exact versions from uv.lock
# --no-dev excludes development dependencies
RUN uv sync --frozen --no-dev

# Copy application code
COPY mosa ./mosa
# CHANGELOG.json (git-cliff --context) feeds "What's new"; CHANGELOG.md is the fallback.
COPY start.sh CHANGELOG.md CHANGELOG.jso[n] ./
COPY sbom/mosa-frontend-cyclonedx.json /app/sbom/mosa-frontend-cyclonedx.json
COPY sbom/mosa-backend-cyclonedx.json /app/sbom/mosa-backend-cyclonedx.json
RUN chmod +x start.sh && touch /etc/mosa-production

# mosa-upload, for CI jobs that run in this image (docs/ci-upload.md).
COPY --from=cli-build /out/mosa-upload /usr/local/bin/mosa-upload

# Copy the built frontend from the frontend-build stage
COPY --from=frontend-build /app/frontend/dist ./frontend/dist
RUN cp ./frontend/dist/index.html ./frontend/dist/index.html.template && /app/.venv/bin/python -c "import uuid; print(uuid.uuid4())" > /app/.mosa-image-id

# Expose the port
EXPOSE 8000

# Run the application using the startup script
CMD ["/app/start.sh"]
