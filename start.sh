#!/bin/sh
set -e
umask 077

# Print the packaged project version before importing the application so it is
# present in the container logs even when application initialization fails.
MOSA_VERSION=$(
    /app/.venv/bin/python -c 'import tomllib; print(tomllib.load(open("/app/pyproject.toml", "rb"))["project"]["version"])' 2>/dev/null ||
    true
)
MOSA_VERSION=${MOSA_VERSION:-unknown}
MOSA_BUILD_NUMBER=${MOSA_BUILD_NUMBER:-unknown}
printf 'mosa version: %s (build number: %s)\n' "${MOSA_VERSION}" "${MOSA_BUILD_NUMBER}"

# Default MOSA_CONTEXT_PATH to / if not set
MOSA_CONTEXT_PATH=${MOSA_CONTEXT_PATH:-/}

# Ensure MOSA_CONTEXT_PATH starts with / and remove trailing slash if present (unless it is just /)
if [ "$MOSA_CONTEXT_PATH" != "/" ]; then
    MOSA_CONTEXT_PATH="/$(echo "$MOSA_CONTEXT_PATH" | sed 's|^/||' | sed 's|/$||')"
fi

# Default MOSA_FRONTEND_URL to http://localhost:8000 if not set
MOSA_FRONTEND_URL=${MOSA_FRONTEND_URL:-http://localhost:8000}

# Default MOSA_DEFAULT_PROJECT_FILTER to empty if not set (used by Dashboard)
MOSA_DEFAULT_PROJECT_FILTER=${MOSA_DEFAULT_PROJECT_FILTER:-}

# Default attribution-age filter presets if not set (used by Project filters)
MOSA_CUTOFF_PRESET_DAYS=${MOSA_CUTOFF_PRESET_DAYS:-7d,14d,28d}

# Default dev-disable-auth flag if not set (used by frontend bootstrap)
MOSA_DEV_DISABLE_AUTH=${MOSA_DEV_DISABLE_AUTH:-false}

# Keep nginx-to-Uvicorn connections alive across normal polling intervals.
MOSA_UVICORN_KEEP_ALIVE_SECONDS=${MOSA_UVICORN_KEEP_ALIVE_SECONDS:-30}

echo "Configuring frontend with MOSA_CONTEXT_PATH=${MOSA_CONTEXT_PATH}, MOSA_FRONTEND_URL=${MOSA_FRONTEND_URL}, MOSA_DEFAULT_PROJECT_FILTER=${MOSA_DEFAULT_PROJECT_FILTER}, MOSA_CUTOFF_PRESET_DAYS=${MOSA_CUTOFF_PRESET_DAYS}, MOSA_DEV_DISABLE_AUTH=${MOSA_DEV_DISABLE_AUTH}"

# Validate packaged settings before preparing the UI or binding a listener.
/app/.venv/bin/python -c "import mosa.auth"

# Render frontend runtime config from the immutable build template on every
# container start. Rendering index.html in place is not restart-safe because
# placeholders disappear after the first boot.
INDEX_TEMPLATE="/app/frontend/dist/index.html.template"
INDEX_TARGET="/app/frontend/dist/index.html"

if [ -f "${INDEX_TEMPLATE}" ]; then
    sed -e "s|\${MOSA_CONTEXT_PATH}|${MOSA_CONTEXT_PATH}|g" \
        -e "s|\${MOSA_FRONTEND_URL}|${MOSA_FRONTEND_URL}|g" \
        -e "s|\${MOSA_DEV_DISABLE_AUTH}|${MOSA_DEV_DISABLE_AUTH}|g" \
        -e "s|\${MOSA_DEFAULT_PROJECT_FILTER}|${MOSA_DEFAULT_PROJECT_FILTER}|g" \
        -e "s|\${MOSA_CUTOFF_PRESET_DAYS}|${MOSA_CUTOFF_PRESET_DAYS}|g" \
        "${INDEX_TEMPLATE}" > "${INDEX_TARGET}.tmp" && \
    mv "${INDEX_TARGET}.tmp" "${INDEX_TARGET}"
elif [ -f "${INDEX_TARGET}" ]; then
    echo "Warning: ${INDEX_TEMPLATE} not found, rendering existing index.html once"
    sed -e "s|\${MOSA_CONTEXT_PATH}|${MOSA_CONTEXT_PATH}|g" \
        -e "s|\${MOSA_FRONTEND_URL}|${MOSA_FRONTEND_URL}|g" \
        -e "s|\${MOSA_DEV_DISABLE_AUTH}|${MOSA_DEV_DISABLE_AUTH}|g" \
        -e "s|\${MOSA_DEFAULT_PROJECT_FILTER}|${MOSA_DEFAULT_PROJECT_FILTER}|g" \
        -e "s|\${MOSA_CUTOFF_PRESET_DAYS}|${MOSA_CUTOFF_PRESET_DAYS}|g" \
        "${INDEX_TARGET}" > "${INDEX_TARGET}.tmp" && \
    mv "${INDEX_TARGET}.tmp" "${INDEX_TARGET}"
else
    echo "Warning: ${INDEX_TARGET} not found, skipping frontend configuration"
fi

# Run the boot wrapper so Uvicorn can bind before the full mosa app imports.
exec /app/.venv/bin/python -m mosa.backup.supervisor /app/.venv/bin/uvicorn mosa.boot:app \
    --host 0.0.0.0 \
    --no-access-log \
    --port 8000 \
    --timeout-keep-alive "${MOSA_UVICORN_KEEP_ALIVE_SECONDS}" \
    --backlog 2048
