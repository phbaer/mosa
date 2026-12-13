import json
from collections.abc import Mapping
from html import escape
from importlib.resources import files
from typing import Any

from .startup_progress import current_startup_progress

_THEME_CSS = files("mosa").joinpath("resources", "theme.css").read_text(encoding="utf-8")


def contextual_path(context_path: str, suffix: str) -> str:
    normalized_suffix = suffix if suffix.startswith("/") else f"/{suffix}"
    if not context_path:
        return normalized_suffix
    return f"{context_path}{normalized_suffix}"


def build_startup_status_payload(state: Mapping[str, Any]) -> dict[str, Any]:
    status = str(state.get("status") or "starting")
    message = str(state.get("message") or "mosa is starting.")
    if status == "failed":
        message = "mosa startup failed. Check the backend logs."
    elif status == "starting":
        # A migration in progress says more than "loading".
        message = current_startup_progress() or message
    return {
        "status": status,
        "ready": status == "ready",
        "message": message,
    }


def build_startup_page_html(
    *,
    state: Mapping[str, Any],
    context_path: str,
) -> str:
    payload = build_startup_status_payload(state)
    status = payload["status"]
    title = "mosa is ready" if status == "ready" else "mosa is starting"
    if status == "failed":
        title = "mosa startup failed"

    status_url = contextual_path(context_path, "/api/startup")
    home_url = contextual_path(context_path, "/")
    escaped_title = escape(title)
    escaped_status = escape(status)
    escaped_message = escape(str(payload["message"]))
    status_url_json = json.dumps(status_url)
    home_url_json = json.dumps(home_url)

    return f"""<!doctype html>
<html lang="en" data-theme="dark">

<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{escaped_title}</title>
  <script>
    (() => {{
      let theme;
      try {{ theme = localStorage.getItem('mosa_theme'); }} catch {{}}
      document.documentElement.dataset.theme = theme === 'light' || theme === 'dark'
        ? theme
        : matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    }})();
  </script>
  <style>
    {_THEME_CSS}
    html,
    body {{
      height: 100%;
      margin: 0;
    }}

    body {{
      display: flex;
      align-items: center;
      justify-content: center;
      box-sizing: border-box;
      padding: 24px;
      background-color: var(--app-bg);
      background-image: var(--app-bg-image);
      background-attachment: fixed;
      background-repeat: var(--app-bg-repeat);
      background-size: var(--app-bg-size);
      color: var(--app-text);
      font-family: Manrope, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}

    main {{
      width: min(100%, 30rem);
      text-align: center;
    }}

    .spinner {{
      width: 3.5rem;
      height: 3.5rem;
      margin: 0 auto 1.5rem;
      border-radius: 999px;
      border: 2px solid color-mix(in srgb, var(--mosa-action) 28%, transparent);
      border-top-color: var(--mosa-action);
      animation: spin 900ms linear infinite;
    }}

    .failed .spinner {{
      animation: none;
      border-color: color-mix(in srgb, var(--mosa-warning) 30%, transparent);
      border-top-color: var(--mosa-warning);
    }}

    h1 {{
      margin: 0;
      font-size: 1.5rem;
      line-height: 2rem;
      font-weight: 800;
    }}

    p {{
      margin: 1rem 0 0;
      color: var(--mosa-muted);
      font-size: 0.95rem;
      line-height: 1.6;
    }}

    .hint {{
      color: var(--mosa-muted);
      font-size: 0.8rem;
    }}

    @keyframes spin {{
      to {{
        transform: rotate(360deg);
      }}
    }}
  </style>
</head>

<body>
  <main class="{escaped_status}" role="status" aria-live="polite">
    <div class="spinner" aria-hidden="true"></div>
    <h1 id="startup-title">{escaped_title}</h1>
    <p id="startup-message">{escaped_message}</p>
    <p class="hint">This page will refresh automatically when mosa is ready.</p>
  </main>
  <script>
    const statusUrl = {status_url_json};
    const homeUrl = {home_url_json};
    const updateStartupState = async () => {{
      try {{
        const response = await fetch(statusUrl, {{ cache: 'no-store' }});
        const payload = await response.json();
        if (payload.ready) {{
          window.location.href = homeUrl;
          return;
        }}
        if (payload.status === 'failed') {{
          document.body.querySelector('main')?.classList.add('failed');
          document.getElementById('startup-title').textContent = 'mosa startup failed';
        }}
        if (payload.message) {{
          document.getElementById('startup-message').textContent = payload.message;
        }}
      }} catch (error) {{
        // Keep the startup screen visible until the backend can report status.
      }}
    }};

    window.setTimeout(updateStartupState, 300);
    window.setInterval(updateStartupState, 2000);
  </script>
</body>

</html>
"""
