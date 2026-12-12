from typing import Any, TypeAlias

ResponseMap: TypeAlias = dict[int | str, dict[str, Any]]

MEDIA_TYPE_JSON = "application/json"
BACKEND_SBOM_FILENAME = "mosa-backend-cyclonedx.json"
FRONTEND_SBOM_FILENAME = "mosa-frontend-cyclonedx.json"
HTML_SBOM_FILENAME = "mosa-cyclonedx.json"
BAD_REQUEST_RESPONSE: ResponseMap = {400: {"description": "Bad request"}}
FORBIDDEN_RESPONSE: ResponseMap = {403: {"description": "Forbidden"}}
NOT_FOUND_RESPONSE: ResponseMap = {404: {"description": "Not found"}}
SERVICE_UNAVAILABLE_RESPONSE: ResponseMap = {
    503: {"description": "Service unavailable"}
}
