from typing import Any

from pydantic import TypeAdapter


def _message_schema(adapter: TypeAdapter, components: dict[str, Any]) -> dict[str, Any]:
    schema = adapter.json_schema(ref_template="#/components/schemas/Mcp{model}")
    components.update({f"Mcp{name}": definition for name, definition in schema.pop("$defs", {}).items()})
    return schema


def describe_mcp_endpoint(schema: dict[str, Any], path: str) -> dict[str, Any]:
    """Include the MCP ASGI route in the generated OpenAPI document."""
    paths = schema.setdefault("paths", {})
    if path in paths:
        return schema

    from mcp.types import JSONRPCError, JSONRPCResponse, jsonrpc_message_adapter

    components = schema.setdefault("components", {})
    models = components.setdefault("schemas", {})
    request_schema = _message_schema(jsonrpc_message_adapter, models)
    response_schema = _message_schema(TypeAdapter(JSONRPCResponse | JSONRPCError), models)
    scheme = "MosaMcpBearer"
    components.setdefault("securitySchemes", {})[scheme] = {
        "type": "http",
        "scheme": "bearer",
        "description": "Mosa personal access token. Tool calls enforce their own scopes.",
    }

    paths[path] = {
        "post": {
            "operationId": "mcp",
            "tags": ["MCP"],
            "summary": "Model Context Protocol endpoint",
            "description": (
                "Send JSON-RPC 2.0 messages using stateless MCP Streamable HTTP. "
                "Send an Accept header that includes application/json. "
                "Use tools/list for the deployed tool schemas and tools/call to invoke a tool. "
                "Use resources/list to discover resources."
            ),
            "externalDocs": {
                "description": "Mosa MCP connection and tool guide",
                "url": "https://git.baer.one/phbaer/mosa/src/branch/main/docs/ai-access.md#connect-an-mcp-client",
            },
            "security": [{scheme: []}],
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": request_schema,
                        "example": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    },
                },
            },
            "responses": {
                "200": {
                    "description": "JSON-RPC result or error.",
                    "content": {
                        "application/json": {
                            "schema": response_schema,
                        },
                    },
                },
                "202": {"description": "Client notification or response accepted."},
                "400": {"description": "Invalid JSON-RPC message or MCP protocol header."},
                "401": {
                    "description": "Missing, invalid, expired or revoked bearer token.",
                    "headers": {"WWW-Authenticate": {"schema": {"type": "string", "example": "Bearer"}}},
                },
                "404": {"description": "Personal access tokens are disabled."},
                "406": {"description": "The Accept header must include application/json."},
                "415": {"description": "The Content-Type must be application/json."},
                "503": {"description": "The MCP transport is starting."},
            },
        },
    }
    return schema
