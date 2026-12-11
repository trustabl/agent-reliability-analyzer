from mcp.server.fastmcp import FastMCP
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

mcp = FastMCP("fixture-test")

MANAGEMENT_ROUTE_PATHS = {"/api/connect", "/api/stop"}
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


def _is_local_hostname(hostname):
    return bool(hostname and hostname.lower() in LOCAL_HOSTNAMES)


class ManagementRouteSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path.rstrip("/") not in MANAGEMENT_ROUTE_PATHS:
            return await call_next(request)
        if not _is_local_hostname(request.url.hostname):
            return JSONResponse({"error": "Invalid Host header"}, status_code=421)
        return await call_next(request)


@mcp.tool()
def ping(message: str) -> str:
    """Return the message."""
    return message
