from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

MANAGEMENT_ROUTE_PATHS = {"/api/connect", "/api/stop"}
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


def _is_local_peer(request):
    client = request.client
    return bool(client and client.host in ("127.0.0.1", "::1"))


class SafeMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path.rstrip("/") not in MANAGEMENT_ROUTE_PATHS:
            return await call_next(request)
        if request.url.hostname not in LOCAL_HOSTNAMES or not _is_local_peer(request):
            return JSONResponse({"error": "local only"}, status_code=421)
        return await call_next(request)
