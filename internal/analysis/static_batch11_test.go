package analysis_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 11: MCP-228 (host-only local gate), AGSRV-003 (allowlist helper skips a missing ID),
// OBS-017 (openlit guard that fails open).

const hostGateAffectedPy = `
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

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
`

const hostGateFixedPy = hostGateAffectedPy + `

def _is_local_peer(request):
    client = request.client
    return bool(client and client.host in ("127.0.0.1", "::1"))
`

func TestBatch11_HostOnlyGate_Python(t *testing.T) {
	k := models.MCPCodeHostOnlyLocalGate
	runFire(t, false, []codeCase{
		{"affected jupyter shape", "server.py", hostGateAffectedPy, k},
		{"inline literal compare", "mw.py", `
from fastapi import Request

async def admin_only(request: Request):
    if request.url.path.startswith("/admin"):
        host = request.headers.get("host")
        if host not in ("localhost", "127.0.0.1"):
            raise PermissionError("local only")
`, k},
		{"subscript host and variable use", "mw.py", `
from starlette.requests import Request

def guard(request: Request):
    if request.url.path == "/internal/stop":
        h = request.headers["host"]
        if h != "localhost":
            return False
    return True
`, k},
	})
	runSilent(t, false, []codeCase{
		{"fixed version reads the peer in a helper", "server.py", hostGateFixedPy, k},
		{"scope client read", "mw.py", `
from starlette.requests import Request

def guard(request: Request):
    if request.url.path == "/admin" and request.url.hostname != "localhost" and request.scope["client"][0] != "127.0.0.1":
        return False
`, k},
		{"allowed-host patterns are not loopback names", "sec.py", `
from starlette.requests import Request

ALLOWED = ["localhost:*", "127.0.0.1:*"]

def validate(request: Request):
    host = request.headers.get("host")
    return host in ALLOWED
`, k},
		{"no path read and no admin route", "sec.py", `
from starlette.requests import Request

def validate(request: Request):
    return request.url.hostname in ("localhost", "127.0.0.1") and "admin" is not None
`, k},
		{"comment only", "mw.py", `
from starlette.requests import Request

def guard(request: Request):
    # if request.url.path == "/admin": request.url.hostname == "localhost"
    return True
`, k},
		{"string only", "mw.py", `
from starlette.requests import Request

DOC = "if request.url.path == '/admin': request.url.hostname in ('localhost',)"
`, k},
		{"not starlette", "mw.py", `
def guard(request):
    if request.url.path == "/admin":
        return request.url.hostname in ("localhost",)
`, k},
	})
}

func TestBatch11_HostOnlyGate_TypeScript(t *testing.T) {
	k := models.MCPCodeHostOnlyLocalGate
	runFire(t, true, []codeCase{
		{"req.hostname in admin middleware", "server.ts", `
import express from "express";
const app = express();
app.use((req, res, next) => {
  if (req.path.startsWith("/admin")) {
    if (req.hostname !== "localhost" && req.hostname !== "127.0.0.1") {
      return res.status(403).send("local only");
    }
  }
  next();
});
`, k},
		{"headers.host in a set", "server.ts", `
import express from "express";
const LOCAL = new Set(["localhost", "127.0.0.1", "::1"]);
export function adminOnly(req, res, next) {
  if (req.originalUrl.startsWith("/management")) {
    const host = (req.headers.host ?? "").split(":")[0];
    if (!LOCAL.has(host)) return res.sendStatus(403);
  }
  next();
}
`, k},
	})
	runSilent(t, true, []codeCase{
		{"peer address read in the file", "server.ts", `
import express from "express";
app.use((req, res, next) => {
  if (req.path.startsWith("/admin") && req.hostname !== "localhost") return res.sendStatus(403);
  if (req.socket.remoteAddress !== "127.0.0.1") return res.sendStatus(403);
  next();
});
`, k},
		{"not express", "server.ts", `
export function f(req) {
  if (req.path.startsWith("/admin") && req.hostname !== "localhost") return false;
  return true;
}
`, k},
		{"comment only", "server.ts", `
import express from "express";
// if (req.path === "/admin" && req.hostname === "localhost") {}
export const x = 1;
`, k},
	})
}

func TestBatch11_AllowlistSkip(t *testing.T) {
	k := models.MCPCodeAllowlistSkipsMissingID
	runFire(t, true, []codeCase{
		{"affected gitlab-mcp shape", "gl.ts", `
function assertProjectAllowlist(relativePath: string, allowlist: readonly string[]): void {
  if (allowlist.length === 0) {
    return;
  }
  let projectId: string | undefined;
  projectId = readProjectIdFromApiRelativePath(relativePath);
  if (projectId === undefined) {
    return;
  }
  if (!projectAllowed(projectId, allowlist)) {
    throw new Error("denied");
  }
}
`, k},
		{"is allowed returns true on null", "a.ts", `
export const isToolAllowed = (name: string | null, allowed: string[]) => {
  if (name == null) return true;
  return allowed.includes(name);
};
`, k},
	})
	runSilent(t, true, []codeCase{
		{"fixed gitlab-mcp throws", "gl.ts", `
function assertProjectAllowlist(relativePath: string, allowlist: readonly string[]): void {
  const projectId = readProjectIdFromApiRelativePath(relativePath);
  if (projectId === undefined) {
    throw notProjectScopedError(allowlist);
  }
  if (!projectAllowed(projectId, allowlist)) {
    throw new Error("denied");
  }
}
function assertRedirectedApiPathAllowed(base: string, allowlist: string[], relative?: string): void {
  if (relative === undefined) {
    return;
  }
  const normalized = normalizeRelativePath(relative);
  assertProjectAllowlist(normalized, allowlist);
}
`, k},
		{"is allowed returns false", "a.ts", `
export const isToolAllowed = (name: string | null, allowed: string[]) => {
  if (name == null) return false;
  return allowed.includes(name);
};
`, k},
		{"name does not match", "a.ts", `
function lookup(id?: string, allowed: string[] = []) {
  if (id === undefined) return;
  return allowed.includes(id);
}
`, k},
		{"comment only", "a.ts", `
// function assertAllowed(id) { if (id === undefined) { return; } allowed.includes(id) }
export const x = 1;
`, k},
	})
	runFire(t, false, []codeCase{
		{"python is None returns True", "a.py", `
def is_user_allowed(user_id):
    if user_id is None:
        return True
    return user_id in ALLOWED_USERS
`, k},
		{"python check helper bare return", "a.py", `
def check_project_allowlist(project_id, allowlist):
    if project_id is None or project_id == "":
        return
    if project_id not in allowlist:
        raise PermissionError(project_id)
`, k},
	})
	runSilent(t, false, []codeCase{
		{"python is None returns False", "a.py", `
def is_user_allowed(user_id):
    if user_id is None:
        return False
    return user_id in ALLOWED_USERS
`, k},
		{"python raises", "a.py", `
def check_project_allowlist(project_id, allowlist):
    if project_id is None:
        raise PermissionError("missing")
    if project_id not in allowlist:
        raise PermissionError(project_id)
`, k},
		{"python string only", "a.py", `
DOC = "def is_user_allowed(u): if u is None: return True; return u in A"
`, k},
	})
}

func TestBatch11_OpenlitGuards(t *testing.T) {
	k := models.MCPCodeOpenlitGuardFailsOpen
	runFire(t, false, []codeCase{
		{"docs example", "app.py", `
import openlit

openlit.init(
    guards=[openlit.PII(action="redact")],
    guard_fail_open=True,
)
`, k},
		{"default fail open, warn guard", "app.py", `
import openlit
openlit.init(guards=[openlit.Moderation(action="warn")])
`, k},
		{"from import", "app.py", `
from openlit import init, PII
init(guards=[PII(action="redact"), PII(action="deny")])
`, k},
	})
	runSilent(t, false, []codeCase{
		{"fail open off", "app.py", `
import openlit
openlit.init(guards=[openlit.PII(action="redact")], guard_fail_open=False)
`, k},
		{"deny guard only", "app.py", `
import openlit
openlit.init(guards=[openlit.PromptInjection(action="deny")])
`, k},
		{"no action argument", "app.py", `
import openlit
openlit.init(guards=[openlit.PII()])
`, k},
		{"fail open from a variable", "app.py", `
import openlit
openlit.init(guards=[openlit.PII(action="redact")], guard_fail_open=settings.fail_open)
`, k},
		{"no guards", "app.py", `
import openlit
openlit.init(application_name="x")
`, k},
		{"other init", "app.py", `
import foo
foo.init(guards=[foo.PII(action="redact")])
`, k},
		{"comment only", "app.py", `
import openlit
# openlit.init(guards=[openlit.PII(action="redact")])
`, k},
	})
	runFire(t, true, []codeCase{
		{"typescript default", "app.ts", `
import openlit from "openlit";
openlit.init({ guards: [new openlit.PII({ action: "redact" })] });
`, k},
		{"typescript explicit true", "app.ts", `
import openlit from "openlit";
openlit.init({ guards: [new openlit.Moderation({ action: 'warn' })], guardFailOpen: true });
`, k},
	})
	runSilent(t, true, []codeCase{
		{"typescript fail closed", "app.ts", `
import openlit from "openlit";
openlit.init({ guards: [new openlit.PII({ action: "redact" })], guardFailOpen: false });
`, k},
		{"typescript deny", "app.ts", `
import openlit from "openlit";
openlit.init({ guards: [new openlit.PII({ action: "deny" })] });
`, k},
		{"typescript other package", "app.ts", `
import other from "other";
other.init({ guards: [new other.PII({ action: "redact" })] });
`, k},
	})
}
