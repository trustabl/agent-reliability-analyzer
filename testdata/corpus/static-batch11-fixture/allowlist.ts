export function assertProjectAllowlist(relativePath: string, allowlist: readonly string[]): void {
  if (allowlist.length === 0) {
    return;
  }
  const projectId = readProjectId(relativePath);
  if (projectId === undefined) {
    return;
  }
  if (!projectAllowed(projectId, allowlist)) {
    throw new Error(`Access denied: ${projectId}`);
  }
}

function readProjectId(path: string): string | undefined {
  const m = /^projects\/([^/]+)/.exec(path);
  return m ? m[1] : undefined;
}

function projectAllowed(id: string, allowlist: readonly string[]): boolean {
  return allowlist.includes(id);
}
