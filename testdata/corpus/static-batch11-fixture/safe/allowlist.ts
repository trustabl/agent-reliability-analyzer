export function assertProjectAllowlist(relativePath: string, allowlist: readonly string[]): void {
  const projectId = readProjectId(relativePath);
  if (projectId === undefined) {
    throw new Error("Access denied: path is not scoped to a project");
  }
  if (!allowlist.includes(projectId)) {
    throw new Error(`Access denied: ${projectId}`);
  }
}

function readProjectId(path: string): string | undefined {
  const m = /^projects\/([^/]+)/.exec(path);
  return m ? m[1] : undefined;
}
