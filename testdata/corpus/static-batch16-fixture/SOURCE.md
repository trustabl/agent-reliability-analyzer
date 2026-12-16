# Source: original fixture

Authored for the trustabl test corpus. Synthetic files for AGSRV-007, AGCFG-032, MCP-233 and AGCFG-033:
a CLAUDE.md, a package.json that starts vite with --host and runs frontmcp build for the vercel target,
a package-lock.json that resolves vite 5.4.0 and frontmcp 1.15.4, a Claude Code settings file whose
OpenTelemetry exporter endpoint and headers hold literal credentials, and a managed-settings.json that
sets disableDirectMcpSkills to false with an allow rule and no ask rule. A `safe/` folder holds the same shapes with
vite 6.4.6 and frontmcp 1.15.5 in its own lockfile, ${VAR} references in the exporter values, and an ask
rule for MCP skills. No external code. Public-domain.
