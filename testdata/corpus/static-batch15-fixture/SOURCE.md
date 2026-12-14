# Source: original fixture

Authored for the trustabl test corpus. Synthetic files for AGCFG-030, AGCFG-031, AGSRV-006 and
OBS-018: a committed Claude Code settings file with a Bash guard hook and a Write or Edit guard hook
that have no onFailure, the second naming a script that is not in the folder; a Codex hooks file that
lists two tools with a comma and runs a script that is not there; a compose service that runs the
CircleCI MCP server on the remote transport with REQUIRE_REQUEST_TOKEN false and the port published
on all interfaces; a workflow step that runs claude-code-action with OpenTelemetry prompt and tool
capture on and an OTLP exporter; and a `safe/` folder with the same shapes written without those
faults (onFailure block, a hook on the Read tool with its script present, a pipe list with the script present, request
tokens required with a loopback publish, no content variables). No external code. Public-domain.
