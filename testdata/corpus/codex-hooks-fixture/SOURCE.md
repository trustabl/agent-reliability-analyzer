# Source: original fixture

Authored for the trustabl test corpus. A synthetic `.codex/hooks.json` in the
shape OpenAI documents for Codex hooks: one hook that runs a repo script through
the documented `$(git rev-parse --show-toplevel)` form, and one that calls the
network. Every value is a fake placeholder; hosts are `example.invalid`. No
external code, no real credentials. Public-domain.

The policy script the first hook names is present as an empty placeholder, so the missing-script
check (AGCFG-031) has nothing to report here.
