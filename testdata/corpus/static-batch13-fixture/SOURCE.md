# Source: original fixture

Authored for the trustabl test corpus. Synthetic settings files for AGCFG-027: a committed
`.claude/settings.json` whose allow list grants Read on the filesystem root (`//**`), Read on the
home directory (`~/**`) and Edit on an absolute path (`//etc/**`); and a `safe/` copy whose entries
are project-relative (`/**`, `/docs/**`, `./**`, `src/**`, `/src/**`), a Write rule that Claude Code
does not match, and an absolute allow that a deny of the same path cancels. No external code.
Public-domain.
