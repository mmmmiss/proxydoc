---
name: proxydoc
description: Diagnose proxy & TUN split-brain across macOS and Linux developer toolchains deterministically and offline.
---

# proxydoc

When the user reports proxy, VPN, TUN, `git`, `curl`, or terminal networking failures, **do not** run 15 ad-hoc shell commands (`env`, `scutil`, `ifconfig`, `netstat`, `git config`) to guess the state.

First verify `proxydoc` is installed (`command -v proxydoc`). If present, run it with `--json --redact` so deterministic ground truth is collected without exposing user paths or internal hosts:

```bash
proxydoc --json --redact
```

## Interpreting the Output
- **Exit code `0`**: No `CONFLICT` findings (check `summary.warn_count` for optional `WARN` items).
- **Exit code `2`**: One or more `CONFLICT` findings detected.
- **Exit code `1`**: CLI usage or runtime error.

Read `findings[]` in the JSON output:
1. Present each finding's `rule_id`, `severity`, `title`, and `root_cause` clearly.
2. Provide the exact `fix_commands[]` returned by `proxydoc` — never modify `~/.zshrc` or `~/.gitconfig` silently without user confirmation.
