<div align="center">

# proxydoc

**An offline, zero-AI-dependency, deterministic CLI that inspects local proxy & TUN configuration across macOS/Linux developer toolchains.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml/badge.svg)](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](go.mod)
[![Release](https://img.shields.io/github/v/release/mmmmiss/proxydoc?include_prereleases)](https://github.com/mmmmiss/proxydoc/releases)

English | [简体中文](README_CN.md)

</div>

---

<!-- TODO: Drag demo.mp4 here -->

> **Simulated diagnostic scenario** (illustrative macOS split-brain example; not captured from CI):

```text
proxydoc v0.1.0  (darwin/arm64 · 48ms · offline)

LAYER MATRIX
  ✔ System Proxy   disabled (macOS scutil)
  ✔ TUN / Route    utun4 active · Fake-IP 198.18.0.0/15, default route
  ✖ Shell Env      ALL_PROXY=http://127.0.0.1:7890 (port closed)  ← ~/.zshrc:42
  ✖ Git Config     http.proxy=http://127.0.0.1:1087 (port closed) ← ~/.gitconfig

DIAGNOSIS (2 conflicts, 1 warning)

  [CONFLICT] R002 · TUN + Stale Env Proxy Conflict
    Why: Active TUN mode (utun4) is routing traffic, while ALL_PROXY point(s) to a refused proxy port (127.0.0.1:7890).
    Fix: unset ALL_PROXY
         # Edit ~/.zshrc:42

  [CONFLICT] R004 · Git Silent Proxy Override
    Why: ~/.gitconfig overrides network routing with a closed proxy (127.0.0.1:1087).
    Fix: git config --global --unset http.proxy

  [WARN] R005 · NO_PROXY Missing Loopback Bypass
    Why: Neither NO_PROXY nor no_proxy is set (configuration omission, not proof of an active leak). Clients differ in whether they bypass loopback automatically and in which variable case they read.
    Fix: export NO_PROXY='localhost,127.0.0.1,::1'
         export no_proxy='localhost,127.0.0.1,::1'

Tip: Run `proxydoc --redact` to generate a safe report for GitHub Issues / forums.
```

---

## Why `proxydoc`?

Cloud-hosted AI Agent Skills typically require a working LLM API connection. When your proxy or TUN routing breaks, cloud-backed agents often lose network access first. `proxydoc` compiles to a single static Go binary with zero AI or external network dependencies, giving you deterministic local diagnostics even when the internet is down.

| Capability | `proxydoc` | Cloud-hosted AI Agent Skills | Manual `env` / `scutil` / `git` |
| --- | --- | --- | --- |
| **Works 100% offline** | ✔ Single static Go binary | ✖ Depends on reachable LLM endpoint | ✔ Manual |
| **Deterministic root cause** | ✔ Same local state = same diagnosis | ✖ Probabilistic output | ✖ Error-prone |
| **Execution speed** | ✔ Local-only (no remote HTTP calls) | ✖ Multi-turn inference latency | ✖ Minutes |
| **Safe issue sharing (`--redact`)** | ✔ Built-in credential/IP/home masker | ✖ Manual scrubbing | ✖ Manual scrubbing |
| **Agent-friendly (`--json`)** | ✔ Stable JSON + exit codes | N/A | ✖ Unstructured text |

---

## Scope & Boundaries

- **What `proxydoc` checks**: Local OS proxy configuration, local TUN/routing tables, shell proxy environment variables & static RC file origins, Git proxy config, and **local TCP port reachability on loopback addresses only** (default `300ms` timeout).
- **What `proxydoc` does NOT check**: Remote upstream proxy servers, DNS resolution over the internet, TLS handshakes, or external HTTP connectivity. It never modifies any user config file.

---

## Quick Start

```bash
# Install via Go
go install github.com/mmmmiss/proxydoc/cmd/proxydoc@latest

# Or download a prebuilt static binary from GitHub Releases, then run:
proxydoc
```

Common flags:
- `proxydoc --redact` — Mask usernames, home paths, internal domains, and non-loopback IPs before pasting into GitHub Issues or forums (proxy URL passwords and PAC query tokens are always stripped in every mode).
- `proxydoc --json` — Deterministic JSON output (`0` = healthy, `2` = conflict detected, `1` = error).
- `proxydoc --markdown` — Copy-friendly Markdown table & diagnosis (automatically redacted by default; pass `--raw` to keep local hostnames/paths).
- `proxydoc --strict` — Also exit `2` on `WARN` findings.
- `proxydoc --no-color` — Disable ANSI color output (also respects non-empty `NO_COLOR`).
- `proxydoc --timeout 300ms` — Tune local TCP port probe timeout.

---

## What It Detects

### 4 Read-Only Layers
| Layer | macOS | Linux |
| --- | --- | --- |
| **System Proxy** | `scutil --proxy` (top-level HTTP/HTTPS/SOCKS, PAC, `ExceptionsList`) | GNOME `gsettings org.gnome.system.proxy` (gracefully reports unavailable on headless/non-GNOME) |
| **TUN / Route** | `ifconfig` + `netstat -rn -f inet` (`utun*`, `0/1`+`128.0/1`, `198.18.0.0/15`) | `ip -o addr show up` + `ip route show` |
| **Shell Env** | Process env (`http_proxy`/`HTTP_PROXY`/...) + static RC line tracer (`~/.zshrc`, `~/.bashrc`, ...) | Same |
| **Git Config** | `git config -z --show-origin --show-scope --get-regexp` (supports `include`, `includeIf`, `worktree`, empty overrides) | Same |

### 5 Deterministic Rules
| Rule | Severity | What It Catches |
| --- | --- | --- |
| **R001** | `CONFLICT` / `WARN` | **Dead Proxy Port / Timeout** — Loopback proxy port refuses TCP connections (`CONFLICT`) or times out (`WARN`). |
| **R002** | `CONFLICT` / `WARN` | **TUN + Env Coexistence / Conflict** — Active TUN routing with refused env proxy (`CONFLICT`, unsets only refused vars) or healthy dual-path coexistence (`WARN`). |
| **R003** | `CONFLICT` / `WARN` | **Env Case Shadowing** — `http_proxy` vs `HTTP_PROXY` differ, causing Go/curl/Node/Python split-brain. |
| **R004** | `CONFLICT` / `WARN` | **Git Silent Proxy Override** — `~/.gitconfig`, included files, worktree, or `.git/config` points to a refused or mismatched proxy. |
| **R005** | `WARN` | **NO_PROXY Missing Loopback Bypass** — Advises independently for `NO_PROXY` and `no_proxy` when `localhost`, `127.0.0.1`, or `::1` is omitted (recommends setting both when both are unset). |

---

## Optional AI Agent Skill (`SKILL.md`)

When your agent *is* online (or using a local LLM), drop [`SKILL.md`](SKILL.md) into your skill directory so Claude Code, Cursor, or Codex invokes `proxydoc --json --redact` instead of running 15 exploratory bash commands.

---

## Extending `proxydoc`

Adding a new toolchain probe (Docker, npm, uv/pip, SSH, Windows WinHTTP) takes **one file under `internal/probe/` (~50 lines)** plus a fixture test. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © 2026 Wenjian Mo
