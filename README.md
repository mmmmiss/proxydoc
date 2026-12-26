<div align="center">

# proxydoc

### Offline, Read-Only Proxy & TUN Split-Brain Diagnostic CLI

**100% Offline · Strictly Read-Only · Zero Third-Party Deps · 5 Probes + 7 Deterministic Rules**

<p>
  <a href="https://github.com/mmmmiss/proxydoc/releases"><img src="https://img.shields.io/github/v/release/mmmmiss/proxydoc?style=flat-square&label=Release&color=10b981" alt="Release" /></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux%20%7C%20Windows%20%7C%20WSL2-3b82f6?style=flat-square" alt="Platforms" /></a>
  <a href="https://github.com/mmmmiss/proxydoc/releases"><img src="https://img.shields.io/github/downloads/mmmmiss/proxydoc/total?style=flat-square&label=Downloads&color=8b5cf6" alt="Total Downloads" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-6366f1?style=flat-square" alt="License: MIT" /></a>
  <a href="#scope--boundaries"><img src="https://img.shields.io/badge/Privacy-100%25%20Offline%20%26%20Read--Only-f59e0b?style=flat-square" alt="Privacy" /></a>
  <a href="https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mmmmiss/proxydoc/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
</p>

<p>
  <a href="#quick-start">⬇️ <b>Quick Start</b></a> ·
  <a href="#why-proxydoc">✨ <b>Why proxydoc</b></a> ·
  <a href="#what-it-detects">🛡️ <b>Rules &amp; Probes</b></a> ·
  <a href="#optional-ai-agent-skill-skillmd">🤖 <b>AI Agent Skill</b></a> ·
  <a href="#extending-proxydoc--good-first-issues">🤝 <b>Contributing</b></a>
</p>

<p><b>English</b> · <a href="README_CN.md">简体中文</a></p>

</div>

---

<div align="center">
  <img src="docs/demo.svg" alt="proxydoc simulated macOS split-brain diagnostic output" width="820" />
</div>

> *Simulated diagnostic scenario above (illustrative macOS split-brain example; not captured from CI).*

---

## Why `proxydoc`?

Cloud-hosted AI Agent Skills typically require a working LLM API connection. When your proxy or TUN routing breaks, cloud-backed agents often lose network access first. `proxydoc` compiles to a single static Go binary with zero AI or external network dependencies, giving you deterministic local diagnostics even when the internet is completely down.

| Capability | `proxydoc` | Cloud-hosted AI Agent Skills | Manual `env` / `scutil` / `git` |
| --- | --- | --- | --- |
| **Works 100% offline** | ✔ Single static Go binary | ✖ Depends on reachable LLM endpoint | ✔ Manual |
| **Deterministic root cause** | ✔ Same local state = same diagnosis | ✖ Probabilistic output | ✖ Error-prone |
| **Execution speed** | ✔ Local-only (no remote HTTP calls) | ✖ Multi-turn inference latency | ✖ Minutes |
| **Safe issue sharing (`--redact`)** | ✔ Built-in credential/IP/home masker | ✖ Manual scrubbing | ✖ Manual scrubbing |
| **Agent-friendly (`--json`)** | ✔ Stable JSON + exit codes | N/A | ✖ Unstructured text |

---

## Scope & Boundaries

- **What `proxydoc` checks**: Local OS proxy configuration, local TUN/routing tables (including WSL2 detection), shell proxy environment variables & static RC file origins, Git proxy config, and **local TCP port reachability on loopback addresses only** (default `300ms` timeout; on Windows, pass `--timeout 2s` if testing closed ports).
- **What `proxydoc` does NOT check**: Remote upstream proxy servers, DNS resolution over the internet, TLS handshakes, or external HTTP connectivity. It never modifies any user config file.

---

## Quick Start

### Homebrew (macOS & Linux)
```bash
brew install mmmmiss/tap/proxydoc
```

### macOS & Linux (1-line install with SHA256 verification)
```bash
curl -fsSL https://raw.githubusercontent.com/mmmmiss/proxydoc/main/scripts/install.sh | sh
```

### Windows (PowerShell with SHA256 verification)
```powershell
irm https://raw.githubusercontent.com/mmmmiss/proxydoc/main/scripts/install.ps1 | iex
```

### Or via Go / GitHub Releases
```bash
go install github.com/mmmmiss/proxydoc/cmd/proxydoc@latest
```
Prebuilt binaries for `darwin`, `linux`, and `windows` (`amd64`/`arm64`) are also attached to [GitHub Releases](https://github.com/mmmmiss/proxydoc/releases).

### Usage
```bash
proxydoc                  # Colored local terminal report
proxydoc --redact         # Safe report for GitHub Issues / forums
proxydoc --json           # Deterministic JSON + structured exit codes (0/2/1)
proxydoc --markdown       # Copy-friendly Markdown (auto-redacted; --raw to keep local hosts)
proxydoc --strict         # Exit 2 on WARN findings as well as CONFLICT
proxydoc --timeout 2s     # Tune local loopback TCP dial timeout
```

---

## What It Detects

### 5 Read-Only Layers
| Layer | macOS | Linux / WSL2 | Windows |
| --- | --- | --- | --- |
| **System Proxy** | `scutil --proxy` (top-level HTTP/HTTPS/SOCKS, PAC, `ExceptionsList`) | GNOME `gsettings` (gracefully reports unavailable on headless/non-GNOME) | WinINET registry (`HKCU\...\Internet Settings`) |
| **TUN / Route** | `ifconfig` + `netstat -rn -f inet` (`utun*`, `0/1`+`128.0/1`, `198.18.0.0/15`) | `ip -o addr show up` + `ip route show` + `/proc/version` WSL2 detection | `route print -4` (lowest-metric default route, Wintun/Fake-IP) |
| **Shell Env** | Process env (`http_proxy`/`HTTP_PROXY`/...) + static RC line tracer | Same | Process env |
| **Git Config** | `git config -z --show-origin --show-scope --get-regexp` (`include`, `includeIf`, `worktree`, empty overrides) | Same | Same |
| **Toolchains** | `npm` / `pnpm` (`~/.npmrc`, `NPM_CONFIG_*`, pnpm `rc`), Docker CLI (`~/.docker/config.json`), `pip` (`pip.conf` / `pip.ini` / `PIP_PROXY`) | Same | Same |

### 7 Deterministic Rules
| Rule | Severity | What It Catches |
| --- | --- | --- |
| **R001** | `CONFLICT` / `WARN` | **Dead Proxy Port / Timeout** — Loopback proxy port refuses TCP connections (`CONFLICT`) or times out (`WARN`). |
| **R002** | `CONFLICT` / `WARN` | **TUN + Env Coexistence / Conflict** — Active TUN routing with refused env proxy (`CONFLICT`, unsets only refused vars) or healthy dual-path coexistence (`WARN`). |
| **R003** | `CONFLICT` / `WARN` | **Env Case Shadowing** — `http_proxy` vs `HTTP_PROXY` differ, causing Go/curl/Node/Python split-brain. |
| **R004** | `CONFLICT` / `WARN` | **Git Silent Proxy Override** — `~/.gitconfig`, included files, worktree, or `.git/config` points to a refused or mismatched proxy. |
| **R005** | `WARN` | **NO_PROXY Missing Loopback Bypass** — Advises independently for `NO_PROXY` and `no_proxy` when `localhost`, `127.0.0.1`, or `::1` is omitted. |
| **R006** | `CONFLICT` | **WSL2 Loopback Proxy Isolated** — Inside WSL2 NAT mode, proxy targets a refused `127.0.0.1`/`localhost` port instead of the Windows host (recommends `networkingMode=mirrored` or host gateway IP). |
| **R007** | `CONFLICT` / `WARN` | **Toolchain Dead / Silent Proxy Override** — Detects `npm`, `pnpm`, Docker CLI, and `pip` proxy configs pointing to a refused loopback port (`CONFLICT`) or diverging from System Proxy / TUN (`WARN`). |

---

## Optional AI Agent Skill (`SKILL.md`)

When your agent *is* online (or using a local LLM), drop [`SKILL.md`](SKILL.md) into your skill directory so Claude Code, Cursor, or Codex invokes `proxydoc --json --redact` instead of running 15 exploratory bash commands.

---

## Extending `proxydoc` & Good First Issues

Adding a new toolchain probe (Docker, npm/pnpm, pip/uv, SSH, KDE Plasma) takes **one file under `internal/probe/` (~50 lines)** plus a fixture test.
Check out open [`good first issue`](https://github.com/mmmmiss/proxydoc/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) tickets and [CONTRIBUTING.md](CONTRIBUTING.md)!

## License

[MIT](LICENSE) © 2026 Wenjian Mo
