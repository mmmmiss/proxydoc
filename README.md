<div align="center">

# proxydoc

**An offline, zero-AI-dependency, deterministic CLI that diagnoses proxy & TUN split-brain across macOS/Linux developer toolchains in under 1 second.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml/badge.svg)](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](go.mod)
[![Release](https://img.shields.io/github/v/release/mmmmiss/proxydoc?include_prereleases)](https://github.com/mmmmiss/proxydoc/releases)

English | [简体中文](README_CN.md)

</div>

---

<!-- TODO: Drag demo.mp4 here -->

```text
proxydoc v0.1.0  (darwin/arm64 · 48ms · offline)

LAYER MATRIX
  ✔ System Proxy   disabled (macOS scutil)
  ✔ TUN / Route    utun4 active · Fake-IP 198.18.0.0/15, default route
  ✖ Shell Env      ALL_PROXY=http://127.0.0.1:7890 (port closed)  ← ~/.zshrc:42
  ✖ Git Config     http.proxy=http://127.0.0.1:1087 (port closed) ← ~/.gitconfig

DIAGNOSIS (2 conflicts, 1 warning)

  [CONFLICT] R002 · TUN + Stale Env Split-Brain
    Why: Active TUN mode (utun4) is routing traffic, but Shell Env forces CLI tools into a closed proxy port (127.0.0.1:7890).
    Fix: unset ALL_PROXY
         # Edit ~/.zshrc:42

  [CONFLICT] R004 · Git Silent Proxy Override
    Why: ~/.gitconfig overrides network routing with a closed proxy (127.0.0.1:1087).
    Fix: git config --global --unset http.proxy

  [WARN] R005 · NO_PROXY Loopback Leak
    Why: Localhost addresses are missing from NO_PROXY; tools that do not automatically bypass loopback may route requests to local dev servers, databases, or local LLM servers (Ollama/vLLM) through the proxy.
    Fix: export NO_PROXY="localhost,127.0.0.1,::1"

Tip: Run `proxydoc --redact` to generate a safe report for GitHub Issues / forums.
```

---

## Why `proxydoc`? (The Offline Deadlock Paradox)

Existing tools like `tunnel-doctor` and `clash-doctor` are AI Agent Skills that require Claude Code / Cursor + a working LLM connection. **When your proxy or TUN routing breaks, your AI agent is the first thing to lose network access.**

| Capability | `proxydoc` | AI Agent Skills | Manual `env` / `scutil` / `git` |
| --- | --- | --- | --- |
| **Works 100% offline** | ✔ Single static Go binary | ✖ Deadlocks without LLM API | ✔ Manual |
| **Deterministic root cause** | ✔ Same state = same diagnosis | ✖ Probabilistic guesses | ✖ Error-prone |
| **Execution speed** | ✔ `< 100ms` | ✖ 10–30s multi-turn | ✖ Minutes |
| **Safe issue sharing (`--redact`)** | ✔ Built-in credential/IP/home masker | ✖ Manual scrubbing | ✖ Manual scrubbing |
| **Agent-friendly (`--json`)** | ✔ Stable JSON + exit codes | N/A | ✖ Unstructured text |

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
| **Git Config** | `git config --show-origin --show-scope --get-regexp` (supports `includeIf`) | Same |

### 5 Deterministic Rules
| Rule | Severity | What It Catches |
| --- | --- | --- |
| **R001** | `CONFLICT` / `WARN` | **Dead Proxy Port / Timeout** — Loopback proxy port refuses TCP connections (`CONFLICT`) or times out (`WARN`). |
| **R002** | `CONFLICT` / `WARN` | **TUN + Env Split-Brain** — Active TUN routing combined with stale/conflicting shell proxy vars. |
| **R003** | `CONFLICT` / `WARN` | **Env Case Shadowing** — `http_proxy` vs `HTTP_PROXY` differ, causing Go/curl/Node/Python split-brain. |
| **R004** | `CONFLICT` / `WARN` | **Git Silent Proxy Override** — `~/.gitconfig`, included files, or `.git/config` points to a dead or mismatched proxy. |
| **R005** | `WARN` | **NO_PROXY Loopback Leak** — `localhost`, `127.0.0.1`, or `::1` missing from `NO_PROXY` (breaks local dev / Ollama). |

---

## Optional AI Agent Skill (`SKILL.md`)

When your agent *is* online, drop [`SKILL.md`](SKILL.md) into your skill directory so Claude Code, Cursor, or Codex invokes `proxydoc --json --redact` instead of running 15 exploratory bash commands.

---

## Extending `proxydoc`

Adding a new toolchain probe (Docker, npm, uv/pip, SSH, Windows WinHTTP) takes **one file under `internal/probe/` (~50 lines)** plus a fixture test. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © 2026 Wenjian Mo
