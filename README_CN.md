<div align="center">

# proxydoc

**离线、零 AI 依赖、确定性的代理与 TUN 路由脑裂诊断工具 —— 1 秒内定位 macOS / Linux 开发环境网络故障。**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml/badge.svg)](https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](go.mod)
[![Release](https://img.shields.io/github/v/release/mmmmiss/proxydoc?include_prereleases)](https://github.com/mmmmiss/proxydoc/releases)

[English](README.md) | 简体中文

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

## 为什么需要 `proxydoc`？（离线死锁悖论）

浏览器能上 Google，终端 `curl` / `git` 却连不上？开启了 TUN 模式 + Fake-IP，结果半年前留在 `~/.zshrc` 或 `~/.gitconfig` 里的旧端口 `1087`/`7890` 把命令行工具全拦死了？

市面上的 `tunnel-doctor`、`clash-doctor` 等方案依赖 Claude Code / Cursor + 在线大模型。**当代理和 TUN 路由彻底挂掉时，AI Agent 是第一个断网的工具。**

`proxydoc` 用纯 Go 静态二进制解决这个问题：
1. **100% 离线、零 AI 依赖**：断网也能跑，无任何外网请求（仅对本机回环代理端口做毫秒级 TCP 探测）。
2. **严格只读、绝不改配置**：绝不擅自修改 `~/.zshrc`、`~/.gitconfig` 或系统代理，只输出可复制的修复命令并精确溯源到 `文件:行号`。
3. **确定性规则引擎**：同一台机器状态永远输出相同的根因与退出码（`0` 健康 / `2` 存在冲突 / `1` 运行错误）。
4. **隐私安全与一键脱敏**：任何模式下都**无条件剥离代理 URL 密码与 PAC 订阅 Token**；`--markdown` 默认启用完整脱敏（可用 `--raw` 关闭），终端与 JSON 可搭配 `--redact` 安全粘贴到 V2EX / Linux.do / GitHub Issues。

---

## 快速开始

```bash
# 通过 Go 安装
go install github.com/mmmmiss/proxydoc/cmd/proxydoc@latest

# 或从 GitHub Releases 下载预编译静态二进制文件后直接运行：
proxydoc
```

常用参数：
- `proxydoc --redact`：脱敏模式，遮蔽用户名、Home 路径、内网域名及非回环 IP，安全分享到社区论坛或 GitHub Issues。
- `proxydoc --json`：输出结构化 JSON（适合脚本或 AI Agent 调用）。
- `proxydoc --markdown`：输出 Markdown 表格格式（默认自动脱敏，如需保留本地信息可加 `--raw`）。
- `proxydoc --strict`：存在 `WARN` 时也返回退出码 `2`。
- `proxydoc --no-color`：禁用 ANSI 颜色输出（也识别非空 `NO_COLOR` 环境变量）。

---

## 检测维度与规则

### 4 层只读探测
1. **系统代理（System Proxy）**：macOS `scutil --proxy`（仅解析顶层设置，不被 `__SCOPED__` 覆盖）/ Linux GNOME `gsettings`（非 GNOME 或无桌面环境自动优雅降级）。
2. **TUN 与路由表（TUN / Route）**：macOS `ifconfig` + `netstat -rn -f inet`（自动过滤休眠 `utun0`/`utun1` 与 Tailscale 非默认隧道，识别 Fake-IP `198.18.0.0/15` 及 `0/1`+`128.0/1` 默认路由接管）/ Linux `ip -o addr show up` + `ip route show`。
3. **Shell 环境变量（Shell Env）**：区分大小写检查 `http_proxy` / `HTTP_PROXY` / `https_proxy` / `HTTPS_PROXY` / `all_proxy` / `ALL_PROXY` / `no_proxy` / `NO_PROXY`，并静态扫描 `~/.zshrc`、`~/.bashrc` 等文件精确定位行号。
4. **Git 配置（Git Config）**：通过 `git config --show-origin --show-scope` 定位全局/仓库级/`includeIf` 引入的代理配置。

### 5 条确定性冲突规则
- **R001（CONFLICT / WARN）**：本地回环代理端口未监听（`CONFLICT`）或探测超时（`WARN`）。
- **R002（CONFLICT / WARN）**：TUN 模式已接管流量，但终端环境变量仍指向死端口或造成双路径脑裂。
- **R003（CONFLICT / WARN）**：大小写环境变量值不一致（如 `http_proxy` 与 `HTTP_PROXY` 冲突），自动优先保留监听端口。
- **R004（CONFLICT / WARN）**：Git 配置静默覆盖代理（指向死端口，或与系统代理/TUN 不一致；支持 `includeIf` 的 `--file` 卸载命令）。
- **R005（WARN）**：`NO_PROXY` 缺少 `localhost`、`127.0.0.1`（含 `127.0.0.0/8`）或 `::1`，修复命令自动跟随现有大小写避免引发 R003。

---

## 许可证

[MIT](LICENSE) © 2026 Wenjian Mo
