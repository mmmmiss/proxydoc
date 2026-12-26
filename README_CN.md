<div align="center">

# proxydoc

### 免费开源的跨平台代理 & TUN 路由脑裂诊断 CLI

**100% 本地离线 · 严格只读 · 零第三方依赖 · 5 层探测 + 7 条确定性规则**

<p>
  <a href="https://github.com/mmmmiss/proxydoc/releases"><img src="https://img.shields.io/github/v/release/mmmmiss/proxydoc?style=flat-square&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC&color=10b981" alt="最新版本" /></a>
  <a href="#快速开始"><img src="https://img.shields.io/badge/%E6%94%AF%E6%8C%81%E5%B9%B3%E5%8F%B0-macOS%20%7C%20Linux%20%7C%20Windows%20%7C%20WSL2-3b82f6?style=flat-square" alt="支持平台" /></a>
  <a href="https://github.com/mmmmiss/proxydoc/releases"><img src="https://img.shields.io/github/downloads/mmmmiss/proxydoc/total?style=flat-square&label=%E7%B4%AF%E8%AE%A1%E4%B8%8B%E8%BD%BD&color=8b5cf6" alt="累计下载" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/%E5%BC%80%E6%BA%90%E5%8D%8F%E8%AE%AE-MIT%20%E5%AE%8C%E5%85%A8%E5%85%8D%E8%B4%B9-6366f1?style=flat-square" alt="开源协议" /></a>
  <a href="#诊断边界说明"><img src="https://img.shields.io/badge/%E9%9A%90%E7%A7%81%E5%AE%89%E5%85%A8-100%25%20%E6%9C%AC%E5%9C%B0%E7%A6%BB%E7%BA%BF%E5%8F%AA%E8%AF%BB-f59e0b?style=flat-square" alt="隐私安全" /></a>
  <a href="https://github.com/mmmmiss/proxydoc/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mmmmiss/proxydoc/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
</p>

<p>
  <a href="#快速开始">⬇️ <b>立即安装</b></a> ·
  <a href="#为什么需要-proxydoc">✨ <b>核心亮点</b></a> ·
  <a href="#检测维度与规则">🛡️ <b>检测规则</b></a> ·
  <a href="#可选-ai-agent-skillskillmd">🤖 <b>AI Skill</b></a> ·
  <a href="#扩展与贡献">🤝 <b>参与贡献</b></a>
</p>

<p><a href="README.md">English</a> · <b>简体中文</b></p>

</div>

---

<div align="center">
  <img src="docs/demo.svg" alt="proxydoc 模拟诊断场景示例" width="820" />
</div>

> *以上为模拟诊断场景示例（macOS TUN 与残留环境变量冲突展示，非 CI 实测输出）。*

---

## 为什么需要 `proxydoc`？

浏览器能上 Google，终端 `curl` / `git` 却连不上？开启了 TUN 模式 + Fake-IP，结果半年前留在 `~/.zshrc` 或 `~/.gitconfig` 里的旧端口 `1087`/`7890` 把命令行工具全拦死了？或者在 WSL2 里配了 `127.0.0.1:7890` 死活连不上宿主机的 Clash / v2rayN？

依赖云端大模型的 AI Agent Skill 在网络故障时往往首先失去连通性；而 `proxydoc` 编译为单一静态 Go 二进制文件，不依赖任何 AI 或外网服务：

| 能力对比 | `proxydoc` | 依赖云端大模型的 AI Skill | 手动 `env` / `scutil` / `git` |
| --- | --- | --- | --- |
| **100% 离线可用** | ✔ 单一静态 Go 二进制 | ✖ 依赖可达的云端大模型接口 | ✔ 手动排查 |
| **确定性根因定位** | ✔ 相同本地状态 = 相同结果 | ✖ 概率性推测 | ✖ 容易遗漏 |
| **执行方式** | ✔ 纯本地执行（无远程网络请求） | ✖ 多轮推理交互 | ✖ 耗时数分钟 |
| **脱敏分享（`--redact`）** | ✔ 内置账密/IP/Home 路径脱敏 | ✖ 需手动抹除 | ✖ 需手动抹除 |
| **Agent 友好（`--json`）** | ✔ 稳定 JSON + 结构化退出码 | N/A | ✖ 非结构化文本 |

---

## 诊断边界说明

- **本工具检查什么**：本地系统代理配置、本地 TUN 接口与路由表（含 WSL2 环境识别）、Shell 代理环境变量与 RC 静态溯源、Git 代理配置，以及**仅针对本机回环地址端口的 TCP 监听探测**（默认超时 `300ms`；Windows 排查未监听端口时可搭配 `--timeout 2s`）。
- **本工具不检查什么**：不探测远程上游代理服务器、不做公网域名解析测试、不做远程 HTTP/TLS 连通性测试；绝不修改任何用户配置文件。

---

## 快速开始

### Homebrew（macOS / Linux）
```bash
brew install mmmmiss/tap/proxydoc
```

### macOS / Linux（一键安装 + SHA256 校验）
```bash
curl -fsSL https://raw.githubusercontent.com/mmmmiss/proxydoc/main/scripts/install.sh | sh
```

### Windows PowerShell（一键安装 + SHA256 校验）
```powershell
irm https://raw.githubusercontent.com/mmmmiss/proxydoc/main/scripts/install.ps1 | iex
```

### 或通过 Go / GitHub Releases 安装
```bash
go install github.com/mmmmiss/proxydoc/cmd/proxydoc@latest
```
也可直接前往 [GitHub Releases](https://github.com/mmmmiss/proxydoc/releases) 下载 `darwin` / `linux` / `windows`（`amd64`/`arm64`）预编译静态包。

### 常用命令
```bash
proxydoc                  # 本地彩色终端诊断报告
proxydoc --redact         # 脱敏模式，安全贴到 V2EX / Linux.do / GitHub Issues
proxydoc --json           # 结构化 JSON + 退出码（0 健康 / 2 冲突 / 1 错误）
proxydoc --markdown       # Markdown 表格格式（默认自动脱敏，--raw 可保留本地信息）
proxydoc --strict         # 存在 WARN 时也返回退出码 2
proxydoc --timeout 2s     # 自定义回环端口探测超时时间
```

---

## 检测维度与规则

### 5 层只读探测
| 探测层 | macOS | Linux / WSL2 | Windows |
| --- | --- | --- | --- |
| **系统代理** | `scutil --proxy`（顶层键值，不被 `__SCOPED__` 覆盖） | GNOME `gsettings`（非 GNOME/无桌面优雅降级） | WinINET 注册表（`HKCU\...\Internet Settings`） |
| **TUN / 路由** | `ifconfig` + `netstat -rn -f inet`（过滤休眠 `utun` 与 Tailscale） | `ip -o addr show up` + `ip route show` + `/proc/version` WSL2 识别 | `route print -4`（按最低跃点数识别默认路由与 Wintun/Fake-IP） |
| **Shell 环境变量** | 区分大小写检查 + `~/.zshrc`/`~/.bashrc` 静态行号溯源 | 同左 | 当前进程环境变量 |
| **Git 配置** | `git config -z --show-origin --show-scope`（支持 `include`/`includeIf`/`worktree`/空值禁用） | 同左 | 同左 |
| **工具链配置** | `npm` / `pnpm`（`~/.npmrc`、`NPM_CONFIG_*`、pnpm `rc`）、Docker CLI（`~/.docker/config.json`）、`pip`（`pip.conf` / `pip.ini` / `PIP_PROXY`） | 同左 | 同左 |

### 7 条确定性规则
- **R001（CONFLICT / WARN）**：本地回环代理端口拒绝连接（`CONFLICT`）或探测超时（`WARN`）。
- **R002（CONFLICT / WARN）**：TUN 活跃且存在环境变量指向 `refused` 死端口时报 `CONFLICT`（仅建议卸载失效变量，不删正常代理）；若环境代理均正常则提示潜在双路径共存（`WARN`），不建议删除命令。
- **R003（CONFLICT / WARN）**：大小写环境变量值不一致（如 `http_proxy` 与 `HTTP_PROXY` 冲突），自动优先保留监听端口。
- **R004（CONFLICT / WARN）**：Git 有效代理配置指向死端口，或与系统代理/TUN 不一致（自动识别空值禁用覆盖及 `includeIf` `--file` 卸载命令）。
- **R005（WARN）**：独立检查 `NO_PROXY` 与 `no_proxy` 是否缺少 `localhost`、`127.0.0.1`（含 `127.0.0.0/8`）或 `::1` 绕过配置，保留各自独有条目；两者均未设置时同时给出 `NO_PROXY` 与 `no_proxy` 建议。
- **R006（CONFLICT）**：**WSL2 回环代理隔离** —— 在 WSL2 NAT 模式下，代理指向被拒绝的 `127.0.0.1`/`localhost` 时精准提示开启 `networkingMode=mirrored` 或指向宿主机网关 IP。
- **R007（CONFLICT / WARN）**：**工具链残留/静默代理覆盖** —— 检测 `npm`、`pnpm`、Docker CLI 与 `pip` 配置中的回环死端口（`CONFLICT`）以及与系统代理/TUN 不一致的覆盖项（`WARN`）。

---

## 可选 AI Agent Skill（`SKILL.md`）

当你的 AI Agent 在线或接入本地大模型时，可将 [`SKILL.md`](SKILL.md) 放入 Skill 目录，让 Claude Code、Cursor 或 Codex 优先执行 `proxydoc --json --redact` 获取确定性诊断结果。

---

## 扩展与贡献

新增工具链探测器（如 Docker、npm/pnpm、pip/uv、SSH、KDE Plasma）只需在 `internal/probe/` 下新增一个约 50 行的独立文件与 Fixture 测试。欢迎认领 [`good first issue`](https://github.com/mmmmiss/proxydoc/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) 并阅读 [CONTRIBUTING.md](CONTRIBUTING.md)！

## 许可证

[MIT](LICENSE) © 2026 Wenjian Mo
