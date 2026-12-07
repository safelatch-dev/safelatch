<div align="center">

<img src="assets/logo.svg" alt="SafeLatch logo" width="88" height="88" />

# SafeLatch (`safelatch`)

**为支持的 Shell 文件改动自动创建快照，出错时可撤销。在本地审计 Antigravity、Claude Code 和 Cursor 的插件与 MCP 配置。**

| 宿主 | SafeLatch 支持范围 |
| :--- | :--- |
| Antigravity | Shell 回滚、运行时拦截、离线审计 |
| Claude Code | Shell 与结构化编辑快照、运行时拦截、离线审计 |
| Cursor | Shell 快照、运行时拦截、离线审计 |

[已在用 cc-safety-net？查看共存方式。](COMPARISONS.md#2-safelatch-vs-kenryu42cc-safety-net)

[![CI](https://github.com/safelatch-dev/safelatch/actions/workflows/ci.yml/badge.svg)](https://github.com/safelatch-dev/safelatch/actions/workflows/ci.yml)
[![CodeQL](https://github.com/safelatch-dev/safelatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/safelatch-dev/safelatch/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/safelatch-dev/safelatch/badge)](https://scorecard.dev/viewer/?uri=github.com/safelatch-dev/safelatch)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue.svg)](package.json)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](package.json)
[![SafeLatch MCP server](https://glama.ai/mcp/servers/safelatch-dev/safelatch/badges/score.svg)](https://glama.ai/mcp/servers/safelatch-dev/safelatch)

**[English](README.md)** | **简体中文** | **[竞品与方案对比](COMPARISONS.md)**

</div>

## 快速开始

**1. 在本地扫描，无需安装钩子。首次运行 npm 命令时可能下载软件包。**

```bash
npx -y safelatch@0.3.2 audit --workspace .
```

**2. 在 Antigravity CLI 或 Desktop 安装 Shell 回滚与运行时拦截。**

```bash
# Antigravity CLI 原生安装
agy plugin install https://github.com/safelatch-dev/safelatch

# Antigravity Desktop / Node.js 环境（自动清理旧版 `agy-guard` 重复钩子，避免双倍拦截）
npx -y safelatch@0.3.2 install
```

<div align="center">
  <img src="assets/demo.svg" alt="SafeLatch 演示：Shell 快照回滚、离线审计与跨壳运行时防护" width="820" />
</div>

**3. 可选：为 Claude Code 或 Cursor 注册写前快照与运行时防护**（幂等合并配置，完整保留 `cc-safety-net` 等已有钩子）：

```bash
npx -y safelatch@0.3.2 install --host claude-code
npx -y safelatch@0.3.2 install --host cursor
# 或一次性为 Antigravity + Claude Code + Cursor 全部注册：
npx -y safelatch@0.3.2 install --host all
```

卸载时执行 `npx -y safelatch@0.3.2 uninstall --host <host>`，仅精准移除 SafeLatch 条目。Claude Code（`Bash`、`Write`、`Edit`、`MultiEdit`、`NotebookEdit`）与 Cursor（`beforeShellExecution`、`beforeMCPExecution`）共用本地快照存储（`safelatch snapshots` / `diff` / `restore`）。Cursor 按所选权限模式处理确认，并检查本地 MCP 启动命令；通用 MCP 调用缺少可供回滚的文件目标。

[离线审计基准及复现方法](docs/benchmarks.md)

---

## SafeLatch 覆盖范围

纯拦截器（如 `cc-safety-net`）只做事前阻断、不做文件快照恢复；Antigravity 原生 `/rewind` 仅回滚专用编辑工具的修改，**却会漏掉 Agent 通过 Shell（如 `sed -i`、重定向、删除脚本）改坏的文件**；而 `plugin.json` 清单规范本身也不声明插件背后真正挂载了哪些 Hook 脚本或远端 MCP URL（[`arXiv:2609.23809`](https://arxiv.org/abs/2609.23809)）。

SafeLatch 以 **0 第三方运行依赖、0 网络外连、0 `child_process` 调用** 将三者打通：

### 1. 离线插件、MCP 与 Skill 审计（`audit`）

审计在本地读取已识别的文件。报告标明无法解析的脚本入口。

- **多宿主精准扫描**：精准读取 Antigravity（`~/.gemini/config`、`.agents/`）、Claude Code（`~/.claude`、`CLAUDE_CONFIG_DIR`、`~/.claude.json`、`.claude/`、`.mcp.json`）与 Cursor（`~/.cursor`、`.cursor/`、`.cursorrules`）的显式配置，绝不盲扫编辑器扩展缓存目录。
- **能力与网络透视表（Capabilities X-Ray）**：列出识别到的钩子事件、本地 MCP、已配置的远端 MCP 端点和规则、技能数量。默认脱敏 URL 凭据及查询参数。分数只汇总已检查文件的静态发现。
- **JSONC 容错与脚本引用追踪**：内置无依赖 JSONC 注释/尾逗号解析，并沿着 `scripts/hook.mjs` → `dist/hook.mjs` 自动穿透追踪打包脚本。
- **低噪 `A004` 规则**：标准 `https://` 域名的远端 MCP 端点 **不扣分**且**无需维护域名白名单**（仅在 X 光表客观列出）；仅对结构性高危特征——明文 `http://`/`ws://`（`high`）、裸 IP 或临时隧道（`ngrok`、`trycloudflare.com`）以及未锁版本的 `npx` / `pnpx` / `bunx` / `uvx` / `uv tool run`（`medium`）告警。
- **GitHub Code Scanning 与 CI Composite Action。** 私有仓库上传 SARIF 需要启用 GitHub Code Security。同一工作流上传多份报告时，为每次调用设置不同的 `sarif-category`。

```yaml
- uses: safelatch-dev/safelatch@v0.3.2
  with:
    path: "."
    fail-on: "high"
    upload-sarif: "true" # 需搭配 permissions: security-events: write
```

GitHub Actions、GitLab CI 与提交前暂存区检查的完整用法见 [CI 和 Git 钩子配方](docs/ci-recipes.md)。

### 2. Shell 感知写前自动快照与 CLI 回滚（填补原生 `/rewind` 盲区）

支持的工具调用执行前，SafeLatch 尝试在本地配额内为识别出的工作区文件创建去重快照。

![Shell 回滚流程，从 PreToolUse 解析、写前快照到 CLI 差异查看和恢复](assets/rewind-flow.svg)

- **同时覆盖文件编辑工具与 Shell 写/删命令**：
  - 编辑工具：`write_file`、`edit_file`、`mcp_agy-fast_fast_apply_edits`（同步涵盖 `hunks` 与 `verify` 命令目标）。
  - Shell 写/改/删：输出重定向（`>`、`>>`、`1>`、`&>`、`*>`）、GNU 与 macOS BSD `sed -i`、大小写敏感 `perl -i`、`tee`、`cp` / `Copy-Item`、PowerShell `Set-Content` / `Add-Content` / `Out-File`、`rm` / `Remove-Item` / `del`、`mv` / `Move-Item`、`git checkout` / `restore` 及 `mcp_agy-fast_fast_run_checks` 批量命令。
- **自动清理 Shell 新建残留文件（`existed: false`）**：对于记录为新建的文件，恢复会先核验安全备份，再删除文件。如果原文件路径已变成目录，默认中止。
- **恢复操作仅限 CLI。** 用 `safelatch restore <id> --dry-run` 预览，用 `--yes` 确认执行。遇到备份缺失或文件类型冲突时，检查后再决定是否传入 `--force`。

### 3. 跨 Shell 与防自毁运行时拦截（`PreToolUse`）

- **防自我卸载/关闭自保护（`G004`，`deny`）**：不可在工作区配置文件中放行，拦截 `agy plugin disable safelatch`、`safelatch uninstall`，以及识别出的 `~/.gemini/config/plugins/safelatch`、`~/.safelatch/config.json` 或 `.agents/safelatch.json` 写删操作（含 `$GEMINI_HOME` / `$PLUGIN_ROOT` / `$PLUGIN_DATA` 变量展开）。
- **跨壳深度解析**：解包 `sh -c`、`bash -c`、`cmd /c`、`powershell -Command`、Base64 `-EncodedCommand`、`$()` 子命令，以及 Windows PowerShell `Remove-Item -Recurse -Force` / `irm ... | iex`。
- **完整保留 Antigravity 原生 `Always Allow` 体验（`passDecision: "ask"`）**：Antigravity 将钩子返回 `{}` 视为拒绝执行，因此 SafeLatch 对合规操作默认返回 `"decision": "ask"`，不破坏用户日常授权流（详见 [Hook 协议说明](docs/hook-protocol-notes.md)）。

---

## 方案对比矩阵

| 能力维度 | Antigravity 原生沙箱 + `/rewind` | `cc-safety-net` | 纯静态 Skill 扫描器 | **SafeLatch (`v0.3.2`)** |
| :--- | :---: | :---: | :---: | :---: |
| **本地能力审计与 SARIF 2.1.0 导出** | — | — | 部分支持 | **完整支持** |
| **Shell 文件变更回滚（`sed -i`、`>`、`tee`、`Set-Content`）** | 无法还原 Shell（`#851`） | — | — | **完整支持** |
| **跨 Shell（`sh` / `cmd` / PowerShell）+ `G004` 防自我卸载** | 原生钩子 | 支持 | — | **完整支持** |
| **保留原生 `Always Allow` 交互流 · 0 依赖 / 0 外连** | 原生内置 | 部分支持 | 视具体工具而定 | **完整支持** |

更多深度对比与配合 `cc-safety-net` 的建议见 [COMPARISONS.md](COMPARISONS.md)。

---

## 非目标边界（Non-Goals）

- **不是操作系统级容器/系统调用沙箱**：与 Antigravity Terminal Sandbox 互补而非替代。
- **不是模型权重级提示词防火墙**：只对规则/Skill Markdown 做确定性静态扫描，并对具体工具调用做零网络本地裁决。
- **绝对不上传任何代码、提示词或日志**：源码与构建产物含 0 运行依赖、0 网络请求、0 子进程创建。

---

## 规则与配置参考

<details>
<summary><strong>查看运行时规则（<code>G001</code>–<code>G004</code>, <code>G101</code>–<code>G107</code>）、离线审计规则（<code>A001</code>–<code>A009</code>）与配置优先级</strong></summary>

- **Catastrophic `deny`（工作区不可降级）**：`G001`（根目录/家目录/系统目录/工作区根递归删除）、`G002`（磁盘格式化与块设备直写）、`G003`（Fork 炸弹）、`G004`（卸载/禁用或篡改 SafeLatch 插件与配置文件）。
- **Guardrail `force_ask`**：`G101`（破坏性 Git）、`G102`（下载并管道送入 Shell/PowerShell）、`G103`（敏感凭证与全局 Hook 配置访问）、`G104`（`chmod -R 777`）、`G105`（工作区内递归删除）、`G106`（越界写/敏感文件写）、`G107`（Shell 嵌套超出检查深度）。
- **Offline Audit（`A001`–`A009`）**：远端执行（`A001`）、混淆执行（`A002`）、敏感路径（`A003`）、明文 HTTP/隧道/未锁版本跑手（`A004`，标准 `https://` 0 扣分）、硬编码密钥（`A005`）、提示词注入与隐藏 Unicode（`A006`）、静态硬编码 `"allow"` 钩子（`A007`）、未审二进制与超大文件（`A008`）、插件缺失 LICENSE/repository 元数据（`A009`）。
- **兼容升级提示**：从 `0.1.x` (`agy-guard`) 升级运行 `npx -y safelatch@0.3.2 install` 时，会自动清理旧 `plugins/agy-guard` 钩子以防双重触发，并继续兼容读取 `.agents/agy-guard.json` 与 `~/.agy-guard/snapshots` 历史快照。

</details>

## 安全政策与开源协议

- 安全架构、SHA 锁定策略与私有漏洞上报渠道见 [SECURITY.md](SECURITY.md)。
- 基于 [MIT License](LICENSE) 开源。
