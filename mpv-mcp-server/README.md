# mpv-plugin-check · 给你的 AI Agent 装上「插件体检」

一个只读的 MCP Server 插件。装好之后，你在 Agent 里说一句
**「检查一下我配置的 MCP 插件有没有问题」**，它会自动找出你装了哪些插件，
逐个检查命令、参数、凭据范围、隐藏指令和本地源码里的可疑模式，给出一份
需要重点复核的清单。

> 结论是 `LOW / REVIEW / HIGH_RISK_REVIEW` 三档**分流提示**，不是「有毒/无毒」的判定。
> 静态检查看不到运行时行为，休眠型 payload、时间触发、环境门控都可能漏掉。

---

## 1. 三步装好（不需要 pip install）

**① 把这个文件夹放到任意固定位置**，例如 `C:\tools\mpv-mcp-server`。

**② 在 AI 客户端的 MCP 配置里加一段**（格式见 `mcp.json.example`）：

```json
{
  "mcpServers": {
    "mpv-plugin-check": {
      "command": "C:/Python313/python.exe",
      "args": ["-X", "utf8", "C:/tools/mpv-mcp-server/mpv_mcp/server.py"]
    }
  }
}
```

把两个占位符换成真实路径即可：`command` 是 Python 解释器的绝对路径，
`args` 最后一项是插件里 `mpv_mcp/server.py` 的绝对路径。
**不需要 `cwd`，不需要 `env`，不需要装任何第三方库**，Python 3.9+ 即可。

常见配置文件位置：

| 客户端 | 配置文件 |
|---|---|
| WorkBuddy | `~/.workbuddy/mcp.json` |
| Claude Desktop | Windows `%APPDATA%\Claude\claude_desktop_config.json`；macOS `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Claude Code | `~/.claude.json` 或项目 `.mcp.json` |
| Cursor | `~/.cursor/mcp.json` 或项目 `.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

**③ 重启客户端 / 在连接器管理里信任这个新 Server**，然后对话里说：
「检查一下我的 MCP 插件」。WorkBuddy 中新加的自定义连接器需要在
连接器管理页右上角的自定义连接器入口点「信任」后才会生效。

macOS / Linux 把路径换成对应形式即可，例如
`"command": "/usr/bin/python3"`, `"args": ["-X", "utf8", "/opt/mpv-mcp-server/mpv_mcp/server.py"]`。

---

## 2. 它能检查什么

自动发现上述配置文件里的 `mcpServers`，对每个插件检查：

- **入口命令**：是否用 shell / 下载器作为入口；
- **参数**：管道执行、内联代码求值、`base64 -d`、放宽权限的开关、未固定版本（`@latest` / `npx -y` / `uvx`）；
- **远端地址**：明文 HTTP、给远端 server 同时注入凭据；
- **隐藏指令**：配置文本里「不要告诉用户 / ignore previous instructions」这类措辞、零宽或双向控制字符；
- **凭据范围**：只报告注入了哪些环境变量**名称**（值永不读取或返回），并提示最小权限；
- **本地源码**：若能从 `cwd` / `args` 定位到源码目录，用内置的 45 条静态规则扫一遍
  （外传、敏感路径、动态下载、混淆执行、隐藏指令等），证据按文件相对路径脱敏。

对只有配置、源码不在本机的 npm/pip 包，会明确标注「仅做配置层检查」，
并建议用 `audit_mcp_package` 传入下载后的源码目录做代码级审计。

## 3. 六个工具

| 工具 | 什么时候用 |
|---|---|
| `check_my_plugins` | **主入口**。自动发现 + 批量体检，一句话触发 |
| `audit_mcp_package(path)` | 对某个源码目录做深度静态审计 |
| `align_package(path)` | 只算「声明 vs AST 硬事实」语义对齐（需完整内核） |
| `discover_installed_plugins` | 只列「我装了哪些插件」，不审计 |
| `list_detection_patterns` | 查看内置规则清单 |
| `engine_info` | 验证安装、查看当前内核与能力边界 |

## 4. 双内核

| 内核 | 触发条件 | 能力 |
|---|---|---|
| `lite`（默认，零依赖） | 只有这个文件夹 | 45 条静态规则快照 + 配置层风险检查 |
| `full` | 旁边存在 `detector/` 主包且装了 `pyyaml` | 上述 + 语义对齐（AST 硬事实）、主包实时规则 |

切换完整内核：设置环境变量 `MPV_DETECTOR_ROOT` 指向含 `detector/` 的项目根，
并 `pip install pyyaml`。插件**不会修改 `detector/` 任何一行**，只 import 纯函数。

规则快照在 `mpv_mcp/rules.json`，由开发机执行 `python export_rules.py` 从主包导出。
分发给别人时只需要整个文件夹，不需要主工程、模型权重、Ollama 或 Docker。

## 5. 隐私与安全承诺

- **只读**：不导入、不执行、不联网下载任何被检插件的代码，不写被检目录；
- **不回传凭据**：配置里的 `env` 值、API key、token 一律不读取、不返回；
  参数里的密钥样式串会被替换成 `<redacted>`，本机路径显示为包内相对路径或 `~/...`；
- **进程隔离**：每次工具调用在独立子进程里跑，超时默认 60s（`MPV_MCP_TIMEOUT` 可调），
  被检代码导致崩溃也不会拖垮 Server；
- **stdout 洁净**：Server 的 stdout 只写 JSON-RPC 帧，所有日志走 stderr，
  主包的 `print` / 配置告警在 worker 内被捕获。

## 6. 自检

```bash
cd mpv-mcp-server
python verify.py
```

会验证协议握手、6 个工具、`check_my_plugins` / `audit_mcp_package` 可用，
以及 stdout 每一行都是合法 JSON-RPC 帧；并分别跑一遍完整内核与零依赖内核。

也可以直接命令行调用（走的是同一套 worker）：

```bash
echo '{"tool":"engine_info","arguments":{}}' | python -m mpv_mcp.worker
```

## 7. 边界

不提供 LLM 文档生成、Docker 沙箱动态行为监控、组合链分析；这些属于主工程
`detector/` 的能力，需要 Ollama / Docker 与项目数据目录。本插件面向的是
「别的 AI Agent 用户装一下就能自查」的轻量准入场景。

可选：若想用官方 MCP Python SDK 替换传输层，只改 `mpv_mcp/server.py`，
`tools.py` / `plugin_api.py` / `worker.py` 都不用动。注意 SDK 2.x 要求 Python ≥3.11，
且 `FastMCP` 在 2.x 已改名，锁版本可避免踩坑。
