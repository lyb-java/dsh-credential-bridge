# dsh-credential-bridge（凭证桥）

[![CI](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DeepSeek Harness plugin](https://img.shields.io/badge/DeepSeek%20Harness-plugin-2ea4ff)](https://github.com/lyb-java/dsh-credential-bridge)

**给 DeepSeek Harness（DSH）用的凭证工作台：AI 只可用，不可见。**

这是一个 DSH 原生插件 + 本地 Python broker。broker 在内存里解锁 KeePassXC `.kdbx`，只暴露“使用”能力：列条目元数据、代发 HTTP、用注入密码跑白名单命令、算 TOTP、读取/校验审计日志。模型永远拿不到密码；解锁、锁定、改策略、审批未知主机、自检都在 DSH 面板里由人完成。

![凭证桥工作台](docs/preview.svg)

> 状态：`0.3.3`，在 DSH 0.3.0-rc.2 / Node 22+ / Python 3.12+ / KeePassXC CLI 2.7 上验证。Windows 是主目标（DPAPI、锁屏/唤醒监测）；broker 在 macOS/Linux 也可手动解锁使用。详见[已知限制](#已知限制)。`0.2.1` 是安全加固版，`0.3.0` 是 DSH 原生集成版（locale 服务、Config schema、宿主图标与 token），`0.3.1` 修审批倒计时首帧，`0.3.2` 修底部硬编码 broker 端口并补齐市场截图，`0.3.3` 固定 Release 安装链接并把市场素材纳入打包门禁，见 [CHANGELOG.md](CHANGELOG.md)。

## 为什么

把密码文件直接给 agent，等于把所有密码给它。换成本地 broker 后，问题从“模型能不能读库”变成“模型能在策略内、留审计地**用**这个库做什么”。

- **密码只给用、不给看**：`cred_http` 由 broker 自己把密码放进认证头；`cred_exec` 把 `{secret}` 注入子进程 argv 或 stdin；broker 对返回内容里的密码（原文、URL 编码、hex、base64、JSON 转义、Basic 头）脱敏。没有任何工具会返回密码。
- **解锁只能人来做**：主密码只在 DSH 面板密码框输入，不经过对话、斜杠命令文本、工具参数或会话日志。解锁、锁定、记住/忘记主密码、审批决定都只在界面。
- **策略在 broker 强制执行**：目标主机白名单、未知主机审批（超时默认拒绝）、空闲自动锁定、锁屏/睡眠唤醒自动锁定、错误次数锁定。
- **可校验审计**：JSON Lines，带 `seq / prev / hash`；`audit verify` 能指出 `first_bad`。
- **开源仓库已剥离敏感物**：不含密码库、SSH 私钥、运行 token、`master.dpapi`、审计日志、个人 `config.json`。门禁见 [`scripts/secret-scan.mjs`](scripts/secret-scan.mjs)，威胁模型见 [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)（英文版 [THREAT_MODEL.md](THREAT_MODEL.md)）。

## DSH 面板功能

| 页签 | 能力 |
|---|---|
| **概览** | 运行中 / 已锁定 / 未运行三态；解锁框（“记住主密码”默认勾选）；一键启动 broker；条目数/运行时长/解锁方式/最近解锁时间/已解锁多久/记住时间；最近 5 条动态；策略摘要。 |
| **凭证** | 搜索条目列表（标题、用户名、URL、分组路径），“复制用户名”带“已复制”反馈，每条显示允许的 host、最近使用时间与次数。配置了 TOTP 的条目显示当前验证码 + 倒计时环（已解锁且页签可见时获取，前 24 条自动，其余点“显示验证码”）。 |
| **访问策略** | 可视化表单：主机白名单宽松/严格、未知主机审批开关、审批载体（DSH 审批卡 / 桌面小窗）、空闲自动锁定（默认 30 分钟，0=关闭）、锁屏自动锁定、睡眠唤醒自动锁定；条目级 `entry_hosts` 标签可增删。保存前二次确认，原子写回 `config.json`（保留 `.bak`）并热加载，不丢已解锁状态，不改凭证库路径。 |
| **审计日志** | 按动作、条目筛选；相对时间 + 绝对时间提示；“加载更多”（40 → 200）；校验哈希链并带时间。 |
| **授权与审批** | 待审批请求（倒计时环 + 允许一次 / 锁定前一直允许 / 拒绝）、“锁定前一直允许”的授权可一键撤销、已决历史（once / until_lock / deny / timeout）。全局审批卡在 DSH 任意页面出现：Esc=拒绝，焦点落在卡片而非允许按钮，最佳努力的提示音/桌面通知，超时或锁定自动拒绝。 |
| **自检** | 检查 broker 状态、脚本/配置/token/密码库路径、DPAPI 文件、启动用 Python、审计链；确认后“重启 broker”会重读配置并在有 DPAPI 时自动解锁。 |

侧栏钥匙图标带状态点：绿=已解锁、琥珀=已锁定、红=有待审批、灰=未运行。

### 给人用的斜杠命令

- `/cred-status`：报告锁定状态 / 条目数。
- `/cred-lock`：立即锁定。
- `/cred-unlock`：提示去侧栏面板解锁；**故意不接受在命令文本里输入主密码**（命令文本可能被界面回显/记录）。

## 暴露给模型的 6 个工具

全部只能“使用”凭证；不会返回密码、私钥或 TOTP 种子。

| 工具 | 作用 |
|---|---|
| `cred_status` | 锁定状态、条目数、是否用 DPAPI 记住了主密码、策略摘要。 |
| `cred_list` | 搜索/列出条目，只返回 `路径 / 用户名 / URL` 等元数据。 |
| `cred_http` | **首选 HTTP(S) 方式**：broker 自己发请求，密码进认证头或 headers/body 的 `{secret}`/`{username}` 占位符，响应脱敏。默认不跟随重定向；`follow_redirects=true` 时只允许同主机、非降级的重定向。 |
| `cred_exec` | 白名单命令（`curl/ssh/mysql/psql/sqlcmd`）：`argv[0]` 必须是裸命令名（不能带路径，由 broker 解析可信可执行文件）；argv 的 `{secret}` 或 `stdin_secret=true`；输出脱敏。curl 目标（含无协议 URL）严格解析；代理/重定向/改目标选项、ssh 跳板选项被拒；mysql/psql 默认主机与 DSN 主机也走策略；策略开启但无法确定目标时 fail-closed。 |
| `cred_totp` | 当前 6–8 位 TOTP 码与剩余秒数，不返回种子。注意验证码会进入模型上下文（短时有效，仅在明确调用该工具时）。 |
| `cred_audit` | 查看审计尾部或校验哈希链。 |

解锁、锁定、记住/忘记主密码、审批决定**不是工具**，AI 不能给自己授权。

## 环境要求

- DeepSeek Harness，支持 bundle（`>=0.3.0-rc.2 <0.4.0`）。
- Node.js 22+（构建插件，pnpm 11）。
- Python 3.10+（broker 仅用标准库；3.12+ 实测）。
- KeePassXC CLI 2.7+ 在 `PATH` 上，或在 `config.json:keepassxc_cli` 填绝对路径。
- Windows 才能用 DPAPI 快速解锁与锁屏/唤醒检测；其他平台手动解锁、无 DPAPI/Windows 监测。
- peer 依赖 `@deepseek-ai/dsh-tools`、`@deepseek-ai/schemastery` 与 `react` 由 DSH 运行时解析。

## 快速开始

### 从 Release 安装（推荐，无需构建）

1. 在 DeepSeek Harness 打开 **插件 → 添加插件**。
2. 粘贴 Release 压缩包地址 `https://github.com/lyb-java/dsh-credential-bridge/releases/download/v0.3.3/dsh-credential-bridge-0.3.3.tgz`；开发时可改填本地克隆目录。
3. 启用 **凭证桥**（`dsh-credential-bridge`）。bundle 页会显示详情插图和来源位置。
4. 在已安装包目录（或你的克隆目录）里从 `broker/config.example.json` 复制出 `broker/config.json`，填好 `database` 与 `keepassxc_cli`，然后在面板里启动 broker。
5. 点左侧栏 **凭证桥** 打开并解锁。

Host 的 `Config` schema 声明了 6 个可选的 volatile 行字段：`brokerDir`、`brokerConfig`、`stateDir`、`python`、`port`、`database`。可在 profile 的 `cordis.patch.yml` 该行 `config:` 或配置编辑器里设置；默认值与环境变量回退见下。

### 从本地克隆安装（开发）

### 1. 克隆与构建

```bash
git clone https://github.com/lyb-java/dsh-credential-bridge.git
cd dsh-credential-bridge
pnpm install
pnpm build          # 生成 lib/index.js + lib/client.js
```

### 2. 配置 broker

`broker/config.json` 已被 **gitignore**，仓库不提供。先从安全示例复制：

```bash
cp broker/config.example.json broker/config.json    # PowerShell: Copy-Item
```

至少修改：

```jsonc
{
  "database": "~/.kp-bridge/vault.kdbx",     // 你自己的 KeePassXC 库；支持 ~ 与环境变量
  "keepassxc_cli": "keepassxc-cli",          // 或绝对路径，如 C:/Program Files/KeePassXC/keepassxc-cli.exe
  "index_file": "~/.kp-bridge/index.md",
  "port": 18765,
  "host": "127.0.0.1"
}
```

示例默认开启严格主机白名单、DSH 内未知主机审批、30 分钟空闲锁、锁屏/唤醒自动锁。条目 URL 补齐后可在面板按需调整。

运行状态默认放 `%LOCALAPPDATA%/kp-broker`（含 `token`、`master.dpapi`、`audit.log`、`broker.log`），可用 `KP_STATE_DIR` 覆盖；这些都不入库。`config.json` 中的相对路径默认相对配置文件所在目录，`"paths_root": ".."` 或 `KP_WORKSPACE_ROOT` 可改基目录；`keepassxc_cli` 可写裸命令名走 `PATH`。

### 3. 启动 broker

```bash
python broker/kp-broker.py --config broker/config.json
# 或直接点 DSH 面板的「启动 broker」，由插件后台拉起
```

首次启动会要 KeePassXC 主密码。日常建议在 DSH 面板解锁并勾选「记住主密码」（Windows 下 DPAPI，绑定当前用户与这份库路径）。也可用命令行：

```bash
python broker/kp.py status
python broker/kp.py unlock --remember
python broker/kp.py lock
python broker/kp.py forget
python broker/kp.py search github
python broker/kp.py http "<条目>" https://api.example.com/me --auth bearer
python broker/kp.py totp "<条目>"
python broker/kp.py audit verify
```

### 4. 安装 DSH 插件（从本地克隆目录）

在 DeepSeek Harness 的 **插件** 管理器里选择安装本地 bundle，指向克隆目录；启用 `dsh-credential-bridge`，然后点左侧栏 **凭证桥 / Credential bridge**。

本机开发用 linked profile 的配置为 `"dsh-credential-bridge": "link:<克隆目录>"`，bundle 名就是 `dsh-credential-bridge`；插件行 id 为 `dsh-credential-bridge`。默认值：

- broker 目录：`<包根>/broker`
- 配置：`<brokerDir>/config.json`
- 状态目录：`%LOCALAPPDATA%/kp-broker`（或 `KP_STATE_DIR`）
- Python：自动探测（`config.python` → `KP_PYTHON` → `where`/`py -0p`/PATH，跳过 Microsoft Store stub）；探测失败请显式指定。
- 端口：`broker/config.json` 的 `port`

插件行 `config` 可覆盖 `brokerDir`、`brokerConfig`、`stateDir`、`python`、`port`、`database`（作为 `--database` 传入）。环境变量回退：`KP_BROKER_DIR`、`KP_BROKER_CONFIG`、`KP_STATE_DIR`、`KP_PYTHON`、`KP_PORT`。

改 **Host** 代码（`src/*.ts`、`lib/index.js`）后重载插件；改 **Client** 代码（`src/client/*`、`lib/client.js`）后刷新/重开 DSH 页面。

## Broker HTTP API（仅本机回环）

所有接口都要求状态目录里的 `Authorization: Bearer <token>`，拒绝带浏览器 `Origin` 的请求，默认只绑回环。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 版本、锁定状态、条目数、记住/解锁时间、空闲锁设置。 |
| GET | `/list`、`/search?q=` | 仅元数据（`path/title/username/url/has_totp/allowed_hosts/last_used/use_count`），不含备注、密码、TOTP 种子。 |
| GET | `/totp?entry=` | 当前 TOTP 码与剩余秒数，写审计。 |
| POST | `/http` | 认证 none/bearer/basic；headers/body 占位符；主机策略；响应脱敏。 |
| POST | `/exec` | 白名单命令 + `{secret}` 或 stdin；`argv[0]` 只是命令键，由 broker 解析可信可执行文件；严格目标解析 + 主机策略 fail-closed；stdout/stderr 脱敏。 |
| POST | `/unlock`、`/lock`、`/forget` | 锁定状态与 DPAPI 记住副本。 |
| GET | `/policy` | 实时策略/安全快照 + 锁定前授权。 |
| POST | `/policy` | 只接收白名单策略/安全字段；校验、备份、原子写入、热重载，绝不改库路径。 |
| GET | `/approvals` | 待审批队列、已决历史（最近 30）、锁定前授权。 |
| POST | `/approvals/decide` | `once / until_lock / deny`。 |
| POST | `/grants/revoke` | 撤销锁定前授权。 |
| GET | `/audit?tail=&action=&entry=` | 筛选后的审计尾部（最多 1000）。 |
| POST | `/audit/verify` | 重算整条哈希链。 |
| POST | `/index` | 重建只含元数据的 Markdown 索引。 |
| POST | `/mkdir`、`/add`、`/edit`、`/attach` | 可选写入（受 `write.enabled` 控制），未暴露为 DSH 工具。 |
| POST | `/ssh-load`、`/ssh-clear`，GET `/ssh-list` | 载入/清空/列出 OpenSSH agent 密钥；私钥只落临时文件后覆写删除。未暴露为 DSH 工具。 |
| POST | `/shutdown` | 优雅退出（面板重启用）。 |

## 配置参考

`config.example.json` 有完整字段。关键段：

- `database`、`keepassxc_cli`、`index_file`、`host`、`port`：路径与回环地址。
- `exec`：命令白名单、禁用参数/子串、超时；`-v`、`--trace`、`--libcurl`、`-K`、`-E`、`ProxyCommand` 等默认被拒。与配置无关，curl 的代理/重定向/改写目标选项（`-x/--proxy`、`-L/--location*`、`--connect-to`、`--resolve`、unix-socket 系列等）与 ssh `-J/--jump` 永远被拒，`argv[0]` 带路径一律拒绝。
- `security`：`idle_lock_minutes`（默认 30；0=关闭）、`auto_unlock`、`require_hello`（Windows Hello 可选，取决于设备/PIN）、`lock_on_lock_screen`、`lock_on_resume`、解锁失败次数/锁定秒数。
- `policy`：`host_enforcement`（`off`/`enforce`）、`approve_unknown_hosts`、`approval_mode`（`dsh`/`tk`）、`approval_timeout_sec`（5–600）、`entry_hosts`（`{ "条目路径或标题": ["api.example.com"] }`）、`default_allow_hosts`。
- `http`：超时与最大响应字节。
- `ssh`：`ssh-add`/`ssh` 路径与 agent 有效期。
- `paths_root`（可选）：相对路径基目录。

每次保存策略会覆盖 `config.json.bak`；它可能含私有路径，同样已 gitignore。

## 开发与测试

```bash
pnpm typecheck          # tsc --noEmit
pnpm build              # esbuild：lib/index.js + lib/client.js
pnpm test:host          # Host 路由契约测试 + 工具 smoke
pnpm secret-scan        # 命中密码库/私钥/token/私钥块/个人路径即失败
pnpm test:broker        # Windows 集成测试；keepassxc-cli 不在 PATH 时设 KP_KEEPASSXC_CLI
```

`pnpm test` 跑 host 测试、工具 smoke 和 secret scan。broker 测试（`tests/test_kp_v2.py`）在临时目录用 `keepassxc-cli` 造临时库、临时状态目录、本地回显服务，**不碰真实库、不碰生产端口 18765**。覆盖：列表/脱敏、主机策略、HTTP 能力、TOTP 错误、CLI、审计篡改定位、审批/授权/历史、空闲与会话锁、策略保存/热加载、锁定/解锁、DPAPI 记住/自动解锁/忘记、失败锁定、导出 XML 元数据解析。

CI 在 Ubuntu 跑插件/类型/测试/secret scan；Windows 安装 KeePassXC 后跑 broker 集成测试。

## 已知限制

- **Windows 专属增强**：DPAPI 记住/自动解锁与锁屏/唤醒监测仅 Windows（其他平台手动解锁）。锁屏探测是尽力而为；睡眠判断用 wall clock 与 monotonic 的差值。请在目标机器实测。
- **不是通用密码库管理界面**：DSH 面板不编辑条目；broker 的写入/SSH 端点保留给兼容用途，不作为模型工具暴露。
- **不含浏览器自动填充/网页自动登录**：`cred_http` 解决 API 鉴权；带短信/扫码/验证码的网页登录仍需人。这是有意留作下一项目。
- **脱敏是策略边界，不是数学证明**：broker 只放行白名单命令/目标并脱敏返回；若 agent 能运行任意代码并读取 broker 的 token 文件，已超出威胁模型。详见 [THREAT_MODEL.md](THREAT_MODEL.md)。
- **审批靠轮询**（审批卡：空闲 4s、有待审批时 1s；审批页签打开时 2s；页面隐藏时暂停），没有 SSE；没有打开 DSH 页面时未知主机审批会在超时后自动拒绝。
- **`cred_totp` 的验证码会进入模型上下文**（短时有效）；面板里的验证码只显示给本机用户。
- **审计哈希链是防篡改可检测，不是外部公证**：同时能改日志与 broker 代码的人可以重写整条链；verify 能发现未重算链的改动/截断。
- **同用户进程隔离不在范围**：DPAPI 与 token 文件挡其他 Windows 用户/离线拷盘；同用户进程可读 token 文件与内存、可调试。强隔离需另开系统账户或虚拟机。详见 [SECURITY.md](SECURITY.md)。

## 安全

请读 [SECURITY.md](SECURITY.md) 与 [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)。不要带真实凭据、密码库路径、含密钥截图或审计日志去开公开 issue；漏洞请走 GitHub 私密漏洞报告。

## License

MIT — 见 [LICENSE](LICENSE)。
