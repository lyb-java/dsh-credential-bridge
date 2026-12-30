# dsh-credential-bridge（凭证桥）

[![CI](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DeepSeek Harness plugin](https://img.shields.io/badge/DeepSeek%20Harness-plugin-2ea4ff)](https://github.com/lyb-java/dsh-credential-bridge)

**给 DeepSeek Harness（DSH）用的凭证工作台：AI 只可用，不可见。**

一个 DSH 原生插件 + **内置 Node/TypeScript broker**。broker 在内存里解锁 KeePassXC `.kdbx`，只暴露“使用”能力：列条目元数据、代发 HTTP、用注入密码跑白名单命令、算 TOTP、读取/校验审计日志。模型永远拿不到密码；解锁、锁定、改策略、改凭证库文件、审批未知主机、自检都在 DSH 面板里由人完成。**不依赖 Python**，只需要 `keepassxc-cli`。

![凭证桥工作台](docs/preview.svg)

> 状态：`0.8.1`，在 DSH 0.3.0-rc.2 / 0.4.0-rc.1 / Node 22+ / KeePassXC CLI 2.7 上验证。0.8.1 修复「本次 DSH 会话保持解锁」模式下锁屏监听仍会绕过模式自动锁定的问题。0.8.0 适配 DSH 0.4：Web 认证子服务键改用 `connection:authentication`（保留 0.3 的点号键回退），`engines.dsh` 放宽到 `<0.5.0-0`，并使用 0.4 的 `defineTool` / `tools.register` / `commands.register` / Client 模块装载契约复核了工具、命令、面板与审批路由。Windows 是主目标（DPAPI、锁屏/唤醒监测）；Node broker 在 macOS/Linux 也可手动解锁使用。详见[已知限制](#已知限制)。0.7.2 单独显示锁屏与睡眠唤醒两条自动锁定触发条件，避免把「空闲锁关闭」误认为所有自动锁定都已关闭。0.7.1 修复 Windows 超时路径：中止凭证命令不再把 broker 事件循环阻塞约 2.5 秒。0.7.0 把 broker 生命周期改为**随 DSH 宿主进程启停**（崩溃自清、插件热重载接管、移除旧版登录自启），并新增「**本次 DSH 会话保持解锁**」模式：解锁后空闲、锁屏、睡眠都不锁，直到手动锁定、切换凭证库或 DSH 退出/重启；该模式不使用、不保存 DPAPI 记住的主密码。0.6.0 加固给可信本机工具（jdbc-mcp-guard）的 `POST /secret` 密码释放（按条目显式白名单、审计 fail-closed）；六个模型工具仍不返回密码。更早变更见 [CHANGELOG.md](CHANGELOG.md)。

## 为什么

把密码文件直接给 agent，等于把所有密码给它。换成本地 broker 后，问题从“模型能不能读库”变成“模型能在策略内、留审计地**用**这个库做什么”。

- **密码只给用、不给看**：`cred_http` 由 broker 自己把密码放进认证头；`cred_exec` 把 `{secret}` 注入子进程 argv 或 stdin；broker 对返回内容里的密码（原文、URL 编码、hex、base64、JSON 转义、Basic 头）脱敏。没有任何工具会返回密码。
- **解锁只能人来做**：AI 工具、斜杠命令与会话文本都不接受主密码；解锁只在本机人工操作的 DSH 面板密码框或终端 `kp unlock` 中发生，不进入对话或工具参数。锁定、记住/忘记主密码、审批决定与换库不是 AI 工具，AI 不能给自己授权。
- **策略在 broker 强制执行**：目标主机白名单、未知主机审批（超时默认拒绝）、标准模式下的空闲/锁屏/睡眠唤醒自动锁定、错误次数锁定；可显式选择「本次 DSH 会话保持解锁」模式（仅 DSH 运行期间有效，不保存主密码）。
- **可校验审计**：JSON Lines，带 `seq / prev / hash`；`audit verify` 能指出 `first_bad`，并兼容校验 0.3.x 产生的 Python 哈希链（保留 `30.0` 等数字原始拼写）。
- **开源仓库已剥离敏感物**：不含密码库、SSH 私钥、运行 token、`master.dpapi`、审计日志、个人 `config.json`。门禁见 [`scripts/secret-scan.mjs`](scripts/secret-scan.mjs)，威胁模型见 [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)（英文版 [THREAT_MODEL.md](THREAT_MODEL.md)）。

## DSH 面板功能

| 页签 | 能力 |
|---|---|
| **概览** | 运行中 / 已锁定 / 未运行三态；解锁框（标准模式下“记住主密码”默认勾选；会话保持模式隐藏并强制不记住）；broker 由插件随 DSH 自动拉起；条目数/运行时长/解锁方式/最近解锁时间/记住时间；**凭证库文件**卡片（显示当前 `.kdbx` 路径与是否存在，可点「更改路径」输入新路径并保存切换）；最近 5 条动态；策略摘要。会话保持模式解锁后有常驻黄色提示；切换凭证库会立即锁定、清空长期授权与旧库的 DPAPI 绑定，需要用新库主密码解锁；broker 未运行时保存会在下次启动生效。 |
| **凭证** | 搜索条目列表（标题、用户名、URL、分组路径），“复制用户名”带“已复制”反馈，每条显示允许的 host、最近使用时间与次数。配置了 TOTP 的条目显示当前验证码 + 倒计时环。 |
| **访问策略** | 可视化表单：**解锁有效期/锁定模式**（默认「标准」；可选「本次 DSH 会话保持解锁」）、主机白名单宽松/严格、未知主机审批开关、审批载体（DSH 审批卡 / 桌面小窗）、空闲自动锁定（默认 30 分钟，0=关闭）、锁屏自动锁定、睡眠唤醒自动锁定；条目级 `entry_hosts` 标签可增删。选择会话保持模式时有醒目风险提示和二次确认：保存后启用该模式并删除已记住的主密码；空闲/锁屏/唤醒设置保留但不生效，切回标准即恢复。原子写回配置（保留 `.bak`）并热加载，不丢已解锁状态。凭证库路径不在这里改，避免误操作；请用概览的「更改路径」。 |
| **审计日志** | 按动作、条目筛选；相对时间 + 绝对时间提示；“加载更多”；校验哈希链并带时间。 |
| **授权与审批** | 待审批请求、允许一次 / 锁定前一直允许 / 拒绝、“锁定前一直允许”授权可撤销、已决历史。全局审批卡：焦点在卡片内时 Esc=拒绝（焦点在 DSH 其他位置时不会劫持 Esc），焦点落在卡片而非允许按钮，最佳努力提示音/桌面通知，超时、锁定或换库自动拒绝。 |
| **自检** | 检查 broker 运行状态、锁状态与条目数、凭证库文件、DPAPI 记住状态、审计哈希链；不展示启动脚本、Python、token 等技术路径。确认后“重启 broker”会重读配置并仍作为 DSH 子进程重新拉起；标准模式下有 DPAPI 记住的主密码时自动解锁，会话保持模式下始终以锁定态重启。 |

侧栏钥匙图标带状态点：绿=已解锁、琥珀=已锁定、红=有待审批、灰=未运行。

### 给人用的斜杠命令

- `/cred-status`：报告锁定状态 / 条目数。
- `/cred-lock`：立即锁定。
- `/cred-unlock`：提示去侧栏面板解锁；**故意不接受命令文本里的主密码**。

## 暴露给模型的 6 个工具

全部只能“使用”凭证；不会返回密码、私钥或 TOTP 种子。

| 工具 | 作用 |
|---|---|
| `cred_status` | 锁定状态、条目数、是否用 DPAPI 记住了主密码、策略摘要。 |
| `cred_list` | 搜索/列出条目，只返回 `路径 / 用户名 / URL` 等元数据。 |
| `cred_http` | **首选 HTTP(S) 方式**：broker 自己发请求，密码进认证头或 headers/body 的 `{secret}`/`{username}` 占位符，响应脱敏。默认不跟随重定向；`follow_redirects=true` 时只允许同主机、非降级的重定向。 |
| `cred_exec` | 白名单命令（`curl/ssh/mysql/psql/sqlcmd`）：`argv[0]` 必须是裸命令名（由 broker 解析可信可执行文件）；argv 的 `{secret}` 或 `stdin_secret=true`；输出脱敏。curl 目标（含无协议 URL）严格解析；代理/重定向/改目标选项、ssh 跳板选项被拒；mysql/psql 默认主机与 DSN 主机也走策略；策略开启但无法确定目标时 fail-closed。 |
| `cred_totp` | 当前 6–8 位 TOTP 码与剩余秒数，不返回种子。注意验证码会进入模型上下文（短时有效，仅在明确调用该工具时）。 |
| `cred_audit` | 查看审计尾部或校验哈希链。 |

解锁、锁定、记住/忘记主密码、审批决定、改凭证库路径**不是工具**，AI 不能给自己授权。

### 给可信本机工具的密码引用（jdbc-mcp-guard 联动）

`jdbc-mcp-guard` 的连接配置可以写 `passwordRef`（条目名或对象），数据库密码就留在凭证桥的 `.kdbx` 里、配置文件中不落明文。JMG 在本机通过内部 `POST /secret` 端点取密码，必须同时满足 **回环 + 状态目录 bearer token + 凭证库已解锁 + 该条目在 `security.secret_release_entries` 白名单中**。白名单默认 `[]`（全部拒绝），启用联动需要按条目显式 opt-in：只把 JMG 可读的数据库凭证条目名/路径加进去。它不是 `cred_*` 工具、斜杠命令或 `kp` 子命令，不会出现在模型工具列表。每次释放写入审计（`action: "secret-release"`，记录条目/消费者/连接名/主机/结果，**不记录密码**）；这条审计写不进去时**不会释放密码**（fail-closed）。不需要此联动时可在 `config.json` 设 `security.allow_secret_release: false` 完全关闭。该端点不代替数据库账号权限与连接配置本身的访问控制；同一用户信任边界见 [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)。

## 环境要求

- DeepSeek Harness，支持 bundle（`engines.dsh` 声明 `>=0.3.0-rc.2 <0.5.0-0`，同时兼容 0.3.x 与 0.4.x）。
- Node.js 22+（DSH 桌面版自带 Electron/Node 运行时；开发构建用 pnpm 11）。
- KeePassXC CLI 2.7+ 在 `PATH` 上，或在配置 `keepassxc_cli` 填绝对路径。
- **不需要 Python**。
- Windows 才能用 DPAPI 快速解锁与锁屏/唤醒检测；其他平台手动解锁、无 DPAPI/Windows 监测。
- peer 依赖 `@deepseek-ai/dsh-tools`、`@deepseek-ai/schemastery` 与 `react` 由 DSH 运行时解析。

## 快速开始

### 从 Release 安装（推荐，无需构建）

1. 在 DeepSeek Harness 打开 **插件 → 添加插件**。
2. 粘贴 Release 压缩包地址 `https://github.com/lyb-java/dsh-credential-bridge/releases/download/v0.8.1/dsh-credential-bridge-0.8.1.tgz`；开发时可改填本地克隆目录。
3. 启用 **凭证桥**（`dsh-credential-bridge`）。bundle 页会显示详情插图和来源位置。
4. 打开左侧栏 **凭证桥**。首次启动会在用户状态目录 `%LOCALAPPDATA%/kp-broker/config.json` 生成默认配置（旧版在包内 `broker/config.json` 的配置会自动迁移过来并保留原文件）。
5. 如果还没配置凭证库：在概览的「凭证库文件 → 更改路径」填入你的 `.kdbx` 绝对路径并保存（broker 未启动时也能保存）。`keepassxc_cli` 可在 `%LOCALAPPDATA%/kp-broker/config.json` 里改为绝对路径（默认走 `PATH`）。
6. 启用插件后 broker 会自动随 DSH 拉起；在面板输入主密码解锁。标准模式下需要下次启动自动解锁就保持「记住主密码」勾选；选择「本次 DSH 会话保持解锁」则不保存主密码。

Host `Config` schema 保留 6 个可选 volatile 行字段：`brokerConfig`（高级：显式配置文件路径）、`stateDir`（状态目录）、`port`（端口覆盖），以及旧版的 `brokerDir`、`database`、`python`。后三个仅用于升级兼容：`brokerDir` 只在首次迁移时帮助定位旧 `config.json`，`database` 只把旧覆盖一次性迁入 broker 配置，之后由面板的凭证库路径编辑接管；`python` 完全忽略（不再需要 Python）。新用户不需要填写这三个旧字段。

### 从本地克隆安装（开发）

```bash
git clone https://github.com/lyb-java/dsh-credential-bridge.git
cd dsh-credential-bridge
pnpm install
pnpm build          # lib/index.js + lib/client.js + lib/broker.js + lib/kp.js
```

### 配置参考

用户配置默认在 `%LOCALAPPDATA%/kp-broker/config.json`（状态目录可用插件 `stateDir` / `KP_STATE_DIR` 覆盖）；`broker/config.example.json` 是模板，**不要再把运行配置放进仓库或安装包目录**。首次创建/迁移时会自动查找旧 `<包根>/broker/config.json`、旧 profile 的 pnpm 虚拟 store 中 `dsh-credential-bridge@0.3.x` 包内配置、`KP_BROKER_DIR`/旧插件 `brokerDir` 指向的 `config.json`；迁移时按**旧配置所在目录**把 `database`/`index_file`/路径型 `keepassxc_cli` 固化成绝对路径并去掉 `paths_root`，避免相对路径搬家后失准。旧插件行里的 `database` 覆盖会一次性写入新配置（写标记后不再拦截面板设置）。迁移只能读取仍在磁盘上的旧配置：如果包管理器已经删光旧版本目录且没有备份，就无法自动恢复，需要从备份放回 `config.json` 或在面板重建策略/路径。配置内容：

- `database`：KeePassXC 库文件；建议直接用面板「更改路径」保存（会校验 `.kdbx/.kdb4`、存在、文件非空）。默认示例是 `~/.kp-bridge/vault.kdbx`，需要自己指定。
- `keepassxc_cli`：默认 `keepassxc-cli` 走 `PATH`；也可填绝对路径。
- `index_file`、`host`、`port`：可选。
- 运行状态同目录：`token`、`master.dpapi`、`audit.log`、`broker.log`。这些都不入库。
- 配置中相对路径默认相对配置文件所在目录，`"paths_root": ".."` 或 `KP_WORKSPACE_ROOT` 可改基目录。
- 环境变量回退：`KP_BROKER_CONFIG`（显式配置）、`KP_STATE_DIR`、`KP_PORT`、`KP_HOST`（Host 客户端与 broker 进程都读取；CLI `--port` 优先于 `KP_PORT`）。`KP_BROKER_DIR` 仅用于迁移旧布局。
- 生命周期（0.7.0 起）：broker 由 DSH 插件宿主作为子进程拉起并持有一个 IPC 管道，随 DSH 进程启动；DSH 正常退出或崩溃时管道断开，broker 自行退出（Windows 下宿主进程被杀时子进程也随作业对象结束）。插件热重载/面板「启动 broker」会接管已在运行的 DSH-owned broker，不会重复拉起。首次加载 0.7.0 时插件会自动删除旧版 `KP-Broker.lnk` 登录自启快捷方式；不再支持 `kp autostart on`。升级时若发现旧版或独立运行的 broker，会先尝试 `/shutdown` 再接管；无法停止时会在面板显示明确错误，不会强杀另一个 DSH 进程托管的 broker。
- 升级兼容：若升级后旧版 Python broker 仍占用端口，宿主会识别旧版本并在概览提示「重启 broker」；点「自检 → 重启 broker」即可切到内置 Node 引擎。未重启前不要修改策略或凭证库路径，避免旧进程写入旧配置。标准模式下新 broker 在后台执行 DPAPI/Windows Hello 自动解锁，HTTP 先开始监听，不会因等待 Hello 被启动探测杀掉；会话保持模式不自动解锁。

模板 `broker/config.example.json` 默认开启严格主机白名单、DSH 内未知主机审批、30 分钟空闲锁、锁屏/唤醒自动锁。条目 URL 补齐后可在面板按需调整。

### Broker 生命周期 / CLI

```bash
# broker 由 DSH 插件自动拉起、随 DSH 进程退出；无需也不支持登录自启。
# 面板的「启动 broker」只用于自动拉起失败后的手动重试。
# 仅排障/开发时可独立运行（独立模式不随 DSH 退出，不会自动解锁为会话保持）：
# node lib/broker.js --config "%LOCALAPPDATA%/kp-broker/config.json"
```

标准模式下 broker 启动时若已有 DPAPI 记住的主密码会自动解锁，否则保持锁定，请在 DSH 面板输入主密码；会话保持模式下每次 DSH 启动/重启都以锁定态启动，必须人工解锁，且不写入 `master.dpapi`。DSH 运行期间，由 DSH 会话发起的 JMG/低代码等 DSH 原生流程（用 `cred_http`/`cred_exec`）仍可通过本机回环 broker 使用凭证；DSH 关闭后这些外部命令会得到 broker 未运行错误，这是有意的生命周期边界。随包保留的 `lib/kp.js` CLI 只供人工排障，仍与 broker 原生同源：

```bash
node lib/kp.js status
node lib/kp.js unlock --remember
node lib/kp.js lock
node lib/kp.js forget
node lib/kp.js list
node lib/kp.js http "<条目>" https://api.example.com/me --auth bearer
node lib/kp.js totp "<条目>"
node lib/kp.js audit verify
node lib/kp.js autostart off|status      # 清理/查看旧版登录自启（on 已移除）
```

`kp` 的密码输入不回显、不经过 argv；`unlock` 也支持 `--password-stdin` 供脚本使用。CLI 读取同一状态目录配置。新部署不需要 Python；随包 CLI 不是常驻服务，也不是独立启动入口。

### 安装 DSH 插件（从本地克隆目录）

在 DeepSeek Harness 的 **插件** 管理器里选择安装本地 bundle，指向克隆目录；启用 `dsh-credential-bridge`，然后点左侧栏 **凭证桥 / Credential bridge**。

本机开发用 linked profile 的配置为 `"dsh-credential-bridge": "link:<克隆目录>"`。默认值：

- 配置：`%LOCALAPPDATA%/kp-broker/config.json`（或 `KP_BROKER_CONFIG` / 插件 `brokerConfig`）
- 状态目录：`%LOCALAPPDATA%/kp-broker`（或 `KP_STATE_DIR` / 插件 `stateDir`）
- 运行时可执行文件：`<包根>/lib/broker.js`（后台用当前 Node/Electron 运行时拉起，不依赖系统 Python）
- 端口：配置 `port`，或插件 `port` / `KP_PORT`

改 Host/`lib/index.js` 后重载插件；改 Client/`lib/client.js` 后刷新/重开 DSH 页面。

## Broker HTTP API（仅本机回环）

所有接口都要求状态目录里的 `Authorization: Bearer <token>`，拒绝带浏览器 `Origin` 的请求，默认只绑回环。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 版本、锁定状态、条目数、记住/解锁时间、空闲锁设置、`lock_mode`、是否由 DSH 宿主托管（`managed`/`owner_pid`）。 |
| GET | `/list`、`/search?q=` | 仅元数据（`path/title/username/url/has_totp/allowed_hosts/last_used/use_count`），不含备注、密码、TOTP 种子。 |
| GET | `/totp?entry=` | 当前 TOTP 码与剩余秒数，写审计。 |
| POST | `/http` | 认证 none/bearer/basic；headers/body 占位符；主机策略；响应脱敏；仅同主机重定向。 |
| POST | `/exec` | 白名单命令 + `{secret}` 或 stdin；`argv[0]` 只是命令键；严格目标解析 + 主机策略 fail-closed；stdout/stderr 脱敏。 |
| POST | `/secret` | 给可信本机工具（如 jdbc-mcp-guard）释放单个条目的密码；仅回环 + bearer + 已解锁 + 条目在 `security.secret_release_entries` 白名单；审计写入失败时 fail-closed 不释放；写 `secret-release` 审计但不含密码；不暴露为 DSH 工具/CLI；`security.allow_secret_release=false` 可关闭。 |
| POST | `/unlock`、`/lock`、`/forget` | 锁定状态与 DPAPI 记住副本；会话保持模式下 `/unlock` 忽略 `remember`、不写 `master.dpapi`（响应 `remember_ignored:true`）。 |
| POST | `/database` | 切换凭证库路径（仅人通过 DSH 面板调用）；校验文件、备份并原子写配置、立即锁定、清空授权与 DPAPI 绑定、重建 Vault；可离线保存。 |
| GET | `/policy` | 实时策略/安全快照 + 锁定前授权。 |
| POST | `/policy` | 只接收白名单策略/安全字段（含 `lock_mode`）；校验、备份、原子写入、热重载，绝不改库路径。切到 `dsh_session` 会删除已记住的主密码。 |
| GET | `/approvals` | 待审批队列、已决历史（最近 30）、锁定前授权。 |
| POST | `/approvals/decide` | `once / until_lock / deny`。 |
| POST | `/grants/revoke` | 撤销锁定前授权。 |
| GET | `/audit?tail=&action=&entry=` | 筛选后的审计尾部（最多 1000）。 |
| POST | `/audit/verify` | 重算整条哈希链。 |
| POST | `/index` | 重建只含元数据的 Markdown 索引。 |
| POST | `/mkdir`、`/add`、`/edit`、`/attach` | 可选写入（受 `write.enabled` 控制），未暴露为 DSH 工具。 |
| POST | `/ssh-load`、`/ssh-clear`，GET `/ssh-list` | 载入/清空/列出 OpenSSH agent 密钥；私钥只落临时文件后覆写删除。未暴露为 DSH 工具。 |
| POST | `/shutdown` | 优雅退出；会话保持模式下的 managed broker 重启后为锁定态（面板重启/升级切换用）。 |

## 配置字段

- `exec`：命令白名单、额外禁用参数/子串、超时；缺省时继承模板的拒绝项（`-v`、`--trace`、`--libcurl`、`-K`、`-E`、`ProxyCommand` 等）。与配置无关的最低拒绝集：curl 的 `-K/--config`、代理/重定向/改写目标/SOCKS/unix-socket 选项（短选项解析会在首个取值选项处停止，`-dK` 这类附带值不会误报）；ssh 的 `-J/-F/-D/-L/-R` 硬拒绝，`-o` 仅允许一小组安全配置项（`PKCS11Provider`、`SecurityKeyProvider`、`ProxyCommand/ProxyJump/LocalCommand/HostName/...Forward` 以及其他未知项一律 fail-closed），`-B/-b/-W/-o/-p/-s` 等选项按 OpenSSH 精确参数表解析、绝不把绑定地址或选项值误当目标；`argv[0]` 带路径一律拒绝；mysql/psql/sqlcmd 的默认主机、DSN 主机、配置文件重定向选项同样受控。
- `security`：`lock_mode`（`standard` 默认 / `dsh_session` 本次 DSH 会话保持解锁；后者强制忽略 `idle_lock_minutes`、`lock_on_lock_screen`、`lock_on_resume` 与 `auto_unlock`，不保存/不使用 DPAPI 主密码）、`idle_lock_minutes`（默认 30；0=关闭）、`auto_unlock`、`require_hello`（Windows Hello 可选）、`lock_on_lock_screen`、`lock_on_resume`、解锁失败次数/锁定秒数、`allow_secret_release`（默认 `true`；设为 `false` 关闭给可信本机工具的 `/secret` 密码释放）、`secret_release_entries`（默认 `[]`；允许通过 `/secret` 释放的条目名/路径精确白名单，空 = 全部拒绝）。
- `policy`：`host_enforcement`（`off`/`enforce`）、`approve_unknown_hosts`、`approval_mode`（`dsh`/`tk`）、`approval_timeout_sec`（5–600）、`entry_hosts`（`{ "条目路径或标题": ["api.example.com"] }`）、`default_allow_hosts`。
- `http`：超时与最大响应字节。
- `ssh`：`ssh-add`/`ssh` 路径与 agent 有效期。
- `paths_root`（可选）：相对路径基目录。

每次保存策略或凭证库路径会覆盖 `config.json.bak`；它可能含私有路径，同样已 gitignore，不在安装包中。

## 开发与测试

```bash
pnpm typecheck          # tsc --noEmit
pnpm build              # esbuild：lib/index.js + lib/client.js + lib/broker.js + lib/kp.js
pnpm test:host          # Host 路由 + Config schema + runtime + 工具契约/smoke
pnpm secret-scan        # 命中密码库/私钥/token/私钥块/个人路径/旧 Python 产物即失败
pnpm test:broker        # 无 KeePassXC 单测 + Windows/KeePassXC 集成（临时库/临时端口）
pnpm test               # 以上全部（Linux 自动跳过 Windows 集成）
```

`tests/broker.test.mjs` 覆盖：列表/脱敏、主机策略、HTTP 能力与重定向限制、TOTP 错误、Node CLI、审计哈希链（含旧 Python 浮点写法兼容与篡改定位）、审批/授权/历史、空闲与会话锁、策略保存/热加载、锁定/解锁、DPAPI 记住/自动解锁/忘记、失败锁定、导出 XML 元数据解析、**凭证库路径切换（锁定、清 DPAPI、备份、非法路径拒绝）**。所有测试用临时库、临时状态目录、临时回环端口，不碰真实库与生产端口 18765。

`tests/broker-unit.test.mjs` 是不需要 KeePassXC、也不需要安装 Host 依赖包的纯单测（配置默认值与 `keepassxc_cli` 解析、SSH 选项解析、策略/审批代次、锁与在途操作取消、配置重载/回滚、请求守卫、打包门禁），Linux CI 也会执行；0.7.0 新增 `lock_mode=dsh_session` 阻断空闲/锁屏/唤醒锁、不自动解锁、`/unlock` 忽略 `remember` 且不写 DPAPI、切回标准恢复等断言。Host 侧 `BrokerClient`/CLI 的截断响应与 `AbortSignal` 回归在 `tests/runtime.test.mjs`；该文件还起一个隔离的“DSH 宿主夹具”：验证 managed broker 由宿主拉起、插件模块重载接管不重复拉起、`/shutdown` 重启仍归当前宿主、宿主被强杀后 broker 不再可用。`tests/tool-contract.test.mjs` 校验六个 DSH 工具转发 `exec.signal`。Windows + KeePassXC 的 `tests/broker.test.mjs` 负责真实 CLI/DPAPI 集成。

CI 在 Ubuntu 跑类型/构建/单测/secret scan/pack check；Windows 安装 KeePassXC 后跑完整 broker 集成测试。

本次发布还在真实浏览器 + 隔离 DSH web profile + 临时凭证库上验证了：解锁、凭据列表/TOTP、真实 DSH 审批卡（Esc 焦点作用域、拒绝、允许一次、锁定前一直允许复用与撤销）、状态刷新失败降级提示、页面隐藏暂停轮询与乱序审批响应丢弃，以及 163 条凭据下的滚动与 50→100→150→163 分页。

## 已知限制

- **生命周期边界（0.7.0 起）**：broker 只随 DSH 宿主进程存在，DSH 关闭后不再有独立常驻 broker。由 DSH 会话发起的 AI 调用（JMG、低代码等 DSH 原生流程）在 DSH 运行期间正常；如果直接在终端人工运行 `lib/kp.js` 或外部 JMG 而不启动 DSH，会得到「broker 未运行」。`kp autostart on` 已移除。
- **会话保持解锁的取舍**：`lock_mode=dsh_session` 期间电脑锁屏、睡眠或长时间空闲都不会锁定；任何能操作这台电脑上 DSH 会话的人都能在既有主机白名单/审批策略内使用凭证，离开前请手动锁定。该模式不保存主密码，所以每次关闭/重启 DSH 后必须人工再解锁一次；它不改变同用户进程信任边界。
- **Windows 专属增强**：DPAPI 记住/自动解锁与锁屏监测仅 Windows（其他平台手动解锁）。锁屏探测用 PowerShell 常驻监听尽力而为；睡眠判断用 wall clock 与 monotonic 的差值。
- **不是通用密码库管理界面**：DSH 面板不编辑条目；broker 的写入/SSH 端点保留给兼容用途，不作为模型工具暴露。
- **不含浏览器自动填充/网页自动登录**：`cred_http` 解决 API 鉴权；带短信/扫码/验证码的网页登录仍需人。这是有意留作下一项目。
- **脱敏是策略边界，不是数学证明**：broker 只放行白名单命令/目标并脱敏返回；若 agent 能运行任意代码并读取 broker 的 token 文件，已超出威胁模型。详见 [THREAT_MODEL.md](THREAT_MODEL.md)。
- **审批靠轮询**（审批卡：空闲 4s、有待审批时 1s；审批页签打开时 2s；页面隐藏时暂停），没有 SSE；没有打开 DSH 页面时未知主机审批会在超时后自动拒绝。
- **`cred_totp` 的验证码会进入模型上下文**（短时有效）；面板里的验证码只显示给本机用户。
- **审计哈希链是防篡改可检测，不是外部公证**：同时能改日志与 broker 代码的人可以重写整条链；verify 能发现未重算链的改动/截断。
- **同用户进程隔离不在范围**：DPAPI 与 token 文件挡其他 Windows 用户/离线拷盘；同用户进程可读 token 文件与内存、可调试。强隔离需另开系统账户或虚拟机。详见 [SECURITY.md](SECURITY.md)。
- **桌面审批小窗（`tk` 模式）** 依赖 Windows PowerShell WinForms；设备不支持时默认拒绝。

## 安全

请读 [SECURITY.md](SECURITY.md) 与 [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)。不要带真实凭据、密码库路径、含密钥截图或审计日志去开公开 issue；漏洞请走 GitHub 私密漏洞报告。

## License

MIT — 见 [LICENSE](LICENSE)。
