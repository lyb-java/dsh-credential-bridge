# 威胁模型

本文说明 `dsh-credential-bridge` 保护什么、不保护什么，以及这些结论依赖的前提。核心承诺是**模型永远拿不到密码**，不是“这台机器不可攻破”。

英文版见 [THREAT_MODEL.md](THREAT_MODEL.md)。

## 资产

1. **主密码**：解锁 KeePassXC `.kdbx`。解锁期间只存在 broker 内存（JavaScript 字符串/缓冲区只能做逻辑清除，不能保证物理擦除）；只有标准模式下用户显式勾选「记住主密码」时，`%LOCALAPPDATA%/kp-broker/master.dpapi` 才另有一份 DPAPI 加密副本；「本次 DSH 会话保持解锁」模式不读取也不写入该副本。
2. **条目秘密**：kdbx 中的密码、TOTP 种子、SSH 私钥，以及由它们派生的 API token / 会话秘密。
3. **broker 权限**：bearer token 文件（`token`）、已解锁的 broker 进程、内存里累积的 `until_lock` 主机授权。
4. **完整性证据**：审计日志的哈希链与校验结果。

## 角色与信任边界

| 角色 | 位置 | 信任 |
|---|---|---|
| AI 模型 / 工具调用方 | 发 `cred_*` 工具调用并读结果 | **在披露上不可信**：可在策略内*使用*凭证，但不能拿到明文。 |
| 人类用户 | 在 DSH 面板输入主密码、审批未知主机、改策略；也可在本机终端人工运行 `kp unlock/remember` 等 CLI | 可信。主密码不接受 CLI 参数；这些能力是人工入口，不是 AI 工具，也不是斜杠命令参数。 |
| DSH Host（Node） | 面板路由与工具调用的本地中介，并作为 broker 的父进程持有其 IPC 生命周期 | 可信本地组件；只接受已鉴权、同源 POST，不返回密码，不记录请求体。 |
| broker 进程（Node） | DSH 宿主进程的子进程；解锁期间持有主密码；调 `keepassxc-cli`、执行白名单程序/HTTP | 可信代码；随 DSH 进程退出，进程内存在信任边界内。 |
| **同一 Windows 用户**的其他本地进程 | 可读 `%LOCALAPPDATA%\kp-broker\token`、`config.json`，可附加/调试 broker | **在用户安全边界内**，DPAPI/token 不防它；见“非目标”。 |
| 其他 Windows 用户 / 离线拷盘者 / 远端网络攻击者 | 无 DPAPI 作用域、无 token 文件、无回环路径 | 边界外；DPAPI、回环绑定、bearer 鉴权生效。 |

DSH Web 路由经 `connection.admit` 鉴权，并强制同源 POST；缺鉴权直接 fail-closed，跨站（`sec-fetch-site`/`Origin`）、非 POST、坏 JSON 都被拒。主密码只从浏览器 → Host 路由 → 本机回环 broker（或本机人工执行 `kp unlock/remember` 时的隐藏输入 / `--password-stdin`），全程在内存；不写工具参数、日志、审计或会话事件。Host 只回 `{ok, locked, remembered}`。

## 保证（设计目标）

- **所有模型工具都不返回密码、SSH 私钥或 TOTP 种子。** `cred_list` 只回元数据；`cred_status` 只回计数/标志；`cred_exec`/`cred_http` 的返回由 broker 脱敏；`cred_totp` 按设计返回短时验证码（文档写明、有审计）。
- **主密码不进对话上下文。** 斜杠命令故意不接收主密码；`/cred-unlock` 只提示去面板。
- **脱敏由 broker 做在返回前。** 覆盖：原文、base64、base64url、URL quote/quote_plus、JSON 转义、hex，以及含密码的组合串（如 curl 的 `user:password`、Basic 头）。这是纵深防御的 DLP，不是密码学保证——新编码可能绕过替换，所以 broker 同时限制*可执行程序与目标*。
- **主机策略在执行点强制。** 每个条目允许其 URL 主机 + `policy.entry_hosts` + `default_allow_hosts`；未知主机按策略拒绝或需人工审批。`until_lock` 授权只在内存、面板可见、可单独撤销，并在锁定、换库重载或进程退出时清空（没有独立 TTL；审批超时只拒绝那一次审批）。
- **命令是键、不是路径（0.2.1 加固，0.4.x 补齐）。** `cred_exec` 的 `argv[0]` 必须是裸的白名单命令名；带路径/盘符/分隔符一律拒绝，由 broker 从可信的 `command_overrides`、显式允许的绝对路径或 `PATH` 解析可执行文件。curl 目标（含无协议 URL、`--url`、多 URL、带 `{secret}` 的查询串）严格解析；代理/重定向/改写目标/SOCKS/unix-socket 与 `-K/--config` 选项在代码层拒绝，不依赖配置（短选项扫描在首个取值选项处停止）。ssh 按 OpenSSH 精确参数表解析 `-B/-b/-c/-D/-E/-e/-F/-I/-i/-J/-L/-l/-m/-O/-o/-P/-p/-Q/-R/-S/-W/-w`，`-B/-b` 绑定地址不会冒充目标；`-J/-F/-D/-L/-R` 硬拒绝，`-o` 只允许一小组安全配置项（未知项、`PKCS11Provider`、`SecurityKeyProvider`、`ProxyCommand/ProxyJump/LocalCommand/HostName/...Forward` 等全部 fail-closed，不依赖配置），`-W` 指定的目标也加入主机策略检查。mysql/psql 默认主机、DSN/URI/conninfo 主机与 sqlcmd `-S` 主机也走策略检查。启用强制或审批时，无法确定目标主机的调用 fail-closed。
- **重定向不离开已批准主机。** `cred_http` 默认不跟随重定向；显式请求时只允许同主机、非降级（禁止 HTTPS→HTTP）重定向。跨主机重定向拒绝并审计。元数据 API 永不返回条目备注（旧 `?notes=1` 参数被忽略）。
- **授权绑定解锁代次。** 每次锁定递增 Vault epoch；审批/主机查询开始时记录 epoch，返回时若已锁定、换库或重新解锁，则本次请求拒绝且不写入 `until_lock`。锁定会清空授权、拒绝待审批并中止在途 `keepassxc-cli`/白名单命令/HTTP（取消在途请求；JS 进程无法保证 GC 立即回收旧字符串）。
- **审批只能人做且 fail-closed。** 审批卡/面板调 `/approvals/decide`；AI 没有审批工具。焦点在卡片内时 Esc=拒绝（卡片外不劫持 Esc），初始焦点落在卡片而非允许按钮；超时、锁定、换库或无页面都自动拒绝。若审批开启但 `approval_mode` 不是 `dsh`，会走内置的桌面 PowerShell WinForms 对话框（不支持时默认拒绝），面板会警告不一致。
- **解锁是显式的，清除是逻辑的。** 用户锁定或自动锁触发后，broker 置空主密码引用、清缓存并中止在途操作，使用端点返回 HTTP 423，直到用户解锁（标准模式重启时可使用之前显式选择记住的 DPAPI 副本；会话保持模式从不自动解锁）。JavaScript 运行时不能保证内存物理擦除（取决于 GC、换页与运行时），因此这里只声明逻辑清除；错误主密码按配置次数锁定。
- **审计哈希链。** 每条记录有 `seq / prev / hash`（覆盖记录体）；`audit verify` 重算并给出 `first_bad`。**尾部截断不会被发现**（链无外部锚点）；能重写整文件的人也能重算整条链。它是防篡改可检测，不是防篡改不可改。
- **可选的自动锁。** 标准模式下空闲锁按 broker 活动计（health/approvals/policy 轮询不续期）；锁屏锁探测 Windows 输入桌面；唤醒锁比较 wall clock 与 monotonic 差值。都是尽力而为，请在目标机器实测。`security.lock_mode:"dsh_session"` 时不触发这三类自动锁。
- **生命周期与解锁会话（0.7.0）。** 插件加载时由 DSH 宿主进程以子进程方式拉起 broker 并持有 IPC 管道；DSH 正常退出或崩溃时管道断开、broker 随之退出（Windows 下宿主进程终止也会结束子进程）。面板「启动 broker」和插件热重载只接管由当前 DSH 进程托管的 broker；不会抢占或强杀另一个 DSH 进程托管的 broker，旧版/独立 broker 先尝试 `/shutdown` 再接管。`lock_mode:"dsh_session"` 下，一次人工解锁后空闲、锁屏、睡眠都不自动锁，只有手动锁定、切换凭证库，或 DSH 退出/重启才锁定；该模式不保存、不读取 `master.dpapi`，每次 DSH 启动都是锁定态，必须重新人工解锁。**代价**：DSH 运行期间（包括锁屏或睡眠）任何能操作这台电脑上 DSH 会话的人，都能在既有主机白名单/审批策略内使用凭证；离开前应手动锁定。该模式不改变同用户进程信任边界。

- **受控的本地密码释放（jdbc-mcp-guard 联动，0.5.0；0.6.0 加固）。** `POST /secret` 只在回环连接、bearer token 正确、凭证库已解锁，且该条目在 `security.secret_release_entries` 白名单中（默认 `[]` = 全部拒绝）时返回单个条目的密码；它不是模型工具、斜杠命令或 `kp` 子命令。审计以 `action:"secret-release"` 记录条目、消费者、连接名、主机与结果，不记录密码；审计写入失败时 fail-closed（不返回密码）。`security.allow_secret_release:false` 可完全关闭。`consumer`/`connection`/`host` 是自报元数据而非身份认证：同用户进程只要持有状态 token 就能冒充，真正的权限边界是条目白名单。该能力面向人类配置的本机可信工具（如 JMG 连接配置），不改变“六个模型工具不返回密码”的承诺；能读 token 的同用户进程本来就在同一信任边界内。

## 非目标 / 不防

- **同用户恶意进程与管理员**：可读 token 文件、看 `config.json`、转储 broker 内存、冒充用户调 API、改审计并重算链。DPAPI 只防其他账户/离线副本，不防“以你身份运行的代码”。要真隔离，请把 broker 放到独立 Windows 账户或 VM + ACL（自行部署时参考本机规则）。
- **恶意软件、键盘记录、截屏、肩窥**：用户输入主密码时不在防护范围。
- **浏览器自动填充/自动网页登录**：没有扩展，也不会填网页密码框；AI 不能用本项目自动登录任意网页。通过 `cred_http` 调 API 是支持的。
- **防“你允许的目标”拿到数据**：被允许发送的 host 按设计会收到秘密。启用严格/审批前先配置好主机白名单；示例默认严格。
- **被攻陷的 KeePassXC CLI、Node、DSH、PowerShell 或操作系统**：它们属于可信计算基。
- **任意命令执行**：`cred_exec` 只允许配置的白名单命令，默认拒绝 shell/解释器与危险参数；但允许的命令自身仍可能有危险选项，请审你的白名单并保留默认拒绝项。
- **白名单 CLI 可读本地文件**：`cred_exec` 以 broker 的系统用户身份运行 curl/ssh/DB 客户端。会读本地文件的选项（如 curl `-T/--upload-file`、`--data @file`、`-F name=@file`）可以把该用户可读的文件（包括 `token`、`config.json`）发往*已允许*的主机。主机策略限制的是目的地，不是被允许客户端能读哪些本地文件；这属于同用户信任边界。只开放必需的命令/选项；需要更强隔离时用独立系统账户或 VM。
- **通过合法工具的无限外带**：模型若能看到密码（工具输出中看不到）或诱使白名单命令外带才可能；脱敏是纵深防御，不是形式化信息流证明。
- **带外部锚点/不可改的审计**：不包含远端只追加存储或 WORM。

## 密码学与存储

- **密码库**：经 `keepassxc-cli` 使用 KeePassXC `.kdbx` 自身加密与 KDF。broker 不导出、不记录密码字段；`export -f xml` 只在内存解析并跳过 Password；只保留 `has_totp` 布尔值。
- **DPAPI**：Windows `CryptProtectData` 当前用户作用域，附加熵绑定归一化后的库绝对路径；默认关闭，只有用户显式勾「记住主密码」/`kp unlock --remember` 才写。同一 Windows 账户或管理员可解；它不防已被攻陷的登录会话。该文件已 gitignore，界面从不返回其内容；自检只显示存在与时间。
- **Bearer token**：随机 32 字节 URL-safe token，存状态目录 `token`，常数时间比较；回环绑定、拒 `Origin`、校验 `Host` 为额外防线。Host 只在服务端读取，不进浏览器或模型。
- **审计日志**：状态目录 JSONL，哈希链；按设计不写密码/私钥；会记录条目名、主机、argv 占位符与状态码。

## 操作建议

1. 只在接受 DPAPI 同用户取舍的机器/账户上使用「记住主密码」。
2. 保持示例的严格策略；通过条目 URL 或条目级白名单加主机，而不是直接关掉强制。
3. 每次 `until_lock` 允许后到「授权与审批」复核并撤销；用完锁定。
4. 定期校验审计链；对意外 `exec`/`http` 记录保持敏感。
5. 不要把真实秘密、含库路径的截图贴到 issue/对话/测试夹具；每次 push 前跑 `pnpm secret-scan` 并保持通过。
6. 测试产物也按公开处理：只用一次性 kdbx 与一次性密码（Node 套件会在临时目录自造）。
