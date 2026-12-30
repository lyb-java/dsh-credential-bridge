# dsh-credential-bridge

[![CI](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DeepSeek Harness plugin](https://img.shields.io/badge/DeepSeek%20Harness-plugin-2ea4ff)](https://github.com/lyb-java/dsh-credential-bridge)

**A credential workbench for DeepSeek Harness (DSH): AI can use secrets, never read them.**

A native DSH plugin plus a **bundled Node/TypeScript broker**. The broker unlocks a KeePassXC `.kdbx` vault in memory and exposes only *usage* operations: list entry metadata, send an HTTP request, run a whitelisted CLI with an injected password, compute a TOTP code, and read/verify the audit log. The model never receives a password. The DSH panel is where a human unlocks, locks, edits policy, changes the vault file, approves unknown hosts, and runs diagnostics. **No Python runtime is required** — only `keepassxc-cli`.

![Credential bridge workbench](docs/preview.svg)

> Status: `0.8.1` — verified with DSH 0.3.0-rc.2 and 0.4.0-rc.1, Node 22+, KeePassXC CLI 2.7. 0.8.1 fixes the screen-lock watcher bypassing the Keep-unlocked session mode. 0.8.0 adds DSH 0.4 support: the Web authentication sub-service key is now `connection:authentication` (with the 0.3 dotted-key fallback kept), `engines.dsh` is widened to `<0.5.0-0`, and tools, commands, panel slots and approval routes were re-checked against 0.4's `defineTool` / `tools.register` / `commands.register` / Client module contract. Windows is the primary target (DPAPI, lock-screen watcher); the Node broker also runs on macOS/Linux with manual unlock. See [Limitations](#limitations). 0.7.2 shows the lock-screen and sleep-resume auto-lock triggers separately from idle locking, so turning idle lock off no longer looks like all automatic locking is off. 0.7.1 fixes the Windows timeout path so aborting a credential command no longer blocks the broker event loop for ~2.5s. 0.7.0 makes the broker **start and stop with the DSH host process** (self-cleanup on crash, adoption across plugin HMR, removal of the legacy login shortcut) and adds **Keep unlocked for this DSH session**: after one manual unlock, idle time, screen lock and sleep never lock it; only a manual lock, a vault switch, or DSH exit/restart does. That mode neither uses nor stores a DPAPI-remembered master password. 0.6.0 hardened the trusted-local `POST /secret` release (explicit per-entry allowlist, fail-closed audit); the six model tools still never return passwords. Earlier history is in [CHANGELOG.md](CHANGELOG.md).

## Why

Giving an agent the password file gives it all passwords. A local broker changes the question from “can the model read the vault?” to “what can the model *use* the vault for, within policy and with an audit trail?”

- **Use, never read**: `cred_http` lets the broker place the password in auth headers; `cred_exec` substitutes `{secret}` into child argv or stdin; returned stdout/stderr/headers/body are redacted for the raw password, URL encodings, hex, base64, JSON escaping and Basic headers. No tool returns a password.
- **Only a human unlocks**: AI tools, slash commands and conversation text never accept the master password. Unlocking happens only in the human-operated DSH panel password field or locally via `kp unlock`; locking, remembering/forgetting, approvals and vault-path changes are not AI tools and the agent cannot authorize itself.
- **Policy is enforced in the broker**: destination host allowlists, unknown-host approvals (timeout denies), idle/lock-screen/resume auto-lock in Standard mode, and failed-unlock lockout. An explicit **Keep unlocked for this DSH session** mode is available for the lifetime of the DSH run; it never stores the master password.
- **Verifiable audit**: JSON Lines with `seq / prev / hash`; `audit verify` reports `first_bad` and still verifies hash chains written by the 0.3.x Python broker (preserving numeric lexemes such as `30.0`).
- **Open-source hygiene**: no vaults, SSH keys, runtime token, `master.dpapi`, audit log or personal `config.json` are committed or packed. See [`scripts/secret-scan.mjs`](scripts/secret-scan.mjs) and [THREAT_MODEL.md](THREAT_MODEL.md) ([中文](THREAT_MODEL.zh-CN.md)).

## Features in the DSH panel

| Tab | What it does |
|---|---|
| **Overview** | Running / locked / offline states; unlock form (Standard mode checks “remember with DPAPI” by default; session-keep mode hides it and never remembers); the plugin auto-starts the broker with DSH; entry count, uptime, unlock method, last-unlock/remembered times; a **Vault file** card showing the current `.kdbx` path and existence with a “Change path” form; recent activity; policy summary. Session-keep mode shows a persistent amber status warning while unlocked. Switching the vault locks immediately, clears long-lived grants and the old DPAPI binding, and requires the new vault's master password. If the broker is offline, the path is saved for the next start. |
| **Credentials** | Searchable metadata list with copy-username feedback, allowed hosts, last used / use count, and TOTP codes with a countdown ring when configured. |
| **Policy** | Visual form: **unlock lifetime / lock mode** (default Standard; optional Keep unlocked for this DSH session), host allowlist off/enforce, unknown-host approvals, approval surface (DSH card / desktop dialog), idle auto-lock (default 30 min, 0=off), lock-screen and resume auto-lock, per-entry host tags. Choosing session-keep shows a prominent risk notice and a second confirmation: saving enables the mode and deletes any remembered master password; the idle/lock-screen/resume values are retained but inactive until you switch back to Standard. Saves atomically with `.bak` and hot-reloads without losing the unlocked state. The vault path is intentionally edited from Overview instead. |
| **Audit** | Action/entry filters, relative and absolute time hints, load more, and hash-chain verification with timestamp. |
| **Approvals** | Pending requests, allow once / until lock / deny, revocable until-lock grants, and decided history. The global overlay handles approvals on any DSH page: Escape denies only while focus is inside the card (it never hijacks Escape elsewhere in DSH); focus starts on the card, never on Allow; timeout, lock or vault switch auto-denies. |
| **Diagnostics** | Broker runtime status, lock state and entry count, vault file, DPAPI remembered state and audit-chain checks. It deliberately does not display launcher script, Python or token paths. Confirmed “Restart broker” re-reads config and relaunches the broker as a DSH child process; Standard mode auto-unlocks from DPAPI when available, while session-keep mode always comes back locked. |

The sidebar key icon carries a status dot: green=unlocked, amber=locked, red=pending approval, grey=offline.

### Human slash commands

- `/cred-status` — lock state and entry count.
- `/cred-lock` — lock now.
- `/cred-unlock` — points to the sidebar panel; **never accepts a master password in command text**.

## Tools exposed to the model

All are usage-only; none returns passwords, private keys or TOTP seeds.

| Tool | Purpose |
|---|---|
| `cred_status` | Lock state, entry count, DPAPI remembered flag, policy summary. |
| `cred_list` | Search/list entries with metadata (`path/username/url`, hosts, usage counts). |
| `cred_http` | **Preferred HTTP(S) path**: the broker sends the request, inserts the secret into auth headers or `{secret}`/`{username}` placeholders in headers/body, and redacts the response. Redirects are off by default; `follow_redirects=true` only allows same-host non-downgrade redirects. |
| `cred_exec` | Allowlisted commands (`curl/ssh/mysql/psql/sqlcmd`): `argv[0]` must be a bare command key resolved by the broker to a trusted executable; `{secret}` substitution or `stdin_secret=true`; redacted output. Curl destinations (including scheme-less URLs) are strictly parsed; proxy/redirect/target-rewrite options and ssh jump/config options are denied; mysql/psql default hosts and DSN hosts go through policy; fail-closed when enforcing and no destination can be determined. |
| `cred_totp` | Current 6–8 digit TOTP and seconds remaining; seed never returned. The code does enter model context briefly when explicitly requested. |
| `cred_audit` | Audit tail or hash-chain verification (reports `first_bad`). |

Unlocking, locking, remember/forget, approval decisions and vault-path changes are **not tools** — the AI cannot authorize itself.

### Password references for trusted local tools (jdbc-mcp-guard)

`jdbc-mcp-guard` connection files may set `passwordRef` (an entry name or object) so the database password stays in the credential-bridge `.kdbx` and never appears in the connection JSON. JMG fetches it over the internal `POST /secret` endpoint, which requires **loopback + the state-directory bearer token + an unlocked vault + the exact entry explicitly listed in `security.secret_release_entries`**. The allowlist default is `[]` (deny every entry), so enabling the integration is a deliberate per-entry opt-in: add only the database entry names/paths that JMG may read. It is not a `cred_*` tool, slash command or `kp` CLI subcommand and never appears in the model's tool list. Every release is audited as `action: "secret-release"` (entry/consumer/connection/host/result, **no password**); if that audit record cannot be written, the password is **not** released (fail-closed). Set `security.allow_secret_release: false` to disable the endpoint entirely. This endpoint does not replace database-account permissions or file access controls; see [THREAT_MODEL.md](THREAT_MODEL.md) for the same-user boundary.

## Requirements

- DeepSeek Harness with bundle support (`engines.dsh`: `>=0.3.0-rc.2 <0.5.0-0`, supports both 0.3.x and 0.4.x).
- Node.js 22+ (DSH desktop carries its Electron/Node runtime; build/dev uses pnpm 11).
- KeePassXC CLI 2.7+ on `PATH`, or an absolute path in config `keepassxc_cli`.
- **No Python required.**
- Windows enables DPAPI quick unlock and lock-screen/resume detection; other platforms support manual unlock without those Windows-only features.
- Peer dependencies `@deepseek-ai/dsh-tools`, `@deepseek-ai/schemastery` and `react` are resolved by the DSH runtime.

## Quick start

### Install from a release (recommended, no build)

1. Open **Plugins → Add plugin** in DeepSeek Harness.
2. Paste `https://github.com/lyb-java/dsh-credential-bridge/releases/download/v0.8.1/dsh-credential-bridge-0.8.1.tgz` (or use a local checkout for development).
3. Enable **Credential bridge** (`dsh-credential-bridge`).
4. Open **Credential bridge** in the sidebar. On first run the plugin creates `%LOCALAPPDATA%/kp-broker/config.json`; a legacy `<package>/broker/config.json` is copied there once during migration.
5. If the vault path is not set, use **Overview → Vault file → Change path**, enter the absolute `.kdbx` path and save. This works even while the broker is offline. Set an absolute `keepassxc_cli` in `config.json` if it is not on `PATH`.
6. Enabling the plugin starts the broker automatically with DSH; unlock it with the master password in the panel. In Standard mode, leave “Remember master password” checked for DPAPI auto-unlock on the next start; choosing “Keep unlocked for this DSH session” stores nothing.

The Host `Config` schema keeps six optional volatile row fields: `brokerConfig` (advanced explicit config path), `stateDir`, `port`, and the legacy `brokerDir`, `database`, `python`. The three legacy fields are upgrade-compatibility only: `brokerDir` only helps locate an old `config.json` during first migration, `database` is migrated once into broker config after which the Overview vault editor is authoritative, and `python` is ignored (no Python runtime). New users do not need the legacy fields.

### From a local checkout

```bash
git clone https://github.com/lyb-java/dsh-credential-bridge.git
cd dsh-credential-bridge
pnpm install
pnpm build          # lib/index.js + lib/client.js + lib/broker.js + lib/kp.js
```

### Configuration reference

User config defaults to `%LOCALAPPDATA%/kp-broker/config.json` (state directory can be overridden with plugin `stateDir` or `KP_STATE_DIR`). `broker/config.example.json` is a template; do not keep runtime config inside the repo or installed package. First-run migration automatically looks at legacy `<package>/broker/config.json`, old pnpm virtual-store `dsh-credential-bridge@0.3.x` package configs in the profile, and `KP_BROKER_DIR`/legacy `brokerDir` configs; relative `database`/`index_file`/path-like `keepassxc_cli` values are frozen to absolute paths against the OLD config directory and `paths_root` is dropped. A legacy plugin-row `database` override is migrated once into the new config (a marker then stops it overriding later panel edits). Migration can only read a legacy config that is still on disk: if the package manager already pruned every old package directory and there is no backup, automatic recovery is impossible — restore `config.json` from backup or rebuild paths/policy in the panel. If you kept the old config elsewhere, copy it to `%LOCALAPPDATA%\kp-broker\config.json` and prefer absolute paths before starting.

- `database` — KeePassXC vault. Prefer **Overview → Change path** (validates `.kdbx/.kdb4`, existence and non-empty). The sample default `~/.kp-bridge/vault.kdbx` is a placeholder.
- `keepassxc_cli` — `keepassxc-cli` on `PATH` or an absolute path.
- `index_file`, `host`, `port` — optional.
- Runtime state in the same directory: `token`, `master.dpapi`, `audit.log`, `broker.log`; none are committed or packed.
- Relative paths resolve against the config directory; `paths_root` or `KP_WORKSPACE_ROOT` changes the base.
- Environment fallbacks: `KP_BROKER_CONFIG`, `KP_STATE_DIR`, `KP_PORT`, `KP_HOST` (read by both the Host client and the broker process; CLI `--port` wins over `KP_PORT`). `KP_BROKER_DIR` is only used to locate a legacy config during migration.
- Lifecycle (since 0.7.0): the DSH plugin host spawns the broker as a child process holding an IPC pipe. It starts with DSH; when DSH exits or crashes the pipe closes and the broker exits by itself (on Windows, killing the host also ends the child through the OS job object). Plugin HMR and the panel's “Start broker” adopt an already-running DSH-owned broker instead of spawning a second one. On first load of 0.7.0 the plugin removes the legacy `KP-Broker.lnk` login-autostart shortcut; `kp autostart on` is no longer supported. If an old or standalone broker owns the port, the Host tries `/shutdown` before taking over; if it cannot stop, the panel shows an explicit error and never kills a broker owned by another DSH process.
- Upgrade compatibility: if a pre-0.4 Python broker still owns the port after the plugin updates, the Host detects the old version and Overview shows a “Restart broker” hint. Click **Diagnostics → Restart broker** to switch to the native Node engine; do not edit policy or vault path until then (the old process would write the old config). In Standard mode passive auto-unlock (DPAPI/Windows Hello) runs after the HTTP listener starts, so startup probes do not kill a broker waiting for Hello; session-keep mode never auto-unlocks.

The template enables strict host allowlisting, DSH approvals for unknown hosts, 30-minute idle lock and lock-screen/resume auto-lock.

### Broker lifecycle / CLI

```bash
# The DSH plugin starts the broker and it exits with the DSH host process.
# Login autostart is neither needed nor supported; the panel's "Start broker"
# is only a retry if automatic startup failed.
# Standalone run is for debugging/development only (not tied to DSH, never session-keep):
# node lib/broker.js --config "%LOCALAPPDATA%/kp-broker/config.json"
```

In Standard mode the broker auto-unlocks at startup when a DPAPI-remembered master password exists, otherwise it waits for the panel. In session-keep mode every DSH start/restart comes up locked, requires a human unlock, and never writes `master.dpapi`. While DSH is running, calls initiated inside DSH (JMG, lowcode, and other DSH-native flows using `cred_http`/`cred_exec`) can use the loopback broker; after DSH closes those external commands get a broker-not-running error by design. The bundled `lib/kp.js` CLI remains for manual diagnostics and talks to the same loopback API:

```bash
node lib/kp.js status
node lib/kp.js unlock --remember
node lib/kp.js lock
node lib/kp.js forget
node lib/kp.js list
node lib/kp.js http "<entry>" https://api.example.com/me --auth bearer
node lib/kp.js totp "<entry>"
node lib/kp.js audit verify
node lib/kp.js autostart off|status      # inspect/remove the legacy shortcut (on was removed)
```

Passwords in `kp unlock` are hidden or read from `--password-stdin`, never argv. No Python runtime is required; the bundled CLI is not a daemon or an independent launcher.

### Install the plugin from this checkout

Use the DSH **Plugins** manager with the local bundle directory, enable `dsh-credential-bridge`, then open the sidebar key icon. A linked dev profile uses `"dsh-credential-bridge": "link:<checkout>"`.

- Config: `%LOCALAPPDATA%/kp-broker/config.json` (or `KP_BROKER_CONFIG` / plugin `brokerConfig`)
- State directory: `%LOCALAPPDATA%/kp-broker` (or `KP_STATE_DIR` / plugin `stateDir`)
- Runtime: `<package>/lib/broker.js` launched by the current Node/Electron runtime (no Python)
- Port: config `port`, or plugin `port` / `KP_PORT`

Reload the plugin after changing Host/`lib/index.js`; rebuild Client/`lib/client.js` and refresh/reopen the DSH page after UI changes.

## Broker HTTP API (loopback only)

Every call requires `Authorization: Bearer <token>` from the state directory; requests with a browser `Origin` are rejected; binds loopback by default.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Version, lock state, entry count, remembered/unlocked times, idle lock setting, `lock_mode`, and DSH ownership (`managed` / `owner_pid`). |
| GET | `/list`, `/search?q=` | Metadata only (`path/title/username/url/has_totp/allowed_hosts/last_used/use_count`); no notes, passwords or TOTP seeds. |
| GET | `/totp?entry=` | Current TOTP code and seconds remaining (audited). |
| POST | `/http` | Auth none/bearer/basic; header/body placeholders; host policy; response redaction; same-host redirects only. |
| POST | `/exec` | Allowlisted command + `{secret}` or stdin; `argv[0]` is a command key; strict destination parsing + fail-closed policy; redacted stdout/stderr. |
| POST | `/secret` | Release one entry's password to a trusted local consumer (e.g. jdbc-mcp-guard); loopback + bearer + unlocked + entry listed in `security.secret_release_entries` only; fail-closed on audit write failure; audited as `secret-release` without the password; not a DSH tool/CLI verb; disable with `security.allow_secret_release: false`. |
| POST | `/unlock`, `/lock`, `/forget` | Vault lock state and DPAPI remembered copy. In session-keep mode `/unlock` ignores `remember`, never writes `master.dpapi`, and reports `remember_ignored: true`. |
| POST | `/database` | Change the vault path (human panel only): validates, backs up and atomically writes config, locks immediately, clears grants and the DPAPI binding, rebuilds the Vault. The host can persist offline. |
| GET | `/policy` | Live policy/security snapshot plus until-lock grants. |
| POST | `/policy` | Whitelisted policy/security fields only (including `lock_mode`); validates, backs up, atomically writes and hot-reloads; never changes the vault path. Switching to `dsh_session` deletes any remembered master password. |
| GET | `/approvals` | Pending queue, recent decided history and grants. |
| POST | `/approvals/decide` | `once / until_lock / deny`. |
| POST | `/grants/revoke` | Revoke until-lock grants. |
| GET | `/audit?tail=&action=&entry=` | Filtered audit tail (max 1000). |
| POST | `/audit/verify` | Recompute the whole hash chain. |
| POST | `/index` | Rebuild the metadata-only Markdown index. |
| POST | `/mkdir`, `/add`, `/edit`, `/attach` | Optional write endpoints (gated by `write.enabled`), not exposed as DSH tools. |
| POST | `/ssh-load`, `/ssh-clear`; GET `/ssh-list` | Load/clear/list OpenSSH agent keys; private keys go to a temp file and are overwritten before deletion. Not exposed as DSH tools. |
| POST | `/shutdown` | Graceful exit; a managed broker restarted in session-keep mode comes back locked (used by panel restart / upgrade). |

## Configuration fields

- `exec`: command allowlist, extra denied flags/substrings, timeout. Missing deny lists inherit the template (`-v`, `--trace`, `--libcurl`, `-K`, `-E`, `ProxyCommand`, ...). Config-independent minimum denials: curl `-K/--config`, proxy/redirect/target-rewrite/SOCKS/unix-socket options (short-option scanning stops at the first value-taking option, so an attached value like `-dK` is not a false positive); ssh `-J/-F/-D/-L/-R` are hard-denied, `-o` only allows a small safe allow-list (`PKCS11Provider`, `SecurityKeyProvider`, `ProxyCommand/ProxyJump/LocalCommand/HostName/...Forward` and every other unknown keyword fail closed), with `-B/-b/-W/-o/-p/-s` parsed against the exact OpenSSH option table so bind addresses or option values can never be mistaken for the destination; `argv[0]` paths are rejected; mysql/psql/sqlcmd default hosts, DSN hosts and config-redirect options are checked too.
- `security`: `lock_mode` (`standard` default, or `dsh_session` = keep unlocked for this DSH session; the latter forces `idle_lock_minutes`, `lock_on_lock_screen`, `lock_on_resume` and `auto_unlock` to be ignored and never stores or uses a DPAPI master password), `idle_lock_minutes` (default 30; 0=off), `auto_unlock`, `require_hello` (optional Windows Hello), `lock_on_lock_screen`, `lock_on_resume`, failed-unlock threshold and lockout seconds, `allow_secret_release` (default `true`; set `false` to disable the trusted-local-tool `/secret` password release) and `secret_release_entries` (default `[]`; exact entry names/paths allowed to be released to `/secret`; empty means all denied).
- `policy`: `host_enforcement` (`off`/`enforce`), `approve_unknown_hosts`, `approval_mode` (`dsh`/`tk`), `approval_timeout_sec` (5–600), `entry_hosts`, `default_allow_hosts`.
- `http`: timeout and max response bytes.
- `ssh`: `ssh-add`/`ssh` paths and agent lifetime.
- `paths_root` (optional): relative-path base.

Saving policy or vault path refreshes `config.json.bak`; it may contain private paths and is gitignored, never packed.

## Development & tests

```bash
pnpm typecheck          # tsc --noEmit
pnpm build              # esbuild: lib/index.js + lib/client.js + lib/broker.js + lib/kp.js
pnpm test:host          # Host routes + Config schema + runtime + tool contract/smoke
pnpm secret-scan        # vaults, keys, tokens, personal paths, legacy Python artifacts
pnpm test:broker        # pure unit tests + Windows/KeePassXC integration (temp vault/port)
pnpm test               # everything (Windows integration auto-skips on Linux)
```

`tests/broker.test.mjs` covers list/redaction, host policy, HTTP capability and redirect limits, TOTP errors, the Node CLI, audit hash verification (including legacy Python float spelling and tamper localization), approvals/grants/history, idle/session locks, policy save/hot reload, lock/unlock, DPAPI remember/auto-unlock/forget, lockout, XML export metadata parsing and **vault-path switching (lock, DPAPI clear, backup, invalid-path rejection)**. All tests use a throwaway vault, temp state directory and temp loopback ports; never the real vault or port 18765.

`tests/broker-unit.test.mjs` holds pure tests that need no KeePassXC or installed host packages (config defaults and `keepassxc_cli` resolution, SSH option parsing, policy/approval generations, lock cancellation of in-flight work, config reload/rollback, request guard, pack gate) and runs on Linux CI too; 0.7.0 adds assertions that `lock_mode=dsh_session` suppresses idle/lock-screen/resume locks, auto-unlock and DPAPI remembering, ignores `/unlock` `remember`, and restores Standard locking when switched back. `tests/runtime.test.mjs` covers host-side `BrokerClient`/CLI truncated-response handling and `AbortSignal`, plus an isolated "DSH host fixture": the managed broker starts under its host, is adopted (not respawned) across a module reload, survives a `/shutdown` restart owned by the same host, and stops serving when the host is killed abruptly. `tests/tool-contract.test.mjs` verifies all six DSH tools forward `exec.signal`. `tests/broker.test.mjs` stays the Windows+KeePassXC integration suite.

CI runs type/build/unit/secret-scan/pack-check on Ubuntu, and the full broker integration suite on Windows with KeePassXC installed.

The release was also verified in a real browser against an isolated DSH web profile and a throwaway vault: unlock, credentials/TOTP, a real DSH approval card (Escape focus scope, deny, allow once, until-lock grant reuse and revoke), the degraded-status banner, hidden polling pause, out-of-order approvals responses, and credentials scrolling/pagination through 163 entries.

## Limitations

- **Lifecycle boundary (since 0.7.0)**: the broker exists only while its DSH host process does; there is no standalone daemon after DSH closes. AI-initiated calls from inside DSH (JMG, lowcode, other DSH-native flows) work while DSH is open using `cred_http`/`cred_exec`; running `lib/kp.js` manually in a terminal or an external JMG without DSH gets a broker-not-running error. `kp autostart on` was removed.
- **Session-keep tradeoff**: while `lock_mode=dsh_session` is active, screen lock, sleep and long idle periods do not lock the vault. Anyone who can operate DSH on this computer can use credentials within the existing host allowlist/approval policy, so lock manually before leaving. The mode stores no master password, so every DSH close/restart requires a fresh human unlock; it does not change the same-user process trust boundary.
- **Windows-only enhancements**: DPAPI remember/auto-unlock and lock-screen detection (other platforms use manual unlock). Lock-screen detection is best-effort via a persistent PowerShell watcher; resume detection uses wall-clock vs monotonic drift.
- **Not a general vault editor**: the DSH panel does not edit entries; broker write/SSH endpoints remain for compatibility and are not model tools.
- **No browser autofill / web auto-login**: `cred_http` covers API auth; web logins with SMS/QR/CAPTCHA still need a human. Deliberately left for a future project.
- **Redaction is a policy boundary, not a proof**: the broker restricts commands/destinations and redacts results; an agent able to run arbitrary code and read the broker token file is outside the threat model. See [THREAT_MODEL.md](THREAT_MODEL.md).
- **Approvals use polling** (overlay: 4s idle / 1s when pending; approvals tab 2s; hidden pages pause), no SSE; with no DSH page open, unknown-host requests auto-deny on timeout.
- **`cred_totp` codes enter model context** briefly; panel TOTP codes are local-only.
- **Audit hash chain detects tampering, it is not notarization**: someone who can rewrite both logs and broker code can rebuild the chain; verify catches edits/truncation without recomputation.
- **Same-user process isolation is out of scope**: DPAPI and the token file block other Windows users / offline copies; same-user processes can read the token and debug memory. Strong isolation needs another OS account or VM. See [SECURITY.md](SECURITY.md).
- **Desktop approval dialog (`tk` mode)** relies on Windows PowerShell WinForms; unsupported hosts fail closed.

## Security

Read [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md). Do not post real credentials, private vault paths, screenshots with secrets or audit logs in public issues; report vulnerabilities privately via GitHub.

## License

MIT — see [LICENSE](LICENSE).
