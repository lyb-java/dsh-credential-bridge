# dsh-credential-bridge

[![CI](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/lyb-java/dsh-credential-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DeepSeek Harness plugin](https://img.shields.io/badge/DeepSeek%20Harness-plugin-2ea4ff)](https://github.com/lyb-java/dsh-credential-bridge)

**A credential workbench for DeepSeek Harness (DSH): AI can use secrets, never read them.**

A native DSH plugin plus a local Python broker. The broker unlocks a KeePassXC `.kdbx` vault in memory and exposes only *usage* operations: list entry metadata, send an HTTP request, run a whitelisted CLI with a password injected, compute a TOTP code, and read/verify the audit log. The model never receives a password. The DSH panel is where a human unlocks, locks, edits policy, approves unknown hosts, and runs diagnostics.

![Credential bridge workbench](docs/preview.svg)

> Status: `0.3.3` — verified with DSH 0.3.0-rc.2, Node 22+, Python 3.12+, KeePassXC CLI 2.7. Windows is the primary target (DPAPI, lock-screen watcher); the broker also runs on macOS/Linux with manual unlock. See [Limitations](#limitations). `0.2.1` was the security hardening release; `0.3.0` is the native DSH integration pass (locale service, Config schema, host artwork/tokens). `0.3.1` fixed the approval countdown's first frame, `0.3.2` fixed the footer's hard-coded broker port and added marketplace screenshots, and `0.3.3` pins release install links and makes the marketplace assets part of the pack gate. See [CHANGELOG.md](CHANGELOG.md).

## Why

Giving an agent a credentials file means giving it every password. Giving it a reusable broker changes the question from "can the model read the vault?" to "what can the model *do* with the vault, within policy and with an audit trail?"

- **Passwords are use-only**: `cred_http` puts the secret into an auth header inside the broker; `cred_exec` injects `{secret}` into subprocess argv or stdin; the broker redacts secrets (raw, URL-encoded, hex, base64, JSON-escaped, basic-auth header) from everything it returns. No tool returns a password.
- **Human-in-the-loop unlocks**: master password entry exists only in the DSH panel. It never travels through chat, slash-command text, tool arguments, or session logs. Unlocking, locking, remembering, forgetting, and approval decisions are UI-only actions.
- **Policy enforcement lives in the broker**, not just the UI: allowed destination hosts, unknown-host approval with timeout default-deny, idle auto-lock, lock-screen/resume auto-lock, lockout after wrong attempts.
- **Tamper-evident audit**: JSON Lines with `seq` / `prev` / `hash`; `audit verify` reports `first_bad`.
- **Open source and sanitized**: the repo contains no vault, no SSH private keys, no runtime token, no `master.dpapi`, no audit log and no personal `config.json`. See [`scripts/secret-scan.mjs`](scripts/secret-scan.mjs) and [THREAT_MODEL.md](THREAT_MODEL.md).

## Features in the DSH panel

| Tab | What you get |
|---|---|
| **Overview** | Running / locked / offline state, unlock box (with "remember master password" on by default), one-click broker start, statistics, remembered-password time, last unlock time and unlock duration, recent activity, policy summary. |
| **Credentials** | Searchable entry browser (title, username, URL, group path), copy username with "Copied" feedback, per-entry allowed hosts, last-used time and use count. Entries with TOTP configured show the current code and a countdown ring (fetched only while the tab is unlocked; up to 24 entries auto-fetch, others show a button). |
| **Access policy** | Visual form for `host_enforcement`, unknown-host approval and approval surface (`dsh` vs `tk`), idle auto-lock minutes (default 30; `0` = off), lock-on-lock-screen and lock-on-resume toggles, plus per-entry `entry_hosts` tags with add/remove. Saving asks for confirmation, writes `config.json` atomically (keeps a `.bak`), and hot-reloads the broker without dropping the unlocked vault. |
| **Audit log** | Filter by action and entry name, relative timestamps with absolute tooltip, "Load more" (40 → 200), and hash-chain verification with timestamp. |
| **Approvals & grants** | Pending approval requests with countdown ring and decisions, "until lock" grants with one-click revoke, and decided history (once / until-lock / deny / timeout). The frame-wide approval card appears anywhere in DSH, uses Esc = deny, focuses the card (not an allow button), announces itself with a best-effort beep/desktop notification, and auto-denies on timeout or when the vault locks. |
| **Diagnostics** | Self-check of broker state, script/config/token/vault files, DPAPI blob, Python interpreter used to launch the broker, and audit-chain verification. "Restart broker" with confirmation re-reads config and auto-unlocks from DPAPI when available. |

Sidebar key icon carries a status dot: green = unlocked, amber = locked, red = pending approval, grey = offline.

### Human slash commands

- `/cred-status` — report lock state / entry count.
- `/cred-lock` — lock the vault immediately.
- `/cred-unlock` — explain how to unlock; it deliberately **does not accept a master password in command text**. Open the sidebar panel's password field instead.

## Tools exposed to the model

These six tools are usage-only; none can return a password, private key, or TOTP seed.

| Tool | Purpose |
|---|---|
| `cred_status` | Lock state, entry count, whether DPAPI remembers the master password, policy summary. |
| `cred_list` | Search/list entries as `path | username | url` triples only. |
| `cred_http` | **Preferred for HTTP(S)**: broker sends the request itself; password goes into an auth header or `{secret}`/`{username}` placeholders in headers/body; response is redacted. Redirects are off by default; with `follow_redirects=true` only same-host, non-downgrading redirects are followed. |
| `cred_exec` | Whitelisted CLI (`curl`, `ssh`, `mysql`, `psql`, `sqlcmd`): `argv[0]` must be the bare command name (never a path; the broker resolves the executable); `{secret}` in argv or `stdin_secret=true`; output redacted. curl targets (including scheme-less URLs) are strictly parsed; proxy/redirect/destination-rewrite options and ssh jump options are denied; mysql/psql defaults and DSN hosts are policy-checked; when policy is active and no destination can be determined, the call fails closed. |
| `cred_totp` | Current 6–8 digit TOTP code and seconds remaining; never the seed. (The code enters model context — short-lived, but visible to the agent when this tool is explicitly used.) |
| `cred_audit` | Tail the hash-chained audit log or verify the chain. |

Master-password unlock/lock/remember/forget and approval decisions are **not** tools; the agent cannot grant itself authority.

## Requirements

- DeepSeek Harness with bundle support (`>=0.3.0-rc.2 <0.4.0`).
- Node.js 22+ for building the plugin (pnpm 11).
- Python 3.10+ (3.12+ tested) for the broker; standard library only.
- KeePassXC CLI 2.7+ on `PATH`, or an absolute path in `config.json:keepassxc_cli`.
- Windows for DPAPI quick-unlock and lock-screen/resume detection. Other platforms can use manual unlock; they skip DPAPI and Windows-only watchers.
- DSH plugin peer packages `@deepseek-ai/dsh-tools`, `@deepseek-ai/schemastery` and `react` are resolved by DSH at runtime.

## Quick start

### Install from a release (recommended, no build)

1. In DeepSeek Harness open **Plugins → Add plugin**.
2. Paste the release tarball URL `https://github.com/lyb-java/dsh-credential-bridge/releases/download/v0.3.3/dsh-credential-bridge-0.3.3.tgz`, or install the local checkout directory for development.
3. Enable **Credential bridge** (`dsh-credential-bridge`). Its bundle page shows the detail image and the source location.
4. Copy `broker/config.example.json` to `broker/config.json` inside the installed package (or your checkout), set `database` and `keepassxc_cli`, then let the panel start the broker.
5. Open **Credential bridge** in the sidebar and unlock.

The Host `Config` schema declares six optional, volatile row fields: `brokerDir`, `brokerConfig`, `stateDir`, `python`, `port`, `database`. They can be set in the profile's `cordis.patch.yml` row `config:` or through the config editor; defaults and environment fallbacks are listed below.

### From a local checkout

### 1. Clone and build

```bash
git clone https://github.com/lyb-java/dsh-credential-bridge.git
cd dsh-credential-bridge
pnpm install
pnpm build          # writes lib/index.js + lib/client.js
```

### 2. Configure the broker

`broker/config.json` is **gitignored** and never shipped. Start from the safe example:

```bash
cp broker/config.example.json broker/config.json    # PowerShell: Copy-Item
```

Edit at least:

```jsonc
{
  "database": "~/.kp-bridge/vault.kdbx",     // your own KeePassXC database; ~ and env vars are expanded
  "keepassxc_cli": "keepassxc-cli",          // or an absolute path, e.g. C:/Program Files/KeePassXC/keepassxc-cli.exe
  "index_file": "~/.kp-bridge/index.md",
  "port": 18765,
  "host": "127.0.0.1"
}
```

The example enables strict host enforcement, unknown-host approval inside DSH, 30-minute idle lock, and lock-on-lock-screen/resume. Tune them from the panel once your entries' URLs are populated.

Runtime state lives in `%LOCALAPPDATA%/kp-broker` on Windows (or `$XDG`-style `~/AppData/Local/kp-broker` fallback via `os.homedir()`; override with `KP_STATE_DIR`): `token`, `master.dpapi`, `audit.log`, `broker.log`. None of these belong in git.

Path resolution for relative paths in `config.json` is relative to the config file's directory by default; `"paths_root": ".."` or `KP_WORKSPACE_ROOT` can point elsewhere. `~` and environment variables are expanded. `keepassxc_cli` may be a bare command name resolved via `PATH`.

### 3. Start the broker

```bash
python broker/kp-broker.py --config broker/config.json
# or let the DSH panel's "Start broker" button run it in the background
```

On first start it asks for the KeePassXC master password. For normal use unlock from the DSH panel and leave "Remember the master password" checked to store a DPAPI-protected copy (Windows, bound to your Windows user and this vault path). You can also use the CLI:

```bash
python broker/kp.py status
python broker/kp.py unlock --remember
python broker/kp.py lock
python broker/kp.py forget
python broker/kp.py search github
python broker/kp.py http "<entry>" https://api.example.com/me --auth bearer
python broker/kp.py totp "<entry>"
python broker/kp.py audit verify
```

### 4. Install the DSH plugin from this checkout

In DeepSeek Harness, open the **Plugins** manager and install the local bundle from the cloned directory; enable `dsh-credential-bridge`, then open **凭证桥 / Credential bridge** in the sidebar.

For a linked local profile (the way this repo is developed), the profile dependency is `"dsh-credential-bridge": "link:<path-to-clone>"` and the bundle name is `dsh-credential-bridge`. The plugin row id is `dsh-credential-bridge` and its defaults are:

- broker directory: `<package root>/broker`
- config: `<brokerDir>/config.json`
- state dir: `%LOCALAPPDATA%/kp-broker` (or `KP_STATE_DIR`)
- Python: auto-discovered (`config.python` → `KP_PYTHON` → `where`/`py -0p`/PATH, skipping the Microsoft Store stub); set it explicitly if discovery fails.
- port: `config.port` in `broker/config.json`

Plugin row config is optional and can override `brokerDir`, `brokerConfig`, `stateDir`, `python`, `port`, `database` (passed as `--database`). Environment fallbacks: `KP_BROKER_DIR`, `KP_BROKER_CONFIG`, `KP_STATE_DIR`, `KP_PYTHON`, `KP_PORT`.

After changing **Host** code (`src/*.ts`, `lib/index.js`) reload the plugin; after changing **Client** code (`src/client/*`, `lib/client.js`) refresh/reopen the DSH page as needed.

## Broker HTTP API (loopback only)

All endpoints require `Authorization: Bearer <token>` from the state directory, reject browser `Origin` headers, and bind loopback by default.

| Method | Path | Notes |
|---|---|---|
| GET | `/health` | Version, lock state, entry count, remembered/unlock timestamps, idle setting. |
| GET | `/list`, `/search?q=` | Metadata only (`path`, `title`, `username`, `url`, `has_totp`, `allowed_hosts`, `last_used`, `use_count`); no notes/passwords/TOTP seeds. |
| GET | `/totp?entry=` | Current TOTP code and remaining seconds. Audited. |
| POST | `/http` | Auth none/bearer/basic; header/body placeholders; host policy; redacted response. |
| POST | `/exec` | Whitelisted command with `{secret}` or stdin; `argv[0]` is a key resolved to a trusted executable; strict target parsing + fail-closed host policy; redacted stdout/stderr. |
| POST | `/unlock`, `/lock`, `/forget` | Lock state and DPAPI remembered copy. |
| GET | `/policy` | Live policy/security snapshot + until-lock grants. |
| POST | `/policy` | Whitelisted policy/security fields only; validates, backs up, writes atomically, hot-reloads. Never edits vault paths. |
| GET | `/approvals` | Pending queue, decided history (last 30), until-lock grants. |
| POST | `/approvals/decide` | `once` / `until_lock` / `deny`. |
| POST | `/grants/revoke` | Revoke an until-lock grant. |
| GET | `/audit?tail=&action=&entry=` | Filtered audit tail (max 1000). |
| POST | `/audit/verify` | Recompute the whole hash chain. |
| POST | `/index` | Rebuild the metadata-only Markdown index. |
| POST | `/mkdir`, `/add`, `/edit`, `/attach` | Optional broker-side writes (gated by `write.enabled`). Not exposed as DSH tools. |
| POST | `/ssh-load`, `/ssh-clear`, GET `/ssh-list` | Load/clear/list keys in the OpenSSH agent; private keys are only materialized as a transient file and overwritten. Not exposed as DSH tools. |
| POST | `/shutdown` | Graceful stop (used by the panel's restart). |

## Broker configuration reference

`config.example.json` documents every field. Key sections:

- `database`, `keepassxc_cli`, `index_file`, `host`, `port`: paths and loopback address.
- `exec`: command allowlist, denied flags/substrings, timeout. Denied examples include `-v`, `--trace`, `--libcurl`, `-K`, `-E`, and `ProxyCommand`-style hooks. Independently of config, curl proxy/redirect/rewrite options (`-x/--proxy`, `-L/--location*`, `--connect-to`, `--resolve`, unix-socket variants, …) and ssh `-J/--jump` are always denied, and `argv[0]` paths are rejected.
- `security`: `idle_lock_minutes` (default 30; 0 disables), `auto_unlock`, `require_hello` (optional Windows Hello; currently hardware/PIN dependent), `lock_on_lock_screen`, `lock_on_resume`, unlock attempt limit/lockout seconds.
- `policy`: `host_enforcement` (`off`/`enforce`), `approve_unknown_hosts`, `approval_mode` (`dsh`/`tk`), `approval_timeout_sec` (5–600), `entry_hosts` (`{ "entry path or title": ["api.example.com"] }`), `default_allow_hosts`.
- `http`: timeout and max response bytes.
- `ssh`: `ssh-add`/`ssh` paths and agent lifetime.
- `paths_root` (optional): base for relative paths.

`config.json.bak` is overwritten by each policy save. It can contain private paths, so it is gitignored too.

## Development & tests

```bash
pnpm typecheck          # tsc --noEmit
pnpm build              # esbuild: lib/index.js + lib/client.js
pnpm test:host          # Host route contract tests + tool smoke
pnpm secret-scan        # fails on vaults, keys, tokens, private-key blocks, personal paths
pnpm test:broker        # Windows integration suite; set KP_KEEPASSXC_CLI if not on PATH
```

`pnpm test` runs host tests, tool smoke and the secret scan. The broker suite (`tests/test_kp_v2.py`) creates a throwaway `keepassxc-cli` vault in a temp directory, uses a temp state dir and a temp loopback echo server, and never touches a real vault or the production port. It covers list/redaction, host policy, HTTP capability, TOTP error, CLI, audit tamper localization, approvals/grants/history, idle/session locks, config policy save/reload, lock/unlock, DPAPI remember/auto-unlock/forget, lockout and parse export metadata.

CI runs plugin/type/tests/secret scan on Ubuntu, and the Windows broker suite on `windows-latest` with KeePassXC installed.

## Limitations

- **Windows-first extras**: DPAPI remember/auto-unlock and lock-screen/resume watchers are Windows-only (non-Windows: manual unlock, no DPAPI). Lock-screen detection is best-effort; sleep detection compares wall-clock vs monotonic gap. Test the behaviour on your machine.
- **Not a general password manager UI**: no vault editing from the DSH panel. Broker write/SSH endpoints exist for compatibility; they are not exposed as model tools.
- **No browser autofill or automatic web login.** `cred_http` handles API auth; web login with SMS/QR/CAPTCHA remains a human step. This is a deliberately separate future project.
- **Redaction is a policy boundary, not a proof.** The broker only allows whitelisted commands/targets and returns redacted output, but an agent that can run arbitrary code with access to the broker's token file is outside the threat model. See [THREAT_MODEL.md](THREAT_MODEL.md).
- **Approvals are polled** (overlay: 4s idle / 1s while a card is waiting; approvals tab: 2s while open; paused while the page is hidden); there is no SSE. If no DSH page is open, pending approvals auto-deny at timeout.
- **TOTP codes enter model context when `cred_totp` is called** (short-lived); the panel displays codes locally for the human user.
- **Audit hash chain is tamper-evident, not external notarization**: someone with write access to both the log and broker code can rewrite the whole chain. Verification catches edits/truncations that don't recompute the chain.
- **Same-user process isolation is out of scope**: DPAPI and the token file protect against other Windows users/offline disk reads; a same-user process can read the token file and memory, or attach a debugger. Full isolation needs a separate OS account/VM. See [SECURITY.md](SECURITY.md).

## Security

Please read [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md). Never open public issues with real credentials, vault paths, screenshots containing secrets, or audit logs. Report vulnerabilities through GitHub private vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE).
