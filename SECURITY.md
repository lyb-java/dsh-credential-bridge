# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.1+ | Yes |
| 0.2.0 | No — upgrade (see CHANGELOG 0.2.1 security fixes) |
| < 0.2 | No |

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** for `lyb-java/dsh-credential-bridge` (repository **Security → Report a vulnerability**). Do not open a public issue, discussion, or pull request containing exploit details, real credentials, vault paths, tokens, audit logs, or screenshots of them.

Include, at a minimum:

- affected version / commit and platform (Windows version, DSH version, Node runtime, KeePassXC CLI);
- a minimal reproduction using **throwaway** vaults and credentials only;
- the security property you believe is violated (e.g. "a `cred_*` tool can return a password");
- any log lines with secrets redacted.

I aim to acknowledge reports within a few days, agree on a disclosure timeline, and credit reporters unless they prefer otherwise. This is a personal open-source project; no bug bounty is offered.

## Hard rules for this repository

- **Never commit real secrets or secret-bearing artifacts.** That includes `.kdbx` vaults, SSH private keys (`*.key`, `*.pem`, `*.ppk`, …), `token`, `master.dpapi`, `audit.log*`, `broker.log`, `.env*`, and any `config.json` (runtime config lives in the per-user state directory and can contain private vault paths and command paths). `.gitignore` excludes them; `.github/workflows/ci.yml` runs `node scripts/secret-scan.mjs`.
- The secret scan lists tracked + untracked-but-not-ignored files and fails on forbidden filenames, private-key blocks, common provider token formats, and personal workspace/user-profile paths. It is a guard, not a proof; review `git status` and `git diff --cached` before pushing.
- **Tests use throwaway vaults.** `tests/broker.test.mjs` creates its own `keepassxc-cli` database with synthetic passwords in a temp directory, a temp state directory and a temp loopback echo server. It must not be pointed at a real vault. `KP_KEEPASSXC_CLI` selects the CLI binary only. `tests/broker-unit.test.mjs`, `tests/tool-contract.test.mjs`, `tests/runtime.test.mjs` and the host-route/config tests use only temp fixtures and never touch a vault.
- **No real credentials in issues, discussions, PRs, screenshots or docs.** Use placeholders (`<entry>`, `https://api.example.com`, `vault.kdbx`).
- Reporters: do not attach a real vault or dump the broker process.

## Security design summary

The detailed model is in [THREAT_MODEL.md](THREAT_MODEL.md) (Chinese: [THREAT_MODEL.zh-CN.md](THREAT_MODEL.zh-CN.md)). In short:

- Model-facing tools are usage-only. Passwords, private keys and TOTP seeds are never returned by `cred_status`, `cred_list`, `cred_http`, `cred_exec`, `cred_audit`; `cred_totp` returns only a short-lived code and is audited.
- The master password is entered only in the DSH panel's password field and travels only browser → DSH Host (loopback) → broker. Slash commands do not accept it. It is never written to the audit log, tool arguments or session context by this plugin.
- Unlock / lock / remember / forget / approval decisions are human-only operations (DSH UI or local human CLI `kp`); there is no agent tool to grant authority and slash commands never accept the master password.
- Broker routes are loopback-only, require the state-dir bearer token, reject browser `Origin` headers and apply same-origin/non-GET checks at the DSH Host layer (`connection.admit`, same-origin POST, malformed-JSON rejection). Missing host auth fails closed (HTTP 503).
- Host allowlisting and unknown-host approvals are enforced in the broker at the point of use. `until_lock` grants are in-memory, listed in the panel, revocable, and cleared on lock/timeout/config vault change/process exit. Approval timeouts, lock, or no page open default-deny.
- `cred_exec` is restricted to configured command basenames; `argv[0]` must be a bare allowlisted command name (no paths/drive letters/separators) and the broker resolves the executable from trusted configuration/PATH. Dangerous flags/substrings (verbose, trace, libcurl, config-file flags, ProxyCommand/ProxyJump-style hooks, shells/interpreters) are denied. Curl proxy/redirect/destination-rewrite/SOCKS/unix-socket options and ssh jump options are denied in code regardless of config. Curl targets (including scheme-less URLs) are strictly parsed; policy-enabled `cred_exec` calls with no determinable destination fail closed; mysql/psql defaults and DSN hosts are checked. `cred_http` is preferred for HTTP(S).
- `cred_http` redirects are off by default. If `follow_redirects` is requested, only same-host, non-downgrading redirects are followed; cross-host redirects are refused and audited.
- Redaction covers raw/URL/hex/base64/JSON variants and derived auth headers, but is data-loss-prevention, not a formal information-flow proof.
- Audit records are hash-chained and `audit verify` reports `first_bad`; the chain is tamper-evident, not externally anchored. Same-user processes are inside the trust boundary (see threat model).
- The HTTP metadata API never exposes entry notes (the legacy `?notes=1` query is ignored), passwords, private keys or TOTP seeds.
- A launch-time `--database` runtime override is preserved across policy saves/hot reloads (does not silently lock or switch vaults). The deprecated pre-0.4 plugin `Config.database` override is migrated once into broker config and then ignored; the panel vault-path editor is authoritative afterwards.
- DPAPI and the Windows lock-screen/resume watchers are optional, Windows-only conveniences; DPAPI binds to the current Windows user plus the normalized vault path. Same-user processes and administrators can still access memory/DPAPI; use a separate account or VM for hard isolation. `security.lock_mode: "dsh_session"` disables all automatic locks for the DSH run and never stores/uses a DPAPI master password; it trades availability for lower lock friction while DSH is open.
- Since 0.7.0 the broker is a child process of the DSH host with an IPC lifetime pipe (exits with DSH, including abrupt host death) and the legacy Windows login-autostart shortcut is removed on first load. There is no standalone broker after DSH closes; external CLI/JMG calls made outside a DSH session will be refused.
- The broker, CLI and Windows helpers are native TypeScript/Node bundled into `lib/broker.js` / `lib/kp.js`; there is no Python broker or Python dependency. Legacy hash chains are verified with original numeric lexemes so older logs remain verifiable.

## Hardening checklist for users

- Start from `broker/config.example.json` (strict host enforcement, DSH approvals, 30-minute idle lock, lock-on-lock-screen/resume) and verify entry URLs are populated before connecting real credentials.
- Keep `%LOCALAPPDATA%\kp-broker\config.json` (or the overridden state-dir config), the vault, `token`, `master.dpapi`, `audit.log` and `broker.log` out of backups/shares where only the vault should be protected; remember the token file grants broker API access to anyone who can read it as your user.
- Use a dedicated KeePassXC database with only the entries needed by DSH if you want tighter scoping.
- Prefer `cred_http` over `cred_exec`; never add shells/interpreters or verbose/debug flags to `exec.allowed_commands`.
- Lock and review the audit chain after sensitive tasks; revoke `until_lock` grants when done. If you enable session-keep mode, lock manually before leaving the computer, since screen lock/sleep/idle will not lock it during the DSH run.
- Run `pnpm secret-scan` before any push and verify `git status --short` / `git diff --cached --stat`.
- Upgrade DSH, Node, KeePassXC and dependencies promptly; review lockfile and CI results for this repo.
