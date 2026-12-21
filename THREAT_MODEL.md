# Threat model

This document describes what `dsh-credential-bridge` protects, what it does not protect, and the assumptions behind those claims. It is intentionally conservative: the project's core promise is *the model never receives a password*, not "the machine is impenetrable".

## Assets

1. **Master password** — unlocks the KeePassXC `.kdbx`. It exists in broker memory while unlocked (JavaScript strings/buffers can only be logically cleared, not guaranteed physically wiped); optionally a DPAPI-encrypted copy exists at `%LOCALAPPDATA%/kp-broker/master.dpapi` when the user opts in.
2. **Entry secrets** — passwords, TOTP seeds, SSH private keys stored in the kdbx, and API tokens or session secrets derived from them.
3. **Broker authority** — the bearer token file (`token`), the unlocked broker process, and accumulated in-memory grants (`until_lock` host approvals).
4. **Integrity evidence** — the audit log hash chain and its verification result.

## Actors and trust boundaries

| Actor | Position | Trust |
|---|---|---|
| The AI model / tool caller | Sends `cred_*` tool calls and reads their results | **Untrusted for disclosure.** It must be able to *use* credentials under policy but never obtain their plaintext. |
| The human user | Types the master password in the DSH panel, approves unknown hosts, edits policy; may also run `kp unlock/remember` locally in a terminal | Trusted. The master password is never accepted as a CLI argument; these are human entry points, not AI tools or slash-command arguments. |
| DSH Host (Node) | Mediates panel routes and tool calls over loopback to the broker | Trusted local component, with a small attack surface: admits only authenticated, same-origin POSTs; never returns passwords; does not log request bodies. |
| Broker process (Node) | Holds the master password while unlocked, calls `keepassxc-cli`, executes whitelisted tools/HTTP | Trusted code. Its memory and process are part of the trust boundary. |
| Other local processes running as **the same Windows user** | Can read `%LOCALAPPDATA%\kp-broker\token`, attach to the broker, read `config.json`, etc. | **Inside the user's security boundary.** Not defended by DPAPI/token; see "Non-goals". |
| Other Windows users / offline disk reader / remote network attacker | Do not have the user's DPAPI scope, token file or a loopback path | Outside. DPAPI scope, loopback binding and bearer auth apply. |

The DSH Web UI connects over `connection.admit`-authenticated, same-origin POST requests. The brokered plugin routes reject missing authentication (fails closed), cross-site requests (`sec-fetch-site`/`Origin` check), non-POST methods and malformed JSON. Password input is sent only from the browser to the Host route and then to the broker over loopback, or entered locally by a human via hidden input / `--password-stdin` for `kp unlock/remember`; it is never written to tool arguments, logs, audit records or session events. The Host forwards it in memory and returns only `{ok, locked, remembered}`.

## Guarantees (intended)

- **No model-facing tool returns a password, SSH private key or TOTP seed.** `cred_list` returns entry metadata only. `cred_status` returns counts/flags. `cred_exec` and `cred_http` return redacted results. `cred_totp` returns a short-lived code by design (documented, audited).
- **Master password never enters conversation context.** Slash commands deliberately do not accept it; `/cred-unlock` only points to the panel.
- **Redaction is applied by the broker to what it returns.** Variants covered: raw secret, base64, base64url, URL quote/quote_plus, JSON-escaped, hex, and derived strings that contain a secret (e.g. `user:password` passed to curl, Basic auth header). This is best-effort data loss prevention, not a cryptographic impossibility: new encodings could evade pattern replacement, so the broker also constrains *which programs and destinations* can be used.
- **Host policy is enforced at the point of use.** Each entry allows its URL host plus `policy.entry_hosts` and `default_allow_hosts`. Unknown hosts are denied or require human approval according to policy. `until_lock` grants are in-memory, visible in the panel, individually revocable, and cleared on lock, config reload that changes vault, or process exit (there is no independent TTL; an approval timeout only denies that one request).
- **Command execution is a key, not a path (fixed in 0.2.1, completed in 0.4.x).** `cred_exec`'s `argv[0]` must be a bare allowlisted command name; paths/drive letters/separators are rejected and the broker resolves the executable from trusted `command_overrides`, an explicitly allowlisted absolute path, or `PATH`. curl targets—including scheme-less URLs, `--url`, multiple URLs and `{secret}` query placeholders—are parsed strictly; proxy/redirect/destination-rewrite/SOCKS/unix-socket and `-K/--config` options are denied in code independently of config (short-option scanning stops at the first value-taking option). ssh is parsed against the exact OpenSSH option table (`-B/-b/-c/-D/-E/-e/-F/-I/-i/-J/-L/-l/-m/-O/-o/-P/-p/-Q/-R/-S/-W/-w`), so bind addresses never masquerade as the destination; `-J/-F/-D/-L/-R` are hard-denied, and `-o` is allow-listed to a small safe set (unknown directives, `PKCS11Provider`, `SecurityKeyProvider`, `ProxyCommand/ProxyJump/LocalCommand/HostName/...Forward` etc. all fail closed independently of config); `-W host:port` adds its target to the host-policy check. mysql/psql default hosts and DSN/URI/conninfo hosts and sqlcmd `-S` hosts are policy-checked. With host enforcement or approval enabled, a call with no determinable destination fails closed.
- **Redirects stay on the approved host.** `cred_http` does not follow redirects by default; when explicitly requested, only same-host, non-downgrading (no HTTPS→HTTP) redirects are followed. Cross-host redirects are refused and audited. Entry notes are never returned by the metadata API (the legacy `?notes=1` parameter is ignored).
- **Authority is bound to the unlock generation.** Every lock increments the Vault epoch. Host lookups and approvals capture the epoch when they start; if the vault was locked, switched or re-unlocked by the time they resolve, the request is denied and no `until_lock` grant is recorded. Locking clears grants, denies pending approvals and aborts in-flight `keepassxc-cli`/allowlisted commands/HTTP work (in-flight requests are cancelled; JavaScript GC cannot be forced to wipe old strings immediately).
- **Approval is human-only and fail-closed.** The overlay/panel decisions call `/approvals/decide`; the AI has no tool for it. Escape denies only when focus is inside the card (it is not a document-wide shortcut); initial focus is on the card, not an allow button; a timeout, lock, vault switch or missing page auto-denies. If `approval_mode` is not `dsh` while approval is enabled, requests use the built-in desktop PowerShell WinForms dialog instead (unsupported hosts fail closed); the panel warns about the mismatch.
- **Unlock is explicit; clearing is logical.** After the user locks or the lock timeout fires, the broker clears the master-password reference and cache and aborts in-flight work; usage endpoints return HTTP 423 until the user unlocks (or a restart uses the remembered DPAPI copy: that is the user's earlier explicit opt-in). JavaScript runtimes cannot guarantee physical memory erasure (GC, paging and runtime copies are outside our control), so only logical clearing is claimed. Wrong passwords are rate-limited and locked out after configured attempts.
- **Audit entries are hash-chained.** Each record includes `seq`, `prev`, `hash` over the record body. `audit verify` recomputes the chain and reports `first_bad`. Truncation at the end is not discovered by this check (the chain itself has no external anchor); losing the tail looks like a shorter log. The chain is tamper-evident, not tamper-proof for someone who can also rewrite the whole file.
- **Optional lock triggers.** Idle lock measures broker activity (health/approval/policy polls do not count). Lock-on-lock-screen probes the Windows input desktop; lock-on-resume compares wall-clock elapsed vs monotonic elapsed. Both are best-effort; test your environment.

- **Controlled local password release (jdbc-mcp-guard integration, 0.5.0).** `POST /secret` returns one entry's password only over loopback with the correct bearer token and an unlocked vault. It is not a model tool, slash command or `kp` subcommand. Audit records `action:"secret-release"` with entry, consumer, connection, host and result — never the password. Disable with `security.allow_secret_release:false`. This serves human-configured trusted local tools (e.g. a jdbc-mcp-guard connection) and does not weaken the "six model tools never return passwords" guarantee; same-user processes that can read the token are already inside the same trust boundary.

## Non-goals / not defended

- **Same-user malicious processes and administrators.** They can read the token file, inspect `config.json`, dump broker memory, use the broker API as the user, or modify the audit log and recompute the chain. DPAPI protects at rest against other accounts/offline copies, not against code running as you. If you need real isolation, run the broker under a separate Windows account or VM with ACL separation (see the broker README/AGENTS notes in your own deployment).
- **Malware, keyloggers, screenshots, and shoulder-surfing** while you type the master password in the panel.
- **Browser autofill/automatic web login.** There is no browser extension or password-field filling. The agent cannot log into arbitrary web apps with this project. (Providing a credential to an API via `cred_http` is supported.)
- **Protecting data from the destination you send it to.** If the agent is permitted to send a secret to a host, that host receives it by design. Host allowlists should be configured before enabling enforcement/approval. The example config starts strict.
- **Malicious or compromised KeePassXC CLI, Node runtime, DSH, PowerShell, or OS.** These are dependencies in the trusted computing base.
- **Arbitrary command execution.** The broker restricts `cred_exec` to configured commands, rejects dangerous flags/substrings, and prevents shell/interpreter use by default. An allowed command can still have its own dangerous options; review your allowlist and keep the defaults.
- **Local-file reads by allowlisted CLI clients.** `cred_exec` runs curl/ssh/db clients as the broker's OS user. Flags that read local files (for example curl `-T/--upload-file`, `--data @file`, `-F name=@file`) can send files readable by that user—including `token` or `config.json`—to an *allowed* host. Host policy constrains the destination, not which local files a permitted client may read; that is part of the same-user trust boundary. Expose only commands/options you need (or use a separate OS account/VM for stronger isolation).
- **Unlimited exfiltration through allowed tools.** A model could intentionally encode a secret in a request to an allowed host if it could read the secret in the first place (it cannot through tool outputs) or trick a whitelisted command. Redaction is defense-in-depth, not a formal information-flow proof.
- **Anchored/tamper-proof audit logs.** No remote append-only store/WORM is included.

## Cryptography and storage

- **Vault:** KeePassXC `.kdbx` encryption and KDF are used through `keepassxc-cli`. The broker never exports or logs the password field; `export -f xml` output is parsed in memory and Password is skipped; `has_totp` is a boolean only.
- **DPAPI:** Windows `CryptProtectData` current-user scope, with extra entropy bound to the normalized absolute vault path; optional and off unless the user chooses "Remember the master password" / `kp unlock --remember`. Anyone with the same Windows account or administrator access can decrypt it; DPAPI does not defend a compromised logged-in session. The file is gitignored and never returned by the UI; diagnostics expose only existence/timestamp.
- **Bearer token:** random 32-byte URL-safe token stored in the state dir (`token`), checked with constant-time compare. Loopback binding + `Origin` rejection + Host allow are extra defenses. The Host reads it server-side only; it never reaches the browser or model.
- **Audit log:** JSONL in the state dir, hash-chained; no passwords or private keys are intentionally written. Entry names, host names, argv placeholders and status codes are recorded.

## Operational guidance

1. Use the panel's **Remember** option only on a machine/account where you accept DPAPI's same-user tradeoff.
2. Prefer the example configuration's strict policy; add hosts via entry URLs or the per-entry allowlist rather than disabling enforcement.
3. Review **Approvals & grants** after allowing anything `until_lock`; revoke when done, and lock when finished.
4. Verify the audit chain periodically; inspect unexpected `exec`/`http` entries.
5. Do not paste real secrets or screenshots of vault paths into issues, chats, or test fixtures. `pnpm secret-scan` runs on tracked/untracked non-ignored files and must stay green before every push.
6. Treat test artifacts as public: use a throwaway kdbx with throwaway passwords only (the Node suite creates these in a temp dir).
