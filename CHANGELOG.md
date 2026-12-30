# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.8.1] — 2026-12-30

### Fixed

- **Keep-unlocked session mode still locked on screen lock** — with `security.lock_mode: "dsh_session"` the broker's PowerShell lock-screen watcher was started whenever `lock_on_lock_screen` was true and its callback called `lockNow("session-lock")` directly, bypassing `Broker.checkSessionGuards()`. The watcher now starts only in Standard mode (`Broker.shouldWatchLockScreen()`), and lock-screen callbacks go through `Broker.lockOnLockScreen()`, which re-checks the live config so a queued event or a hot switch to `dsh_session` can never lock the vault. `lib/broker.js` rebuilt.

### Tests

- `tests/broker-unit.test.mjs` asserts `dsh_session` disables the desktop lock watcher, ignores a residual lock-screen event without locking, and restores both after switching back to Standard.

## [0.8.0] — 2026-12-28

### Added

- **DSH 0.4.0-rc.1 support (0.3.x kept)** — `engines.dsh` is now `>=0.3.0-rc.2 <0.5.0-0`, and the `@deepseek-ai/dsh-tools` peer range accepts 0.3 and 0.4. The Host binds the Web authentication sub-service through `connection:authentication` on 0.4 and falls back to `connection.authentication` on 0.3 (`src/auth-context.ts`), so `/api/dsh-kp-bridge/*` keeps using `connection.admit()` on both lines. Verified against real 0.4 packages: `Config` schema parsing, all six `cred_*` tools through 0.4 `defineTool`/`tools.register`, `cred-status`/`cred-lock`/`cred-unlock` commands, and route registration. Also booted the packed 0.8.0 tarball in isolated DSH 0.3.0-rc.5 and 0.4.0-rc.1 Web hosts (separate `DSH_HOME`, test state dir and port): the Host loaded, the Client bundle was listed in the boot graph and served, `POST /api/dsh-kp-bridge/status` returned 200 through `connection.admit()`, and the broker started as a child of the DSH host on both lines. Broker lifecycle, credential protocol, `/secret` allowlist and lock modes are unchanged.
- `tests/auth-context.test.mjs` pins the 0.3 dotted-key path, the 0.4 colon-key path (including the compatibility shim firing both keys), disposal rebinding, and thrown-key fallback.

## [0.7.2] — 2026-12-23

### Fixed

- **空闲自动锁定关闭后仍会锁定的可见性** — 标准模式下 `idle_lock_minutes=0` 只关闭空闲定时锁，锁屏与睡眠唤醒的自动锁定由 `lock_on_lock_screen` / `lock_on_resume` 独立控制；此前界面概览和 `cred_status` 只显示空闲锁为“关闭”，容易误以为全部自动锁定已关闭。现在概览页与访问策略页单独展示锁屏/唤醒开关，空闲为 0 但其余开关仍开启时给出醒目提示，`cred_status` 也会列出全部自动锁定触发条件。未改变 `dsh_session` 或任何锁定的执行语义。

## [0.7.1] — 2026-12-22

### Fixed

- **Windows timeout/abort no longer blocks the broker event loop for ~2.5s** — `runProcess` previously ran `taskkill /T /F` through synchronous `spawnSync` (2.5s timeout), so timing out or aborting a credential command stalled every concurrent broker HTTP request and made the process-timeout unit test take ~2.5–3.1s on loaded machines (seen as a failure on this Windows host where the suite asserts <3s). `taskkill` is now spawned asynchronously (unref'd, errors ignored), with a direct `child.kill()` fallback after 250ms; the timeout test settles in ~0.5s and keeps the same `rc=124` / `rc=130` contract. `lib/broker.js` rebuilt.

### Tests

- Full local suite: 42 tests, 41 passed / 1 failed before the fix (the Windows timeout-settle assertion at 3058ms vs <3000ms), re-run after the fix to confirm green; timeout case re-checked in isolation (541ms).

## [0.7.0] — 2026-12-22

### Added

- **Session-keep unlock mode (`security.lock_mode: "dsh_session"`)** — the panel's Access policy page now has an **Unlock lifetime / lock mode** selector. Standard (default) keeps the existing idle (30 min), lock-screen and sleep/resume auto-locks. Selecting **Keep unlocked for this DSH session** stores `dsh_session` and, once the human unlocks, keeps the vault unlocked until a manual lock, a vault switch, or DSH exit/restart: idle time, screen lock and sleep/resume never auto-lock in this mode. The mode never stores or reads a DPAPI-remembered master password; switching to it deletes any existing `master.dpapi`, `/unlock` ignores `remember` (response `remember_ignored: true`), `/unlock` never writes a blob, startup does not auto-unlock, and every DSH start/restart begins locked and requires a fresh human unlock. The Overview page shows a persistent amber "Unlocked for this DSH session" notice and header badge while active; idle/lock-screen/resume controls remain stored but are disabled in the UI while session-keep is active and work again after switching back to Standard. Switching modes is audited as a policy save.
- **Broker lifecycle is owned by the DSH host process** — plugin activation auto-starts the bundled broker as a non-detached child holding an IPC pipe (with PATH/Electron Node fallback as before). When DSH exits or crashes, the pipe closes / the child is terminated with the host, so the broker cannot keep serving after DSH is gone. Plugin HMR/module reload and the panel's Start broker adopt an already-running broker owned by the same DSH process instead of spawning a second one. A broker owned by a different live DSH process is never preempted or killed. Legacy/standalone brokers and older engine versions are shut down via `/shutdown` and replaced by a DSH-owned process; failures surface as an explicit panel error. The old Windows login-autostart shortcut (`KP-Broker.lnk`) is removed on first load, and `kp autostart on` is retired (status/off remain for cleanup).
- `/health` now reports `lock_mode`, `managed`, and `owner_pid`; `/policy` snapshots and patches expose `lock_mode` (validated as `standard` or `dsh_session`). Managed shutdown releases the IPC channel so the process actually exits before a restart or replacement.

### Changed

- **Broker engine version 3.2.0** — the Host replaces pre-0.7 workers on startup/restart.
- Broker config defaults, `broker/config.example.json`, the Host Config snapshot, README (English/Chinese), SECURITY, THREAT_MODEL (English/Chinese) and tests now document the two lock modes and the DSH-owned lifecycle boundary: while DSH runs, DSH-initiated JMG/lowcode/release calls can use the broker; after DSH closes there is no standalone broker, and `kp.py` remains only an HTTP client compatibility shim.

### Tests

- Pure broker unit tests verify `dsh_session` suppresses idle/lock-screen/resume locks, returns no auto-unlock master, rejects DPAPI remembering, ignores `/unlock` `remember`, deletes a stale blob when the mode is enabled, reports health/policy fields, validates unknown modes, and restores Standard locking after switching back.
- `tests/runtime.test.mjs` adds an isolated DSH-host fixture: a managed broker starts under its host (`owner_pid` = host PID), stays locked at startup in session-keep mode even with a stale DPAPI blob present, is adopted rather than respawned across a module reload, restarts via `/shutdown` still owned by that host, and stops serving within seconds after the host is killed abruptly without any `/shutdown`.
- Runtime/broker integration version expectations updated to 3.2.0.

### Notes

- Session-keep lowers friction while DSH is open but also lowers security during that run: screen lock, sleep and idle do not lock the vault. Anyone able to operate DSH on this computer can use credentials within the existing host allowlist/approval policy. Lock manually before leaving, and keep Standard mode where that tradeoff is not acceptable.
- Released on top of the already-published 0.6.0 (`/secret` per-entry allowlist hardening).

## [0.6.0] — 2026-12-22

### Changed

- **`POST /secret` now requires an explicit per-entry allowlist.** New `security.secret_release_entries` (default `[]` = deny every entry) lists the exact vault entry names/paths whose passwords may be released to trusted local consumers. This is a deliberate breaking tightening of 0.5.0's global switch: operators must opt in only the database entries that `jdbc-mcp-guard` should read. Denials are audited as `secret-release` with `error: "not-allowlisted"`.
- **Credential release fails closed on audit failure.** `AuditLog.append`/`Broker.audit` now report success; `/secret` returns HTTP 500 and no password when the success audit record cannot be written. Other endpoints keep their existing best-effort audit behavior.
- **Threat model clarified**: `consumer`/`connection`/`host` are self-reported metadata, not authentication; the per-entry allowlist is the authorization boundary.
- Regression coverage: existing `/secret` unit test now exercises allowlist allow/deny, empty-list denial, and audit-failure fail-closed (still no password in the audit log).

## [0.5.0] — 2026-12-21

### Added

- **Optional database-password integration for jdbc-mcp-guard**: the broker now exposes an internal `POST /secret` endpoint (loopback + bearer token + unlocked vault) returning the password for one entry to a trusted local consumer. It is deliberately **not** a DSH tool, slash command or `kp` CLI subcommand, so the six model-facing tools still never return passwords. Each release is audited as `secret-release` with entry/consumer/connection/host/result and never includes the password. Set `security.allow_secret_release: false` to disable the endpoint; existing configs inherit `true` from the merged defaults. Broker engine version bumps to `3.1.0` (the Host asks to restart an older worker).
- Regression coverage: pure broker unit test covers `/secret` auth, disabled mode, locked vault (423), `Cache-Control: no-store`, and confirms the password never enters the audit log.

## [0.4.1] — 2026-12-21

### Fixed

- **Fresh installs with the default bare `keepassxc_cli: "keepassxc-cli"`**: `loadConfig` no longer resolves a bare command name against the config directory (which produced a nonexistent `<stateDir>/keepassxc-cli`); only path-like values (`./`, `~`, `%VAR%`, drive paths, ...) are resolved, otherwise the command is looked up on `PATH`. Missing config sections now inherit the same strict defaults as `broker/config.example.json` instead of a looser shadow set.
- **SSH option parsing bypass**: `extractDestinationsStrict` now uses the exact OpenSSH value-option table (`-B`, `-b`, ...), including attached values and flag clusters, so `-B/-b` bind addresses and `-o` values can never be mistaken for the destination; `-s` is correctly a flag. Unknown options fail closed. `-J/-F/-D/-L/-R` are hard-denied in code; `-o` is allow-listed to a small set of safe directives (unknown keywords, `PKCS11Provider`/`SecurityKeyProvider`/`ProxyCommand`/`HostName`/`...Forward` etc. fail closed); `-W host:port` adds its target host to policy checks.
- **Exec deny lists could be disabled by omission or `[]`**: code-level minimum denials now cover curl `-K/--config`, proxy/redirect/target-rewrite options, and the ssh subset above regardless of config. Missing `exec.denied_flags`/`denied_substrings` inherit the template defaults. Curl short-option detection now stops at the first value-taking option, so ordinary attached values such as `-dK` / `-dKEY=abc` are not mistaken for `-K`.
- **Lock and authority races**: every `Vault.lock()` increments its epoch, aborts tracked `keepassxc-cli`/allowlisted-command/outbound-HTTP/ssh-agent work, and in-flight `secret()`/`runWithSecret()` calls now reject instead of returning a password or spawning after lock. A vault switch also cancels work on a previous `--no-password` key-file vault (without claiming it became locked). Cancellation force-kills the child process tree (`taskkill /T /F` on Windows, POSIX process group + SIGKILL escalation) and waits for it to exit instead of settling on a fire-and-forget `kill()`; `ssh-add`/`ssh-list`/`ssh-clear` and desktop approval PowerShell children are covered too. Host authorization and approvals capture the unlock epoch/vault object; a lock, vault switch or lock→re-unlock during the lookup/approval denies the request and never records `until_lock`. Background DPAPI/Hello auto-unlock is skipped if the user locked (and possibly re-unlocked) while it was waiting.
- **Half responses**: `BrokerClient.call`, the CLI HTTP client and broker-side outbound HTTP now handle `aborted`/`error`/`close` without waiting forever; the broker also aborts `/exec` children and `/http` requests when the caller disconnects.
- **DSH contract**: `engines.dsh` is declared at the package top level (not under `dsh.engines`), and all six `cred_*` tools accept `exec.signal`, forward it through `BrokerClient.call`/`status`, and return a cancelled result when aborted. A cancelled request also aborts broker-side `/exec` children and `/http` requests and withdraws its pending DSH approval (desktop `tk` dialog children are killed too) instead of leaving the card live until timeout.
- **UI**: the approval card only reacts to Escape while focus is inside the card; Approvals tab polling is sequence-guarded, non-overlapping, stops while hidden and refreshes immediately on return; the page header shows a global degraded banner and never a stale green state when status refresh fails. The workbench is now a bounded scroll container (`height: 100%; overflow-y: auto`), so long tabs — especially the credentials list — scroll inside DSH's clipped main panel and the “Show more” pagination footer is reachable for all entries. A page mounted while hidden defers its initial approval requests until it becomes visible.
- **Locked-vault HTTP semantics & cancellation**: exec/http authorization failures caused by a lock or vault-generation change now return 423 instead of a policy 403, so DSH tools show the unlock prompt rather than a misleading policy-denial hint. Cancelled `/exec` requests exit without recording a spurious error or writing a 500 to a closed socket.
- **UI accessibility**: the unlock forms now include a hidden username field and `autocomplete="current-password"`, so Chromium no longer logs its password-form accessibility warning.
- **Packaging gates**: `pack-check` now requires every packed path to match an explicit allow-list (in addition to forbidden-name rules), covering `src/leak.kdb`, `src/id_rsa`, `src/config.json`, `.kdbx-wal`, `.keyx`, etc.; secret-scan and the release tar grep learned the same sensitive names, and `.gitignore` ignores SSH key file names.
- **Tests**: added `tests/broker-unit.test.mjs` (19 pure broker tests that run without KeePassXC, including config/SSH parsing, authority epochs, approval cancellation, lock/key-file-switch cancellation, sshLoad post-lock guard, process-tree timeout, curl value-option parsing, locked-vault 423 responses and pack gate) and `tests/tool-contract.test.mjs`; `test:broker` and both CI jobs run them. BrokerClient/CLI truncated-response and AbortSignal regressions live in `tests/runtime.test.mjs` (host job), so the broker-only CI job stays independent of host plugin packages. `tests/config-schema.test.mjs` asserts the top-level `engines.dsh` contract. Real-browser regression against an isolated DSH web profile covers unlock, credentials/TOTP, the approval card (Escape focus scope, deny/allow once/until-lock/grant reuse/revoke), the degraded-status banner, hidden polling pause and out-of-order polling responses, plus credentials scrolling and 50→100→150→163 pagination with 163 entries.
- **Docs**: corrected threat-model statements (logical vs physical clearing, epoch-bound authority instead of an "authority lock", no grant TTL, Escape scope, CLI unlock vs AI tools), README DSH upper bound, environment fallback notes and migration limitation when an old package directory was already deleted. `CHANGELOG` 0.4.0 no longer both claims and denies deprecated Config fields.

## [0.4.0] — 2026-12-19

### Changed

- **Native Node/TypeScript broker engine (no Python runtime)**: the broker, HTTP surface, vault access, DPAPI/Hello/lock-screen Windows helpers, and the `kp` CLI are now implemented in TypeScript under `src/broker/` and `src/shared/state.ts`, bundled to `lib/broker.js` and `lib/kp.js`. The DSH Host launches the engine with the current Node/Electron runtime (Electron uses `ELECTRON_RUN_AS_NODE=1`, with a PATH `node` fallback). `keepassxc-cli` is the only external runtime tool. Python sources, tests and packaging entries were removed.
- **Config moved to the per-user state directory**: a fresh install uses `%LOCALAPPDATA%/kp-broker/config.json` (or `stateDir` / `KP_STATE_DIR`), so runtime config survives plugin upgrades and is never inside the package. A legacy `<package>/broker/config.json` is migrated once automatically; `broker/config.example.json` is only a template. New users configure only `brokerConfig`, `stateDir` and `port`; the Host `Config` schema keeps `brokerDir`, `database` and `python` as deprecated compatibility fields.
- **Upgrade migration hardened**: first-run migration also discovers legacy configs inside old pnpm virtual-store package directories (`dsh-credential-bridge@0.3.x`), `KP_BROKER_DIR`, and the deprecated plugin `brokerDir`. Relative `database`/`index_file`/path-like `keepassxc_cli` values are frozen against the OLD config directory with `paths_root` dropped, so moving the config does not silently point at the wrong vault. A legacy `Config.database` override is migrated once into broker config (marker prevents it from overriding later panel edits), `brokerDir` only helps locate a legacy config, and `python` is ignored. Migration can only read a legacy config that still exists on disk; an already-pruned old package directory cannot be recovered automatically.
- **Vault file path is editable in the DSH panel**: Overview gained a Vault file card with the current `.kdbx` path, existence tag, and a “Change path” form. Saving validates `.kdbx/.kdb4` and file existence/non-empty, atomically writes config with `.bak`, and — when the broker is online — immediately locks the vault, clears until-lock grants/pending approvals and the old DPAPI blob, rebuilds the Vault for the new file and requires the new master password. When offline, the host persists the validated path for the next start and removes the stale DPAPI blob. New HTTP routes: `POST /database` (broker) and `POST /api/dsh-kp-bridge/database-set` (Host, same-origin POST + host auth).
- **Vault switch is transactional and upgrade-aware**: if online `reloadConfig` fails (for example an invalid `keepassxc_cli`), the old config is restored so disk and the running Vault never disagree. Offline saves are refused if something is listening on the broker port without a matching local token, preventing writes behind a live broker's back. When a pre-0.4 Python broker still answers `/health`, status flags `needsRestart`, Overview shows a “Restart broker” hint, and `startBroker`/`setDatabase` return actionable errors instead of misidentifying the old process as the new engine. Passive DPAPI/Windows Hello auto-unlock now runs after the HTTP listener starts, so startup probes no longer kill a broker waiting for a Hello prompt. `Vault.lock()` is race-safe against an in-flight unlock/export (epoch check discards stale cache), and child-process stdin errors (EPIPE) are handled so an early-exiting helper cannot crash the broker.
- **UI no longer exposes implementation paths or Python**: Overview no longer shows the broker script path when missing; Diagnostics dropped the broker script, raw config/token/state paths and Python interpreter rows. It now focuses on broker status, vault state, vault file, DPAPI remembered state and audit-chain verification. Host status/diagnostics payloads no longer include script or Python fields. Wording in tools, policy and locale metadata updated.

### Security & compatibility

- **Audit verification stays compatible with 0.3.x logs**: canonical hashing preserves raw numeric lexemes (e.g. `30.0`) when verifying existing Python-generated rows, so the production chain (128 rows at upgrade time) verifies as intact. New rows are canonicalized consistently with their written form. Audit tamper localization (`first_bad`) is unchanged.
- All previous broker safety properties were ported and regression-tested: command allowlist + argv[0] path rejection, curl/ssh/mysql/psql/sqlcmd destination parsing and option denials, fail-closed host policy and approvals, same-host non-downgrade redirects, output redaction, DPAPI path-bound remember/auto-unlock, lockout, idle/resume/lock-screen locks, audit hash chain, config hot reload with `--database` override preservation, SSH/attachment/write compatibility endpoints.
- Native regression suites: `tests/broker.test.mjs` (20 tests: unit plus Windows+KeePassXC integration, including vault-path switching) replaces the Python suite, and the 0.4.1 follow-up adds `tests/broker-unit.test.mjs` (19 pure unit tests that run on Linux without KeePassXC). CI's plugin job runs host tests plus unit tests on Linux; the Windows+KeePassXC job runs unit plus integration, and the release workflow's Windows verification runs both files. `pack-check` requires `lib/broker.js`, `lib/kp.js`, the release scripts and the test files, and rejects `.py` files — the 0.4.1 gate additionally allow-lists every packed path and requires every bundled script/test.

### Known limitations

- Windows-only DPAPI, Windows Hello, WinForms `tk` approval dialog and lock-screen watcher (PowerShell embedded helpers; watcher is best-effort). Non-Windows uses manual unlock.
- No browser autofill/auto-login, no SSE approvals, no general vault editing UI; same-user process isolation remains out of scope. See README/THREAT_MODEL.

## [0.3.3] — 2026-12-19

### Fixed

- **README release links are pinned by tag**: `releases/latest/download/dsh-credential-bridge-0.3.2.tgz` would resolve `latest` to a future tag whose asset still has the old filename, returning 404. The English and Chinese install steps now point at the pinned `v0.3.3` tarball, matching the curated registry's `tarball` field.

### Tests

- `pack-check` now requires `screenshots.json`, all three `docs/screenshots/*.png` files and `assets/icon-180.png`, so a future release cannot silently drop the storefront assets.

### Verified

- Final v0.3.2 asset was separately installed from the GitHub Release URL into a fresh isolated `$DSH_HOME` profile (`dsh plugin --profile clean-0322 add ...`, exit 0 in 9.3 s), reported `0.3.2`, composed the `dsh-credential-bridge` Host row, booted with the isolated broker, and rendered the updated footer in the panel.
- The `v0.3.2` Release asset SHA-256 matches GitHub's digest (`a25635d28f84b6cd4016eee53d0b1d535d476030886240924d9c3f821d9f5562`, 387,635 B, 59 tar entries); `v0.3.3` re-runs the same gates on the documentation-only follow-up.

## [0.3.2] — 2026-12-19

### Added

- Marketplace presentation assets: root `screenshots.json` with three screenshots captured from an isolated clean-profile install (`docs/screenshots/overview-light.png`, `credentials-light.png`, `approval-card.png`), plus a GitHub-hosted raster storefront icon at `assets/icon-180.png`.
- DSH Marketplace / `awesome-dsh-plugin` submission metadata: repository already carries the `dsh-plugin` topic; the curated entry points to the pinned v0.3.2 GitHub Release tarball because npm publishing is not available from this machine.

### Fixed

- **Footer copy no longer hard-codes `127.0.0.1:18765`**: the broker port is configurable through Host `Config.port`, `KP_PORT` and `config.json`, so a correctly running broker on another loopback port previously left a misleading address in the panel footer. Both zh and en copy now refer to the local loopback broker without a fixed port.

### Verified

- Installed the v0.3.1 release tarball into a **fresh, isolated DSH profile** with `dsh plugin --profile clean-0331 add ...` (9.5 s, exit 0), booted it, opened the sidebar panel and verified the bundle row is composed (`dsh-credential-bridge`).
- Against a temporary KeePassXC vault + temporary broker on a separate loopback port (no production vault/config/state access): real DSH approval overlay rendered the request and live countdown; "Allow once" returned HTTP 200, "Deny" returned HTTP 403, "Allow until lock" created a grant and a second request reused it without a card, and the grants tab revoked it. TOTP UI matched an independently computed 6-digit code and refreshed at the 30 s boundary; hide/show toggle worked.
- Default (non-glass) light theme verified on the clean profile: page text `rgb(15, 17, 21)` on white, plugin switches computed identically to host switches (ON `rgb(15,17,21)` + white thumb translated 16 px; OFF `rgba(0,0,0,0.12)` + white thumb).
- Idle auto-lock watcher verified live with a scaled `idle_lock_minutes=0.05` config: broker locked after ~8 s with audit `auto-lock reason=idle`, and the panel switched to the locked/unlock view.

## [0.3.1] — 2026-12-19

### Fixed

- **Approval countdown first frame**: on a long-lived page, when a new pending approval arrived, the card could briefly show a remaining time far above the request timeout (for example "2554 秒后自动拒绝") because `useNow` refreshed its clock in a passive effect and the calculation was unbounded. The clock now refreshes in `useLayoutEffect` before paint, and both the overlay and the Approvals tab clamp `remaining` to `[0, timeout]`.
- Found by an added UI-only smoke test of the approval card (a fake `/approvals` response injected in the page; no broker or vault state touched). The same run verified the render text/buttons and that "Allow once" sends `{ id, choice: "once" }`.

## [0.3.0] — 2026-12-19

Native DSH integration pass: the bundle now uses the Client locale service, declares a Host Config schema, and follows the host component and artwork conventions.

### Added

- **Client locale service**: the Client entry injects `locale`, registers its `zh` / `en` dictionaries under the `dsh-credential-bridge` namespace via `ctx.locale.register`, and every component follows `ctx.locale.getLocale().active` through `ctx.locale.subscribe`. Switching DSH's language (Settings → General → Language) updates the sidebar label and all six tabs live without a reload; `<html lang>` is only a fallback when no locale service is mounted. Slot registrations carry `locale: "dsh-credential-bridge"`; `dsh.client.inject` orders `@deepseek-ai/dsh-client-locale`.
- **Host `Config` schema** (`@deepseek-ai/schemastery`): optional volatile fields `brokerDir`, `brokerConfig`, `stateDir`, `python`, `port`, `database`. `cordis_inspect Config.listConfigs` now reports `status: "schema"` with descriptions. `apply` reads the volatile `{get()}` wrappers through a live getter view, so edits apply on the next broker operation. Invalid types (for example a string port) fail validation with the JSON path.
- **Release install path** in the READMEs: install the GitHub Release tarball directly from **Plugins → Add plugin** without cloning or building.
- New peer/dev dependency `@deepseek-ai/schemastery` (bundled with DSH).

### Changed

- **Switches mirror the host `Switch`**: 36×20 track, 16px thumb, `--dsw-alias-brand-primary` ON track, `--dsw-alias-border-l3` OFF track, `--dsw-alias-label-primary-foreground` ON thumb, `--dsw-alias-switch-thumb` OFF thumb, and a 16px thumb translation. The 0.2.2/0.2.3 success-green + literal dark knob was not theme-token-only and deviated from host switches in light themes.
- **Primary buttons** use the host's filled style: `brand-primary` background, `label-primary-foreground` text and an inverse spinner.
- **Icon artwork**: original 36×36 transparent key glyph (same silhouette as the sidebar icon), replacing the 64×64 gradient tile per DSH artwork guidelines; decoded as 36×36 in the Plugins page.
- `engines.dsh` lower bound is the verified runtime, `>=0.3.0-rc.2 <0.4.0-0`; READMEs updated to 0.3.0.

### Fixed

- UX review follow-ups: the Credentials header now reads "Showing 50 of 163 entries" when the list is paged (previously only the total, with Show more at the very end); the tab strip no longer shows a phantom vertical scrollbar; the approval-mode select is disabled while unknown-host approval is off; the runtime badge reads "broker v2.0" so it is not mistaken for the plugin version; the error disclosure summary is localized; the Credentials toolbar keeps Search and Refresh on one row on desktop.

### Verified

- `pnpm typecheck`, `pnpm build`, `pnpm test` (host routes, tool smoke, secret scan, pack check).
- Live DSH 0.3.0-rc.2: locale switched to English and back (sidebar label + page text), `cred_status` still works after the Config rollout, `cordis_inspect` reports the Config schema, icon decodes at 36×36, bundle detail page shows v0.3.0 and the detail image.

## [0.2.3] — 2026-12-19

Follow-up to 0.2.2 from an independent review.

### Fixed

- **Sidebar status dot honesty**: on a failed shared status request the sidebar dot now returns to the unknown (no dot) state instead of keeping a stale green "unlocked"; the workbench still keeps its last snapshot and shows the error.
- **Switch contrast**: the ON knob is now an explicit dark slate (`#0b1220`) on the success-green track (contrast ≈ 7.8:1). `label-primary` was white-on-green (2.2:1) in the live theme, below WCAG's 3:1 for non-text UI.

### Docs

- Corrected the 0.2.2 latency note: `/health` is still awaited first, so worst-case status latency drops from ~13 s to ~9 s (not ~4 s).

## [0.2.2] — 2026-12-19

Runtime and UI polish after a live review on DSH 0.3.0-rc.2. No broker protocol or package-name changes.

### Fixed

- **Policy switches were visually ambiguous in themes whose brand/label tokens are both light**: with the live dark theme, `--dsw-alias-brand-primary` and `--dsw-alias-label-primary` both resolve to `#f9fafb`, so an ON switch rendered a white track with an invisible white knob while the OFF knob used the cyan `label-tertiary`. ON now uses the success accent with a contrasting knob; OFF uses a subtle track and the secondary label.

### Changed

- **Approval overlay polling is adaptive**: 4 s while idle, 1 s while a card is waiting, paused while the page is hidden; polls never overlap (in-flight guard). Previously a frame-wide `/approvals` request every 1.2 s ran continuously.
- **Panel status polling is shared**: the sidebar status icon (6 s timer) and the workbench (4 s timer) now subscribe to one store — one 4 s timer and one in-flight request instead of two independent polls.
- **Panel status polling**: `/policy` and `/approvals` are now fetched from the broker in parallel after `/health`, instead of sequentially — worst-case status latency drops from ~13 s to ~9 s.
- **Credentials tab renders in pages of 50** with a "Show more" footer (`Showing 50 of N entries`) instead of mounting every entry at once (163 in the live vault). Search, copy, host tags and TOTP cells behave as before.

## [0.2.1] — 2026-12-18

Security hardening after an independent review of 0.2.0. **Upgrade strongly recommended.** No protocol or package-name changes.

### Security

- **`cred_exec` executable-path bypass (critical)**: `argv[0]` is now a bare command *key* only. Paths, drive letters, separators and NULs are rejected; the broker resolves the executable itself from trusted `command_overrides`, an explicitly allowlisted absolute path, or `PATH`. `Vault.run_with_secret` no longer executes a model-supplied path.
- **Host-policy bypass via curl/db targets (critical)**: curl argv is parsed with a strict, option-aware parser covering scheme-less URLs, `--url`, multiple URLs and placeholders in query strings. Proxy, redirect, destination-rewrite, SOCKS and unix-socket options (`-x/--proxy*`, `-L/--location*`, `--connect-to`, `--resolve`, …) are denied in code independently of `config.exec.denied_flags`; `ssh -J/--jump`, `-F` config files and `ProxyJump` are denied; mysql `--defaults-*`/`--login-path`/`--protocol` and psql `--service` are denied. For `cred_exec`, policy-enabled commands with no determinable destination fail closed; mysql/psql default hosts and DSN/URI/conninfo hosts and sqlcmd `-S tcp:host,port` are checked.
- **`cred_http` redirect leak (high)**: `follow_redirects=true` now uses a custom redirect handler that allows only the same authorised host (host normalized without port) and rejects HTTPS→HTTP downgrade and non-http(s) targets. Cross-host redirects fail the request and are audited. Default remains no redirects.
- **`--database` / plugin `config.database` override (high)**: the CLI/plugin database override is preserved as an immutable runtime override across `/policy` saves and `/reload`; saving policy no longer switches back to `config.json`'s database, locks the vault, or deletes `master.dpapi`.
- **Approval/lock race**: grant checks, grant additions and lock/clear transitions share an authority lock; an approval resolving while the vault is already locked is denied and cannot leave a stale until-lock grant for the next unlock.
- **Notes never exposed**: the legacy `/list?notes=1` query is ignored; notes (which may contain secrets) are never returned by the HTTP metadata API.

### Changed

- `usage_index` counts only successful `http`/`exec`/`ssh-load` uses for `last_used`/`use_count`; approvals, revokes, panel TOTP auto-fetch and blocked calls no longer inflate entry usage.
- Tool descriptions, READMEs, example config and threat-model/security docs document the new command/target/redirect constraints.

### Tests

- Broker suite grew to 14 tests: executable-path rejection, scheme-less curl and redirects/rewrites, fail-closed no-target curl, mysql default/psql DSN/sqlcmd hosts, argv[0] path matrix, cross-host/same-host redirects, `?notes=1`, database override across policy saves, usage-index action filtering, and lock-during-approval grant suppression.

## [0.2.0] — 2026-12-18

First public release, extracted from a private DSH credential-bridge plugin and sanitized for open source.

### Added

- **DSH native credential workbench** with six tabs: Overview, Credentials, Access policy, Audit log, Approvals & grants, Diagnostics.
- **Credentials tab**: search across path/title/username/URL, copy username with "Copied" feedback, per-entry allowed hosts, last-used time / use count, TOTP tag with current code + countdown ring (auto-fetch up to 24 TOTP entries, manual button for others).
- **Visual policy editor** with confirmation: `host_enforcement`, `approve_unknown_hosts`, `approval_mode`, `approval_timeout_sec`, idle auto-lock minutes (default **30**, `0` disables), `lock_on_lock_screen`, `lock_on_resume`, and per-entry `entry_hosts` tag add/remove. Saves atomically with `config.json.bak` backup and hot-reloads without dropping the unlock state.
- **Broker HTTP API**: `GET /policy`, `POST /policy` (whitelisted fields only, never vault paths), `GET /approvals` now includes decided history + grants, `POST /grants/revoke`, `POST /audit/verify`, filtered `GET /audit?action=&entry=`, health timestamps (`remembered_at`, `unlocked_at`, `last_activity_sec`), `/list` enrichment (`has_totp`, `allowed_hosts`, `last_used`, `use_count`) with no password/TOTP-seed exposure.
- **Auto-lock**: idle lock default changed to 30 minutes; optional best-effort Windows lock-screen watcher and sleep/resume detector; grants and pending approvals are denied/cleared on lock.
- **Approval experience**: countdown progress ring in overlay + panel, best-effort beep/desktop notification on new pending request, pending list in panel with decisions, decided history (once / until_lock / deny / timeout), grant list with one-click revoke. Polling pauses while the page is hidden.
- **Diagnostics & repair**: self-check rows for broker, vault, script/config/token files, DPAPI blob, Python interpreter and audit chain; confirmed broker restart via `/shutdown` + relaunch, with DPAPI auto-unlock.
- **Slash commands**: `/cred-status`, `/cred-lock`, `/cred-unlock` (human-only, no master password acceptance in command text).
- **Sidebar status dot**: green unlocked, amber locked, red pending approval, grey offline.
- **UI polish & accessibility**: spinner buttons, auto-dismissing closable toasts, skeleton loaders, collapsible error details, relative timestamps with absolute tooltips, tab arrow/Home/End keyboard navigation, reduced-motion media query, ARIA roles/labels, responsive narrow layout.
- **Extraction for open source**: standalone repo with `broker/` (sanitized Python broker), plugin source + built `lib/`, MIT license, English and Chinese READMEs, `SECURITY.md`, `THREAT_MODEL.md`/`THREAT_MODEL.zh-CN.md`, localized plugin detail documents and preview artwork, CHANGELOG, CI workflows, route contract tests, secret-scan guard and `.gitignore` rules for vault/key/token/config artifacts.

### Changed

- Package renamed from the private `@local/dsh-kp-bridge` to `dsh-credential-bridge`; bundle/plugin row/client ids updated. Default broker directory is now `<package root>/broker` (overridable via plugin config or `KP_BROKER_DIR`); no personal paths are baked in.
- `startBroker()` now passes `--config`/`--port` explicitly, discovers Python generically (config → `KP_PYTHON` → `where`/`py -0p`/PATH), skips the Microsoft Store stub, and appends stdout/stderr to `<stateDir>/broker.log`.
- `startBroker()` launch arguments optionally include `--database` from plugin config for a per-plugin vault path.
- Broker config relative paths resolve relative to `config.json`'s directory (optional `paths_root` / `KP_WORKSPACE_ROOT` override; `~`/env expansion); `keepassxc_cli` can be a bare command resolved through PATH.
- `tests/test_kp_v2.py` is portable: finds `keepassxc-cli` via `KP_KEEPASSXC_CLI`/PATH/common install paths and runs from `broker/` layout.

### Fixed

- Duplicate entry paths (allowed by KeePassXC) could leave stale rows in the credentials list after filtering; list keys now include index and username.
- DSH Host `BrokerClient.status()` now reads live `/policy` from the broker when online and falls back to `config.json` when offline; pending approval count is included for the sidebar badge.
- Unlock response never echoes the submitted password; failed policy saves do not modify live config.

### Security baseline

- No vaults, SSH private keys, runtime tokens, DPAPI blobs, audit logs, broker logs or personal `config.json` are included. CI runs `pnpm secret-scan`.
- The six model tools remain usage-only; unlock/lock/remember/forget and approval decisions stay UI-only. See `THREAT_MODEL.md`.

### Known gaps

- No browser autofill/auto-login; TOTP seed never leaves broker and `cred_totp` returns only short-lived code; approvals are polled (no SSE); DPAPI/lock-screen/resume features are Windows-only; same-user process isolation is out of scope.

## [0.1.0] — internal (not published)

- Initial private DSH plugin and broker v2 baseline: DPAPI remember, idle lock, `/http`, host policy, approvals, TOTP, hash-chained audit, Tk panel compatibility, SSH agent helpers and tests.
