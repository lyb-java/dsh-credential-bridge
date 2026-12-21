# Contributing

Thanks for helping improve `dsh-credential-bridge`.

## Ground rules

1. **Never commit secrets or secret-bearing files.** No real or synthetic vault files, SSH keys, tokens, `master.dpapi`, `audit.log*`, `broker.log`, `.env*`, or `config.json`. Tests must use throwaway vaults in temp directories (see `tests/broker.test.mjs`). Run `pnpm secret-scan` and inspect `git status --short` / `git diff --cached --stat` before every commit.
2. **Keep the core invariant**: no model-facing tool returns a master password, entry password, SSH private key or TOTP seed. Unlock/lock/remember/forget and approval decisions stay human-only: DSH panel/UI or local human CLI (`kp`), never AI tools or slash-command arguments. If a change touches these boundaries, explain the threat-model impact in the PR and update `THREAT_MODEL.md`.
3. **Broker policy must be enforced in the broker**, not only hidden in the UI. The DSH Host is a forwarding layer; clients such as `lib/kp.js` (and any leftover pre-0.4 `kp.py` copy retained from an old checkout/install) are outside it.
4. Do not weaken redaction, host policy, timeout-default-deny, or token/auth checks for convenience. New capabilities need explicit policy and audit coverage.
5. Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:` …). Keep PRs focused.

## Development setup

```bash
git clone https://github.com/lyb-java/dsh-credential-bridge.git
cd dsh-credential-bridge
pnpm install
pnpm build
pnpm typecheck
pnpm test:host
pnpm secret-scan
# Windows only, with keepassxc-cli available:
KP_KEEPASSXC_CLI="C:/Program Files/KeePassXC/keepassxc-cli.exe" pnpm test:broker
```

- `src/*.ts`: Host half (tools, same-origin routes, broker client). Rebuild `lib/index.js` with `pnpm build`.
- `src/client/*`: React UI. Rebuild `lib/client.js` with `pnpm build`.
- `src/broker/*`, `src/shared/state.ts`: native TypeScript/Node broker engine, CLI and Windows helpers (PowerShell snippets embedded in `win.ts`). No third-party runtime dependencies; `keepassxc-cli` is the only external runtime tool. Bundled to `lib/broker.js` and `lib/kp.js`. `broker/` only keeps `config.example.json`.
- `tests/host-routes.test.mjs`: fake-client contract tests for Host routes/auth helpers.
- `tests/tool-contract.test.mjs`: bundles `src/tools.ts` with a stub `defineTool` and asserts all six tools forward `exec.signal` and return cancelled results when aborted.
- `tests/broker-unit.test.mjs`: pure broker tests that run without KeePassXC or installed host packages (config/SSH/argv parsing, policy and approval epochs, lock cancellation, reload/rollback, request guard, pack gate). Keep any new core security test here or top-level in `broker.test.mjs` so it is not skipped when KeePassXC is absent. Host-side `BrokerClient`/CLI truncated-response and `AbortSignal` tests belong in `tests/runtime.test.mjs`.
- `tests/broker.test.mjs`: additional unit tests plus the Windows/KeePassXC integration suite using a temp vault, temp state dir, temp loopback echo server and a free port. It must never touch a real vault or port 18765.

## Adding a feature checklist

- [ ] Broker-side validation/authorization exists for any new sensitive operation, with audit records that exclude secrets.
- [ ] Input from the model/UI/browser is validated; errors are non-secret and actionable.
- [ ] DSH Host route (if any) stays same-origin POST + `connection.admit`; malformed JSON rejected; no password echoed.
- [ ] No new browser-exposed data contains tokens, passwords, TOTP seeds or private keys.
- [ ] Tests: broker unit/integration + Host contract where applicable; `pnpm typecheck`, `pnpm build`, `pnpm test`, broker suite (Windows).
- [ ] Docs: README(s), CHANGELOG, and THREAT_MODEL/SECURITY if boundaries or limitations change.
- [ ] `pnpm secret-scan` passes; no generated artifacts/runtime data staged.

## Code style

- TypeScript strict; no new runtime dependencies unless necessary (the client is bundled with React/DSh externals; `lib/` is intentionally tracked for DSH installs).
- Native broker modules use Node built-ins only (bundled by esbuild), strict TypeScript, and no silent swallowing around security decisions. Windows integration uses PowerShell only for OS APIs (DPAPI / WinForms / user32 lock-screen probe), invoked with `-EncodedCommand` and secrets over stdin.
- UI follows DSH theme tokens (`--dsw-alias-*`); no literal theme colors; labels go through `i18n.ts` (zh/en); maintain keyboard access and reduced-motion behavior.
- Commit `lib/` updates together with `src/` changes so linked installs work without a separate build step.

## Reporting security issues

Use GitHub private vulnerability reporting — see [`SECURITY.md`](SECURITY.md). No real credentials or vault files in issues or PRs.
