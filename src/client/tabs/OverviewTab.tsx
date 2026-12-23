import { useCallback, useEffect, useRef, useState } from "react";
import { api, type AuditRecord, type BridgeStatus } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { AuditRow, fmtDateTime, fmtRelative, fmtUptime, toMillis } from "../format";
import { ErrorDetails, Skeleton, Spinner, useNow } from "../ui";
import { ClockGlyph, LockGlyph, RefreshGlyph, ShieldGlyph } from "../icons";
import type { TabId } from "../types";

export interface TabProps {
  status: BridgeStatus | null;
  statusError: string | null;
  onRefresh: () => Promise<any>;
  onToast: (kind: "ok" | "error", text: string) => void;
  onOpenTab: (tab: TabId) => void;
}

export function OverviewTab({ status, statusError, onRefresh, onToast, onOpenTab }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const [busy, setBusy] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(true);
  const [armRemember, setArmRemember] = useState(false);
  const [confirmForget, setConfirmForget] = useState(false);
  const [editingVault, setEditingVault] = useState(false);
  const [vaultPath, setVaultPath] = useState("");
  const [vaultBusy, setVaultBusy] = useState(false);
  const [recent, setRecent] = useState<AuditRecord[] | null>(null);
  const [recentError, setRecentError] = useState<string | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const online = !!status?.online;
  const locked = online && status?.health?.locked === true;
  const unlocked = online && !locked;
  const h = status?.health;
  const policy = status?.policy;
  const sessionMode = policy?.lockMode === "dsh_session" || h?.lock_mode === "dsh_session";
  const idleLockOff =
    !sessionMode && Number(policy?.idleLockMinutes ?? h?.idle_lock_minutes ?? 0) <= 0;
  const activeOtherAutoLocks = [
    policy?.lockOnLockScreen ? t.policyLockScreen : "",
    policy?.lockOnResume ? t.policyLockResume : "",
  ]
    .filter(Boolean)
    .join(lang === "zh" ? "、" : ", ");
  const currentVaultPath = (online && typeof h?.database === "string" && h.database) || status?.service?.database || "—";
  const vaultExists = online ? h?.database_exists === true : status?.service?.databaseExists === true;
  const now = useNow(1000, unlocked);

  const loadRecent = useCallback(async () => {
    if (!unlocked) return;
    const r = await api("audit", { tail: 5 });
    if (!alive.current) return;
    if (r.ok && Array.isArray(r.items)) {
      setRecent(r.items as AuditRecord[]);
      setRecentError(null);
    } else {
      setRecentError(r.error || "audit request failed");
    }
  }, [unlocked]);

  useEffect(() => {
    if (unlocked) void loadRecent();
    else {
      setRecent(null);
      setRecentError(null);
    }
  }, [unlocked, loadRecent]);

  const handleStart = async () => {
    setBusy("start");
    const r = await api("start");
    if (!r.ok) onToast("error", `${t.startFailed}：${r.error || t.defaultErr}`);
    else {
      onToast("ok", r.locked ? t.startedLocked : t.startedUnlocked);
      await onRefresh();
    }
    setBusy("");
  };

  const handleUnlock = async (forceRemember: boolean) => {
    if (!password.trim()) {
      onToast("error", lang === "zh" ? "请输入主密码。" : "Enter the master password.");
      return;
    }
    setBusy("unlock");
    const r = await api("unlock", { password, remember: forceRemember || (!sessionMode && remember) });
    setPassword("");
    if (!r.ok) onToast("error", r.error || t.defaultErr);
    else {
      onToast("ok", t.unlockedOk + (r.remembered ? ` ${t.saved}.` : ""));
      setArmRemember(false);
      await onRefresh();
    }
    setBusy("");
  };

  const handleLock = async () => {
    setBusy("lock");
    setConfirmForget(false);
    const r = await api("lock");
    if (!r.ok) onToast("error", r.error || t.defaultErr);
    else onToast("ok", t.lockedOk);
    await onRefresh();
    setBusy("");
  };

  const handleForget = async () => {
    setBusy("forget");
    const r = await api("forget");
    if (!r.ok) onToast("error", r.error || t.defaultErr);
    else onToast("ok", t.forgotOk);
    setConfirmForget(false);
    await onRefresh();
    setBusy("");
  };

  const handleVaultSave = async () => {
    const next = vaultPath.trim();
    if (!next) {
      onToast("error", t.vaultFileEmpty);
      return;
    }
    setVaultBusy(true);
    const r = await api("database-set", { database: next });
    if (!r.ok) {
      onToast("error", `${t.vaultFileError}：${r.error || t.defaultErr}`);
    } else {
      onToast(
        "ok",
        r.restartRequired ? t.vaultFileSavedOffline : r.vaultChanged === false ? t.vaultFileSame : t.vaultFileSaved,
      );
      setEditingVault(false);
      setPassword("");
    }
    setVaultBusy(false);
    await onRefresh();
  };

  if (!status) {
    return (
      <>
        {statusError ? (
          <div className="kpb-card warn" role="alert">
            <div className="kpb-alert-title">{t.statusUnreadable}</div>
            <ErrorDetails text={statusError} />
            <div className="kpb-actions">
              <button className="kpb-btn" type="button" onClick={() => void onRefresh()}>
                {t.retry}
              </button>
            </div>
          </div>
        ) : null}
        <div className="kpb-card" aria-busy="true">
          <div className="kpb-skel-head" />
          <Skeleton lines={4} />
        </div>
        <div className="kpb-card" aria-busy="true">
          <div className="kpb-skel-head short" />
          <Skeleton lines={3} />
        </div>
      </>
    );
  }

  return (
    <>
      {statusError && (
        <div className="kpb-inline-warn" role="status">
          <span>{t.statusUnreadable} · {statusError}</span>
          <button className="kpb-btn small ghost" type="button" onClick={() => void onRefresh()}>
            {t.retry}
          </button>
        </div>
      )}

      {online && status?.service?.needsRestart && (
        <div className="kpb-notice warn" role="status">
          {t.engineUpgradeHint}
        </div>
      )}

      {!online && (
        <div className="kpb-card warn">
          <div className="kpb-alert-title">
            <span className="kpb-dot bad" />
            {t.offlineTitle}
          </div>
          <p className="kpb-text">{sessionMode ? t.offlineHintSession : t.offlineHint}</p>
          <div className="kpb-actions">
            <button className="kpb-btn primary" type="button" disabled={busy === "start"} onClick={() => void handleStart()}>
              {busy === "start" ? <Spinner /> : null}
              {busy === "start" ? t.starting : t.startBroker}
            </button>
            <button className="kpb-btn ghost" type="button" onClick={() => onOpenTab("diagnostics")}>
              {t.tabDiagnostics}
            </button>
            {status.error && (
              <details className="kpb-err-details inline">
                <summary>{t.advanced}</summary>
                <pre>{status.error}</pre>
              </details>
            )}
          </div>
          {status.service && !status.service.engineReady && (
            <div className="kpb-notice error" style={{ marginTop: 12, marginBottom: 0 }}>
              {t.engineMissing}
            </div>
          )}
          {status.service?.configError && (
            <div className="kpb-notice error" style={{ marginTop: 12, marginBottom: 0 }}>
              {status.service.configError}
            </div>
          )}
        </div>
      )}

      {locked && (
        <div className="kpb-card warn">
          <div className="kpb-card-head">
            <div className="kpb-alert-title">
              <LockGlyph />
              {t.lockedTitle}
            </div>
            {h?.version && <span className="kpb-tag">v{h.version}</span>}
          </div>
          <p className="kpb-text">{t.lockedHint}</p>
          <form
            className="kpb-form"
            onSubmit={(e) => {
              e.preventDefault();
              void handleUnlock(false);
            }}
          >
            <input type="text" name="username" autoComplete="username" value="KeePassXC" readOnly hidden tabIndex={-1} />
            <input
              className="kpb-input"
              type="password"
              autoComplete="current-password"
              placeholder={t.passwordPlaceholder}
              aria-label={t.passwordPlaceholder}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoFocus
            />
            <button className="kpb-btn primary" type="submit" disabled={busy === "unlock"}>
              {busy === "unlock" ? <Spinner /> : null}
              {busy === "unlock" ? t.unlocking : t.unlock}
            </button>
          </form>
          {!sessionMode && (
            <label className="kpb-check">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              <span>
                {t.remember}
                <small>{t.rememberHint}</small>
              </span>
            </label>
          )}
          {!sessionMode && h?.remembered && h.remembered_at ? (
            <div className="kpb-hint" style={{ marginTop: 8 }}>
              {fmt(t.rememberSavedAt, { time: fmtDateTime(h.remembered_at) })}
            </div>
          ) : null}
          <div className="kpb-hint" style={{ marginTop: 8 }}>{sessionMode ? t.sessionLockedHint : t.lockFootnote}</div>
        </div>
      )}

      {unlocked && (
        <div className="kpb-card">
          <div className="kpb-card-head">
            <h2 className="kpb-h2">
              <ShieldGlyph />
              {t.running}
            </h2>
            <span className="kpb-tag">{sessionMode ? t.tagSession : h?.remembered ? t.tagRemembered : t.tagMemory}</span>
          </div>
          {sessionMode && (
            <div className="kpb-notice warn" role="status" style={{ marginBottom: 12 }}>
              {t.sessionActiveNotice}
            </div>
          )}
          <div className="kpb-stats">
            <div className="kpb-stat">
              <div className="k">{t.entries}</div>
              <div className="v">{h?.entries ?? "—"}</div>
            </div>
            <div className="kpb-stat">
              <div className="k">{t.uptime}</div>
              <div className="v small">{fmtUptime(Number(h?.uptime_sec) || 0)}</div>
            </div>
            <div className="kpb-stat">
              <div className="k">{t.unlockMethod}</div>
              <div className="v small">{h?.unlock === "key-file" ? t.keyFile : t.memoryMaster}</div>
            </div>
            <div className="kpb-stat">
              <div className="k">{t.idleLock}</div>
              <div className="v small">
                {sessionMode
                  ? t.sessionKeepShort
                  : Number(policy?.idleLockMinutes ?? h?.idle_lock_minutes) > 0
                  ? `${policy?.idleLockMinutes ?? h?.idle_lock_minutes} ${t.idleLockMinutes}`
                  : t.idleLockOff}
              </div>
            </div>
          </div>
          {idleLockOff && activeOtherAutoLocks && (
            <div className="kpb-notice warn" role="status" style={{ marginBottom: 12 }}>
              {fmt(t.idleOffOtherLocksOn, { triggers: activeOtherAutoLocks })}
            </div>
          )}
          <div className="kpb-meta-line">
            {h?.unlocked_at ? (
              <span>
                {fmt(t.lastUnlockAt, { time: fmtDateTime(h.unlocked_at) })} ·{" "}
                {fmt(t.unlockedFor, { duration: fmtUptime(Math.max(0, now / 1000 - h.unlocked_at)) })}
              </span>
            ) : null}
            <span>
            {!sessionMode && h?.remembered && h.remembered_at
                ? fmt(t.rememberSavedAt, { time: fmtRelative(h.remembered_at, lang, now) })
                : !sessionMode
                  ? t.rememberNotSaved
                  : null}
            </span>
          </div>
          <div className="kpb-actions">
            <button className="kpb-btn" type="button" disabled={busy === "lock"} onClick={() => void handleLock()}>
              {busy === "lock" ? <Spinner /> : <LockGlyph />}
              {busy === "lock" ? t.locking : t.lock}
            </button>
            {!sessionMode && !h?.remembered && !armRemember && (
              <button className="kpb-btn" type="button" onClick={() => setArmRemember(true)}>
                {t.unlockAndRemember}
              </button>
            )}
            {!sessionMode && h?.remembered && (
              <button className="kpb-btn danger" type="button" disabled={busy === "forget"} onClick={() => setConfirmForget(true)}>
                {busy === "forget" ? t.forgetting : t.forget}
              </button>
            )}
            <button className="kpb-btn ghost" type="button" onClick={() => onOpenTab("credentials")}>
              {t.tabCredentials}
            </button>
            <span className="spacer" />
          </div>
          {confirmForget && h?.remembered && (
            <div className="kpb-notice kpb-confirm" role="alert">
              <div className="kpb-alert-title" style={{ fontSize: 13 }}>{t.confirmForgetTitle}</div>
              <div className="kpb-hint">{t.confirmForgetHint}</div>
              <div className="kpb-actions" style={{ marginTop: 10 }}>
                <button className="kpb-btn danger" type="button" disabled={busy === "forget"} onClick={() => void handleForget()}>
                  {busy === "forget" ? t.forgetting : t.confirmForget}
                </button>
                <button className="kpb-btn ghost" type="button" onClick={() => setConfirmForget(false)}>
                  {t.cancel}
                </button>
              </div>
            </div>
          )}
          {!sessionMode && armRemember && !locked && (
            <div className="kpb-subpanel">
              <div className="kpb-hint" style={{ marginBottom: 8 }}>{t.unlockAndRememberHint}</div>
              <form
                className="kpb-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleUnlock(true);
                }}
              >
                <input type="text" name="username" autoComplete="username" value="KeePassXC" readOnly hidden tabIndex={-1} />
                <input
                  className="kpb-input"
                  type="password"
                  autoComplete="current-password"
                  placeholder={t.passwordPlaceholder}
                  aria-label={t.passwordPlaceholder}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button className="kpb-btn primary" type="submit" disabled={busy === "unlock"}>
                  {busy === "unlock" ? <Spinner /> : null}
                  {busy === "unlock" ? t.unlocking : t.unlockAndRemember}
                </button>
                <button className="kpb-btn ghost" type="button" onClick={() => { setArmRemember(false); setPassword(""); }}>
                  {t.cancel}
                </button>
              </form>
            </div>
          )}
        </div>
      )}

      <div className="kpb-card">
        <div className="kpb-card-head">
          <div>
            <h2 className="kpb-h2">{t.vaultFileTitle}</h2>
            <div className="kpb-hint" style={{ marginTop: 4 }}>{t.vaultFileHint}</div>
          </div>
          {!editingVault && (
            <button
              className="kpb-btn small"
              type="button"
              disabled={vaultBusy}
              onClick={() => {
                setVaultPath(currentVaultPath === "—" ? "" : currentVaultPath);
                setEditingVault(true);
              }}
            >
              {t.vaultFileChange}
            </button>
          )}
        </div>
        <div className="kpb-meta-line" style={{ marginTop: 0 }}>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <code style={{ wordBreak: "break-all", fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", color: "var(--dsw-alias-label-primary)" }}>
              {currentVaultPath}
            </code>
            <span className="kpb-tag">{vaultExists ? t.vaultFilePresent : t.vaultFileMissing}</span>
          </div>
        </div>
        {editingVault && (
          <form
            className="kpb-form"
            style={{ marginTop: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              void handleVaultSave();
            }}
          >
            <input
              className="kpb-input"
              type="text"
              spellCheck={false}
              aria-label={t.vaultFileLabel}
              placeholder={t.vaultFilePlaceholder}
              value={vaultPath}
              onChange={(e) => setVaultPath(e.target.value)}
              autoFocus
            />
            <button className="kpb-btn primary" type="submit" disabled={vaultBusy}>
              {vaultBusy ? <Spinner /> : null}
              {vaultBusy ? t.vaultFileSaving : t.vaultFileSave}
            </button>
            <button
              className="kpb-btn ghost"
              type="button"
              disabled={vaultBusy}
              onClick={() => {
                setEditingVault(false);
                setVaultPath("");
              }}
            >
              {t.cancel}
            </button>
          </form>
        )}
        {editingVault && !online && (
          <div className="kpb-hint" style={{ marginTop: 8 }}>{t.vaultFileRestartNote}</div>
        )}
      </div>

      {status && policy && (
        <div className="kpb-card">
          <div className="kpb-card-head">
            <h2 className="kpb-h2">
              <ClockGlyph />
              {t.policyTitle}
            </h2>
            <button className="kpb-btn small" type="button" onClick={() => onOpenTab("policy")}>
              {t.editPolicy}
            </button>
          </div>
          <div className="kpb-policy-grid">
            <div className="kpb-policy-item">
              <div className="k">{t.policyHost}</div>
              <div className="v">{policy.hostEnforcement === "enforce" ? t.policyHostEnforce : t.policyHostOff}</div>
            </div>
            <div className="kpb-policy-item">
              <div className="k">{t.policyApproval}</div>
              <div className="v">
                {policy.approveUnknownHosts
                  ? `${t.policyApprovalOn} · ${policy.approvalMode === "dsh" ? t.approvalModeDsh : t.approvalModeTk}`
                  : t.policyApprovalOff}
              </div>
            </div>
            <div className="kpb-policy-item">
              <div className="k">{t.policyIdle}</div>
              <div className="v">
                {sessionMode
                  ? t.sessionKeepShort
                  : Number(policy.idleLockMinutes) > 0
                    ? `${policy.idleLockMinutes} ${t.idleLockMinutes}`
                    : t.idleLockOff}
              </div>
            </div>
            {!sessionMode && (
              <>
                <div className="kpb-policy-item">
                  <div className="k">{t.policyLockScreen}</div>
                  <div className="v">{policy.lockOnLockScreen ? t.policyApprovalOn : t.policyApprovalOff}</div>
                </div>
                <div className="kpb-policy-item">
                  <div className="k">{t.policyLockResume}</div>
                  <div className="v">{policy.lockOnResume ? t.policyApprovalOn : t.policyApprovalOff}</div>
                </div>
              </>
            )}
          </div>
          {policy.approveUnknownHosts && policy.approvalMode !== "dsh" && (
            <div className="kpb-notice" style={{ marginTop: 12, marginBottom: 0 }}>
              {t.policyMismatch}
            </div>
          )}
          <details style={{ marginTop: 12 }}>
            <summary className="kpb-hint" style={{ cursor: "pointer" }}>{t.advanced}</summary>
            <p className="kpb-hint" style={{ margin: "8px 0 0" }}>{t.policyHint}</p>
          </details>
        </div>
      )}

      {unlocked && (
        <div className="kpb-card">
          <div className="kpb-card-head">
            <h2 className="kpb-h2">{t.lastActivity}</h2>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="kpb-btn small icon" type="button" title={t.refresh} aria-label={t.refresh} onClick={() => void loadRecent()}>
                <RefreshGlyph />
              </button>
              <button className="kpb-btn small" type="button" onClick={() => onOpenTab("audit")}>
                {t.viewAudit}
              </button>
            </div>
          </div>
          {recentError ? (
            <div className="kpb-notice error" role="alert">
              {t.auditLoadFailed}
              <ErrorDetails text={recentError} />
            </div>
          ) : recent === null ? (
            <Skeleton lines={4} />
          ) : recent.length === 0 ? (
            <div className="kpb-empty">{t.recentEmpty}</div>
          ) : (
            recent.slice().reverse().map((it, i) => <AuditRow key={String(it.hash ?? it.seq ?? i)} it={it} />)
          )}
        </div>
      )}
    </>
  );
}
