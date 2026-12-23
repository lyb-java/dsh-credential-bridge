import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type BridgePolicy, type CredentialEntry } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { Skeleton, Spinner, Toggle } from "../ui";
import type { TabProps } from "./OverviewTab";

interface DraftPolicy {
  host_enforcement: "off" | "enforce";
  approve_unknown_hosts: boolean;
  approval_mode: "tk" | "dsh";
  approval_timeout_sec: number;
  idle_lock_minutes: number;
  lock_mode: "standard" | "dsh_session";
  entry_hosts: Record<string, string[]>;
  default_allow_hosts: string[];
  lock_on_lock_screen: boolean;
  lock_on_resume: boolean;
}

function normalizeEntryHosts(raw: unknown): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!Array.isArray(v)) continue;
    const list = v.filter((x): x is string => typeof x === "string" && !!x.trim()).map((x) => x.trim().toLowerCase());
    if (list.length) out[k] = Array.from(new Set(list));
  }
  return out;
}

function fromStatus(policy?: BridgePolicy): DraftPolicy {
  return {
    host_enforcement: policy?.hostEnforcement === "enforce" ? "enforce" : "off",
    approve_unknown_hosts: policy?.approveUnknownHosts === true,
    approval_mode: policy?.approvalMode === "dsh" ? "dsh" : "tk",
    approval_timeout_sec: Number(policy?.approvalTimeoutSec) || 45,
    idle_lock_minutes: Number(policy?.idleLockMinutes ?? 30) || 0,
    lock_mode: policy?.lockMode === "dsh_session" ? "dsh_session" : "standard",
    entry_hosts: normalizeEntryHosts(policy?.entryHosts),
    default_allow_hosts: Array.isArray(policy?.defaultAllowHosts) ? policy!.defaultAllowHosts!.map(String) : [],
    lock_on_lock_screen: policy?.lockOnLockScreen === true,
    lock_on_resume: policy?.lockOnResume === true,
  };
}

function fromBrokerResponse(r: any): DraftPolicy {
  const pol = r?.policy || {};
  const sec = r?.security || {};
  return {
    host_enforcement: pol.host_enforcement === "enforce" ? "enforce" : "off",
    approve_unknown_hosts: pol.approve_unknown_hosts === true,
    approval_mode: pol.approval_mode === "dsh" ? "dsh" : "tk",
    approval_timeout_sec: Number(pol.approval_timeout_sec) || 45,
    idle_lock_minutes: Number(sec.idle_lock_minutes) || 0,
    lock_mode: sec.lock_mode === "dsh_session" ? "dsh_session" : "standard",
    entry_hosts: normalizeEntryHosts(pol.entry_hosts),
    default_allow_hosts: Array.isArray(pol.default_allow_hosts) ? pol.default_allow_hosts.map(String) : [],
    lock_on_lock_screen: sec.lock_on_lock_screen === true,
    lock_on_resume: sec.lock_on_resume === true,
  };
}

function isHostValid(value: string): boolean {
  const s = value.trim().toLowerCase();
  if (!s || s.length > 253) return false;
  if (s.includes("://") || s.includes("/") || s.includes("\\") || /\s/.test(s)) return false;
  return /^[a-z0-9.\[\]:_-]+$/.test(s);
}

export function PolicyTab({ status, statusError, onRefresh, onToast }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const online = !!status?.online;
  const unlocked = online && status?.health?.locked !== true;
  const base = useMemo(() => fromStatus(status?.policy), [status?.policy]);
  const baseKey = useMemo(() => JSON.stringify(base), [base]);
  const [draft, setDraft] = useState<DraftPolicy | null>(null);
  const [syncedKey, setSyncedKey] = useState("");
  const dirty = !!draft && JSON.stringify(draft) !== baseKey;
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;

  useEffect(() => {
    if (!status) return;
    if (!draft || (!dirtyRef.current && syncedKey !== baseKey)) {
      setDraft(base);
      setSyncedKey(baseKey);
    }
  }, [status, base, baseKey, syncedKey, draft]);

  const [entries, setEntries] = useState<CredentialEntry[] | null>(null);
  const [entriesLoading, setEntriesLoading] = useState(false);
  const [entriesError, setEntriesError] = useState<string | null>(null);
  const [selectedEntry, setSelectedEntry] = useState("");
  const [hostInput, setHostInput] = useState("");
  const [saving, setSaving] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const loadEntries = useCallback(async () => {
    if (!unlocked) {
      setEntries(null);
      return;
    }
    setEntriesLoading(true);
    const r = await api("entries", { query: "", limit: 1000 });
    if (!alive.current) return;
    setEntriesLoading(false);
    if (r.ok && Array.isArray(r.items)) {
      setEntries(r.items as CredentialEntry[]);
      setEntriesError(null);
    } else {
      setEntriesError(r.error || t.defaultErr);
    }
  }, [unlocked, t.defaultErr]);

  useEffect(() => {
    void loadEntries();
  }, [loadEntries]);

  // If nothing is selected yet, preselect the first entry that already has an allowlist.
  useEffect(() => {
    if (selectedEntry) return;
    if (draft && Object.keys(draft.entry_hosts).length > 0) {
      setSelectedEntry(Object.keys(draft.entry_hosts)[0]);
    }
  }, [draft, selectedEntry]);

  const selectedItem = useMemo(
    () => (entries || []).find((e) => e.path === selectedEntry || e.title === selectedEntry) || null,
    [entries, selectedEntry],
  );
  const derivedHost = useMemo(() => {
    if (selectedItem?.url) {
      try {
        return new URL(selectedItem.url).hostname.toLowerCase();
      } catch {
        return "";
      }
    }
    return "";
  }, [selectedItem]);

  if (!status) {
    return (
      <div className="kpb-card" aria-busy="true">
        <div className="kpb-skel-head short" />
        <Skeleton lines={6} />
      </div>
    );
  }
  if (!draft) return null;

  const edit = (patch: Partial<DraftPolicy>) => {
    setDraft((prev) => (prev ? { ...prev, ...patch } : prev));
    setConfirming(false);
  };

  const tags = draft.entry_hosts[selectedEntry] || [];
  const addHost = () => {
    const s = hostInput.trim().toLowerCase();
    if (!selectedEntry.trim()) {
      onToast("error", t.policyEntrySelectPlaceholder);
      return;
    }
    const value = s;
    if (!isHostValid(value)) {
      onToast("error", t.policyHostInvalid);
      return;
    }
    const entryName = selectedEntry.trim();
    const nextTags = Array.from(new Set([...(draft.entry_hosts[entryName] || []), value]));
    edit({ entry_hosts: { ...draft.entry_hosts, [entryName]: nextTags } });
    setHostInput("");
  };

  const removeHost = (entryName: string, host: string) => {
    const rest = (draft.entry_hosts[entryName] || []).filter((h) => h !== host);
    const next = { ...draft.entry_hosts };
    if (rest.length) next[entryName] = rest;
    else delete next[entryName];
    edit({ entry_hosts: next });
  };

  const resetDraft = () => {
    setDraft(base);
    setConfirming(false);
  };

  const requestSave = () => {
    if (!online) {
      onToast("error", t.policyEntryHostsOffline);
      return;
    }
    if (dirty) setConfirming(true);
  };

  const doSave = async () => {
    if (!draft || saving || !online) return;
    const minutes = Number(draft.idle_lock_minutes);
    if (!Number.isFinite(minutes) || minutes < 0 || minutes > 1440) {
      onToast("error", t.policyIdleInvalid);
      setConfirming(false);
      return;
    }
    setSaving(true);
    const patch = {
      host_enforcement: draft.host_enforcement,
      approve_unknown_hosts: draft.approve_unknown_hosts,
      approval_mode: draft.approval_mode,
      approval_timeout_sec: draft.approval_timeout_sec,
      idle_lock_minutes: minutes,
      lock_mode: draft.lock_mode,
      entry_hosts: draft.entry_hosts,
      default_allow_hosts: draft.default_allow_hosts,
      lock_on_lock_screen: draft.lock_on_lock_screen,
      lock_on_resume: draft.lock_on_resume,
    };
    const r = await api("policy-save", { patch });
    if (!alive.current) return;
    setSaving(false);
    setConfirming(false);
    if (!r.ok) {
      onToast("error", r.error || t.defaultErr);
      return;
    }
    const nextDraft = fromBrokerResponse(r);
    setDraft(nextDraft);
    setSyncedKey(JSON.stringify(nextDraft));
    onToast("ok", t.policySaved);
    await onRefresh();
  };

  const idleOptions = Array.from(new Set([0, 15, 30, 60, 120, 240, 480, 1440].concat([Number(draft.idle_lock_minutes) || 0]))).sort(
    (a, b) => a - b,
  );
  const sessionMode = draft.lock_mode === "dsh_session";
  const enablingSession = sessionMode && base.lock_mode !== "dsh_session";
  const activeOtherAutoLocks = [
    draft.lock_on_lock_screen ? t.policyLockScreen : "",
    draft.lock_on_resume ? t.policyLockResume : "",
  ]
    .filter(Boolean)
    .join(lang === "zh" ? "、" : ", ");

  return (
    <>
      {statusError && (
        <div className="kpb-inline-warn" role="status">
          <span>{t.statusUnreadable} · {statusError}</span>
          <button className="kpb-btn small ghost" type="button" onClick={() => void onRefresh()}>{t.retry}</button>
        </div>
      )}
      <div className="kpb-card">
        <div className="kpb-card-head">
          <div>
            <h2 className="kpb-h2">{t.policyTitle}</h2>
            <div className="kpb-hint" style={{ marginTop: 4 }}>{t.policyIntro}</div>
          </div>
          <span className={`kpb-tag ${dirty ? "warn" : ""}`}>{dirty ? t.policyDirty : t.saved}</span>
        </div>
        {!online && (
          <div className="kpb-notice error" role="alert">{t.policyEntryHostsOffline}</div>
        )}

        <div className="kpb-field" style={{ marginTop: 14 }}>
          <label className="kpb-label" htmlFor="kpb-lock-mode">{t.policyLockModeTitle}</label>
          <select
            id="kpb-lock-mode"
            className="kpb-select"
            value={draft.lock_mode}
            onChange={(e) => edit({ lock_mode: e.target.value === "dsh_session" ? "dsh_session" : "standard" })}
          >
            <option value="standard">{t.policyLockModeStandard}</option>
            <option value="dsh_session">{t.policyLockModeSession}</option>
          </select>
          <div className="kpb-hint">{sessionMode ? t.policyLockModeSessionHint : t.policyLockModeStandardHint}</div>
        </div>
        {sessionMode && (
          <div className="kpb-notice warn" role="status" style={{ marginTop: 10 }}>
            {t.policyLockModeWarning}
          </div>
        )}
        {sessionMode && (
          <div className="kpb-hint" style={{ marginTop: 8 }}>{t.policyLockModeInactiveHint}</div>
        )}

        <div className="kpb-form-grid">
          <div className="kpb-field">
            <label className="kpb-label" htmlFor="kpb-host-enforcement">{t.policyHostTitle}</label>
            <select
              id="kpb-host-enforcement"
              className="kpb-select"
              value={draft.host_enforcement}
              onChange={(e) => edit({ host_enforcement: e.target.value === "enforce" ? "enforce" : "off" })}
            >
              <option value="off">{t.policyHostOffLabel}</option>
              <option value="enforce">{t.policyHostEnforceLabel}</option>
            </select>
          </div>

          <div className="kpb-field kpb-field-row">
            <div>
              <div className="kpb-label">{t.policyApprovalTitle}</div>
              <div className="kpb-hint">{t.policyApprovalDesc}</div>
            </div>
            <Toggle
              checked={draft.approve_unknown_hosts}
              onChange={(v) => edit({ approve_unknown_hosts: v })}
              label={t.policyApprovalTitle}
            />
          </div>

          <div className="kpb-field">
            <label className="kpb-label" htmlFor="kpb-approval-mode">{t.policyApprovalMode}</label>
            <select
              id="kpb-approval-mode"
              className="kpb-select"
              disabled={!draft.approve_unknown_hosts}
              value={draft.approval_mode}
              onChange={(e) => edit({ approval_mode: e.target.value === "dsh" ? "dsh" : "tk" })}
            >
              <option value="dsh">{t.policyApprovalModeDsh}</option>
              <option value="tk">{t.policyApprovalModeTk}</option>
            </select>
          </div>

          <div className="kpb-field">
            <label className="kpb-label" htmlFor="kpb-idle-lock">{t.policyIdleTitle}</label>
            <select
              id="kpb-idle-lock"
              className="kpb-select"
              disabled={sessionMode}
              value={Number(draft.idle_lock_minutes) || 0}
              onChange={(e) => edit({ idle_lock_minutes: Number(e.target.value) || 0 })}
            >
              {idleOptions.map((m) => (
                <option key={m} value={m}>
                  {m === 0 ? t.policyIdleOffOption : `${m} ${t.idleLockMinutes}`}
                </option>
              ))}
            </select>
            <div className="kpb-hint">{t.policyIdleHint}</div>
          </div>

          <div className="kpb-field kpb-field-row">
            <div>
              <div className="kpb-label">{t.policyLockScreen}</div>
              <div className="kpb-hint">{t.policyLockScreenHint}</div>
            </div>
            <Toggle
              checked={draft.lock_on_lock_screen}
              disabled={sessionMode}
              onChange={(v) => edit({ lock_on_lock_screen: v })}
              label={t.policyLockScreen}
            />
          </div>

          <div className="kpb-field kpb-field-row">
            <div>
              <div className="kpb-label">{t.policyLockResume}</div>
              <div className="kpb-hint">{t.policyLockResumeHint}</div>
            </div>
            <Toggle
              checked={draft.lock_on_resume}
              disabled={sessionMode}
              onChange={(v) => edit({ lock_on_resume: v })}
              label={t.policyLockResume}
            />
          </div>
        </div>

        {!sessionMode && Number(draft.idle_lock_minutes) === 0 && activeOtherAutoLocks && (
          <div className="kpb-notice warn" role="status" style={{ marginTop: 12, marginBottom: 0 }}>
            {fmt(t.idleOffOtherLocksOn, { triggers: activeOtherAutoLocks })}
          </div>
        )}

        {draft.approve_unknown_hosts && draft.approval_mode !== "dsh" && (
          <div className="kpb-notice" style={{ marginTop: 12, marginBottom: 0 }}>{t.policyMismatch}</div>
        )}
      </div>

      <div className="kpb-card">
        <div className="kpb-card-head">
          <div>
            <h2 className="kpb-h2">{t.policyEntryHostsTitle}</h2>
            <div className="kpb-hint" style={{ marginTop: 4 }}>{t.policyEntryHint}</div>
          </div>
          <button className="kpb-btn small" type="button" disabled={!unlocked || entriesLoading} onClick={() => void loadEntries()}>
            {entriesLoading ? <Spinner size={12} /> : null}
            {t.refresh}
          </button>
        </div>
        {!online ? (
          <div className="kpb-notice" style={{ marginBottom: 0 }}>{t.policyEntryHostsOffline}</div>
        ) : !unlocked ? (
          <div className="kpb-notice" style={{ marginBottom: 0 }}>{t.policyEntryHostsLocked}</div>
        ) : (
          <>
            {entriesError && (
              <div className="kpb-notice error" role="alert">
                {entriesError}
                <div className="kpb-actions" style={{ marginTop: 8 }}>
                  <button className="kpb-btn small" type="button" onClick={() => void loadEntries()}>{t.retry}</button>
                </div>
              </div>
            )}
            <div className="kpb-form">
              <label className="kpb-label" htmlFor="kpb-entry-select">{t.policyEntrySelect}</label>
              <input
                id="kpb-entry-select"
                className="kpb-input"
                list="kpb-entry-datalist"
                placeholder={t.policyEntrySelectPlaceholder}
                value={selectedEntry}
                onChange={(e) => {
                  setSelectedEntry(e.target.value);
                  setHostInput("");
                  setConfirming(false);
                }}
              />
              <datalist id="kpb-entry-datalist">
                {(entries || []).map((e, i) => (
                  <option key={`${e.path || e.title || "entry"}::${e.username || ""}::${i}`} value={e.path}>
                    {e.username ? `${e.username}${e.url ? " · " + e.url : ""}` : e.url || e.title}
                  </option>
                ))}
              </datalist>
              {entries && <span className="kpb-hint">{fmt(t.entriesCount, { n: entries.length })}</span>}
            </div>
            {selectedEntry && (
              <div className="kpb-entryhost-editor">
                <div className="kpb-tag-list">
                  {tags.length === 0 ? (
                    <span className="kpb-hint">{t.policyNoEntryHosts}</span>
                  ) : (
                    tags.map((host) => (
                      <span key={host} className={`kpb-tag editable ${host === derivedHost ? "accent" : ""}`}>
                        {host}
                        <button
                          type="button"
                          className="kpb-tag-x"
                          aria-label={fmt(t.policyHostRemove, { host })}
                          title={fmt(t.policyHostRemove, { host })}
                          onClick={() => removeHost(selectedEntry, host)}
                        >
                          ×
                        </button>
                      </span>
                    ))
                  )}
                </div>
                {derivedHost && (
                  <div className="kpb-hint" style={{ marginTop: 6 }}>{fmt(t.policyDerivedHost, { host: derivedHost })}</div>
                )}
                <div className="kpb-form">
                  <input
                    className="kpb-input"
                    placeholder={t.policyHostAddPlaceholder}
                    aria-label={t.policyHostAddPlaceholder}
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addHost();
                      }
                    }}
                  />
                  <button className="kpb-btn" type="button" onClick={addHost}>{t.policyHostAdd}</button>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      <div className="kpb-card kpb-savebar">
        {confirming && (
          <div className="kpb-notice kpb-confirm" role="alert" style={{ marginBottom: 12 }}>
            <div className="kpb-alert-title" style={{ fontSize: 13 }}>
              {enablingSession ? t.policyLockModeConfirmTitle : t.policyConfirmTitle}
            </div>
            <div className="kpb-hint">{enablingSession ? t.policyLockModeConfirmHint : t.policyConfirmHint}</div>
            <div className="kpb-actions" style={{ marginTop: 10 }}>
              <button className="kpb-btn primary" type="button" disabled={saving} onClick={() => void doSave()}>
                {saving ? <Spinner /> : null}
                {saving ? t.policySaving : t.policyConfirm}
              </button>
              <button className="kpb-btn ghost" type="button" disabled={saving} onClick={() => setConfirming(false)}>
                {t.cancel}
              </button>
            </div>
          </div>
        )}
        <div className="kpb-actions" style={{ marginTop: 0 }}>
          <button className="kpb-btn primary" type="button" disabled={!dirty || saving || !online} onClick={requestSave}>
            {saving ? <Spinner /> : null}
            {saving ? t.policySaving : t.policySave}
          </button>
          <button className="kpb-btn ghost" type="button" disabled={!dirty || saving} onClick={resetDraft}>
            {t.policyReset}
          </button>
          <span className="kpb-hint" style={{ marginLeft: "auto" }}>
            {!dirty ? t.policyNoChanges : t.policyDirty}
          </span>
        </div>
      </div>
    </>
  );
}
