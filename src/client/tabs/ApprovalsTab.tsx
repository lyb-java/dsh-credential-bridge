import { useCallback, useEffect, useRef, useState } from "react";
import { api, type ApprovalHistory, type BridgeGrant, type PendingApproval } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { fmtDateTime, fmtRelative } from "../format";
import { ErrorDetails, ProgressRing, Skeleton, Spinner, useNow } from "../ui";
import type { TabProps } from "./OverviewTab";

function choiceLabel(decision: string | undefined, lang: "zh" | "en", t: typeof STRINGS["zh"]): string {
  switch (decision) {
    case "once":
      return t.approvalChoiceOnce;
    case "until_lock":
      return t.approvalChoiceUntilLock;
    case "deny":
      return t.approvalChoiceDeny;
    case "timeout":
      return t.approvalChoiceTimeout;
    default:
      return decision || "—";
  }
}

export function ApprovalsTab({ status, onOpenTab, onToast }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const online = !!status?.online;
  const [pending, setPending] = useState<PendingApproval[]>([]);
  const [history, setHistory] = useState<ApprovalHistory[]>([]);
  const [grants, setGrants] = useState<BridgeGrant[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState("");
  const alive = useRef(true);
  const seqRef = useRef(0);
  const quietInflight = useRef(false);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = useCallback(async (quiet: boolean) => {
    if (quiet && quietInflight.current) return;
    if (quiet) quietInflight.current = true;
    const seq = ++seqRef.current;
    if (!quiet) setLoading(true);
    const r = await api("approvals");
    if (!alive.current) return;
    // Drop late responses: only the newest request may update state.
    if (seq !== seqRef.current) return;
    quietInflight.current = false;
    setLoading(false);
    if (r.ok) {
      setPending(Array.isArray(r.items) ? (r.items as PendingApproval[]) : []);
      setHistory(Array.isArray(r.history) ? (r.history as ApprovalHistory[]) : []);
      setGrants(Array.isArray(r.grants) ? (r.grants as BridgeGrant[]) : []);
      setLoaded(true);
      setError(null);
    } else {
      setError(r.error || t.defaultErr);
    }
  }, [t.defaultErr]);

  useEffect(() => {
    if (!online) return;
    let id: number | null = null;
    const startPolling = () => {
      if (id !== null) return;
      id = window.setInterval(() => {
        if (document.visibilityState === "visible") void load(true);
      }, 2000);
    };
    const stopPolling = () => {
      if (id === null) return;
      window.clearInterval(id);
      id = null;
    };
    if (document.visibilityState === "visible") {
      void load(false);
      startPolling();
    }
    const onVis = () => {
      if (document.visibilityState === "visible") {
        void load(true);
        startPolling();
      } else {
        // No timer ticks while the page is hidden; refresh once on return.
        stopPolling();
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      stopPolling();
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [online, load]);

  const decide = async (id: string, choice: "once" | "until_lock" | "deny") => {
    setBusy(`decide:${id}:${choice}`);
    const r = await api("approval-decide", { id, choice });
    if (!r.ok) onToast("error", r.error || t.defaultErr);
    await load(false);
    setBusy("");
  };

  const revoke = async (g: BridgeGrant) => {
    const key = `revoke:${g.entry}|${g.host}|${g.action}`;
    setBusy(key);
    const r = await api("grants-revoke", { entry: g.entry, host: g.host, action: g.action });
    if (!r.ok) onToast("error", r.error || t.defaultErr);
    else onToast("ok", t.grantRevoked);
    await load(false);
    setBusy("");
  };

  const now = useNow(500, pending.length > 0);

  if (!status) {
    return (
      <div className="kpb-card" aria-busy="true">
        <div className="kpb-skel-head short" />
        <Skeleton lines={5} />
      </div>
    );
  }
  if (!online) {
    return (
      <div className="kpb-card warn">
        <div className="kpb-alert-title">
          <span className="kpb-dot bad" />
          {t.offlineTitle}
        </div>
        <div className="kpb-actions">
          <button className="kpb-btn primary" type="button" onClick={() => onOpenTab("overview")}>{t.goStart}</button>
        </div>
      </div>
    );
  }

  return (
    <>
      <div className="kpb-card">
        <div className="kpb-card-head">
          <h2 className="kpb-h2">{t.tabApprovals}</h2>
          <button className="kpb-btn small" type="button" disabled={loading} onClick={() => void load(false)}>
            {loading ? <Spinner size={13} /> : null}
            {t.approvalsRefresh}
          </button>
        </div>
        <p className="kpb-hint" style={{ marginTop: 0 }}>{t.approvalsIntro}</p>
        {error && (
          <div className="kpb-notice error" role="alert">
            {error}
            <ErrorDetails text={error} />
          </div>
        )}
        {!loaded && !error ? (
          <Skeleton lines={4} />
        ) : (
          <>
            <h3 className="kpb-h3">{t.approvalsPending} {pending.length > 0 ? <span className="kpb-count">{pending.length}</span> : null}</h3>
            {pending.length === 0 ? (
              <div className="kpb-empty small">{t.approvalsPendingNone}</div>
            ) : (
              <>
                {pending.map((p) => {
                  const total = Number(p.timeout) || 45;
                  const remaining = Math.min(total, Math.max(0, Math.ceil(Number(p.created || 0) + total - now / 1000)));
                  const stale = remaining <= 0;
                  return (
                    <div className="kpb-pending" key={p.id}>
                      <div className="kpb-pending-head">
                        <ProgressRing remaining={remaining} total={total} size={30} label={fmt(t.approvalPendingSince, { n: Math.max(0, total - remaining) })} />
                        <div className="kpb-pending-info">
                          <div className="kpb-pending-title">
                            <span>{p.entry}</span>
                            <span className="kpb-hint"> · {p.action} → </span>
                            <span className="kpb-mono">{p.host}</span>
                          </div>
                          {p.detail ? <div className="kpb-hint">{p.detail}</div> : null}
                          <div className="kpb-hint">
                            {stale ? t.approvalStale : `${remaining} ${t.autoDenyIn}`}
                          </div>
                        </div>
                      </div>
                      <div className="kpb-actions" style={{ marginTop: 8 }}>
                        <button className="kpb-btn small danger" type="button" disabled={!!busy || stale} onClick={() => void decide(p.id, "deny")}>{t.deny}</button>
                        <button className="kpb-btn small" type="button" disabled={!!busy || stale} onClick={() => void decide(p.id, "until_lock")}>{t.allowUntilLock}</button>
                        <button className="kpb-btn small primary" type="button" disabled={!!busy || stale} onClick={() => void decide(p.id, "once")}>{t.allowOnce}</button>
                      </div>
                    </div>
                  );
                })}
                <div className="kpb-hint" style={{ marginTop: 8 }}>{t.approvalsPendingHint}</div>
              </>
            )}

            <h3 className="kpb-h3" style={{ marginTop: 20 }}>{t.approvalsGrants} {grants.length > 0 ? <span className="kpb-count">{grants.length}</span> : null}</h3>
            {grants.length === 0 ? (
              <div className="kpb-empty small">{t.approvalsGrantsNone}</div>
            ) : (
              <div className="kpb-table">
                {grants.map((g) => {
                  const key = `revoke:${g.entry}|${g.host}|${g.action}`;
                  return (
                    <div className="kpb-grant-row" key={`${g.entry}|${g.host}|${g.action}`}>
                      <div className="kpb-grant-main">
                        <span className="kpb-grant-entry">{g.entry}</span>
                        <span className="kpb-hint"> · {g.action} → </span>
                        <span className="kpb-mono">{g.host}</span>
                      </div>
                      <button className="kpb-btn small danger" type="button" disabled={!!busy} onClick={() => void revoke(g)}>
                        {busy === key ? <Spinner size={12} /> : null}
                        {busy === key ? t.revoking : t.revokeGrant}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            <h3 className="kpb-h3" style={{ marginTop: 20 }}>{t.approvalsHistory}</h3>
            {history.length === 0 ? (
              <div className="kpb-empty small">{t.approvalsHistoryNone}</div>
            ) : (
              <div className="kpb-table">
                {history.map((h, i) => (
                  <div className="kpb-history-row" key={`${h.id || i}-${h.decided_at || i}`}>
                    <div className="kpb-history-main">
                      <span className={`kpb-decision ${h.decision || ""}`}>{choiceLabel(h.decision, lang, t)}</span>
                      <span className="kpb-grant-entry" style={{ marginLeft: 8 }}>{h.entry || "—"}</span>
                      <span className="kpb-hint"> · {h.action || "—"} → </span>
                      <span className="kpb-mono">{h.host || "—"}</span>
                      {h.detail ? <div className="kpb-hint" style={{ marginTop: 3 }}>{h.detail}</div> : null}
                    </div>
                    <div className="kpb-history-time" title={fmtDateTime(h.decided_at)}>
                      {fmtRelative(h.decided_at, lang)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}
