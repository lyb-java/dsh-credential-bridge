import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type AuditRecord } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { ACTIONS, AuditRow, fmtDateTime } from "../format";
import { ErrorDetails, Skeleton, Spinner } from "../ui";
import type { TabProps } from "./OverviewTab";

const PAGE = 40;
const MAX = 200;

export function AuditTab({ status, onOpenTab }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const online = !!status?.online;
  const [items, setItems] = useState<AuditRecord[] | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [entryInput, setEntryInput] = useState("");
  const [entryFilter, setEntryFilter] = useState("");
  const [verify, setVerify] = useState<any>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const reqId = useRef(0);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  useEffect(() => {
    const id = window.setTimeout(() => setEntryFilter(entryInput.trim()), 280);
    return () => window.clearTimeout(id);
  }, [entryInput]);

  const load = useCallback(
    async (tail: number) => {
      const my = ++reqId.current;
      setLoading(true);
      const r = await api("audit", { tail: tail + 1, action, entry: entryFilter });
      if (!alive.current || my !== reqId.current) return;
      setLoading(false);
      if (r.ok && Array.isArray(r.items)) {
        const all = r.items as AuditRecord[];
        setHasMore(all.length > tail);
        setItems(all.slice(all.length > tail ? 1 : 0));
        setError(null);
      } else {
        setError(r.error || t.auditLoadFailed);
      }
    },
    [action, entryFilter, t.auditLoadFailed],
  );

  useEffect(() => {
    setVerify(null);
    setLimit(PAGE);
    if (!online) {
      setItems(null);
      setError(null);
      return;
    }
    void load(PAGE);
  }, [online, load]);

  const verifyChain = async () => {
    setVerifyBusy(true);
    setVerify(null);
    const r = await api("audit-verify");
    if (alive.current) setVerify(r && r.ok ? { ...r, at: Date.now() } : r);
    await load(limit);
    if (alive.current) setVerifyBusy(false);
  };

  const loadMore = () => {
    const next = Math.min(MAX, limit + PAGE);
    setLimit(next);
    void load(next);
  };

  const actionOptions = useMemo(() => {
    const keys = new Set<string>(Object.keys(ACTIONS));
    for (const it of items || []) if (it.action) keys.add(it.action);
    return Array.from(keys).sort();
  }, [items]);

  const hasFilters = action !== "" || entryFilter !== "";
  const clearFilters = () => {
    setAction("");
    setEntryInput("");
    setEntryFilter("");
  };

  if (!status) {
    return (
      <div className="kpb-card" aria-busy="true">
        <div className="kpb-skel-head short" />
        <Skeleton lines={7} />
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
        <p className="kpb-text">{t.auditEmpty}</p>
        <div className="kpb-actions">
          <button className="kpb-btn primary" type="button" onClick={() => onOpenTab("overview")}>{t.goStart}</button>
        </div>
      </div>
    );
  }

  return (
    <div className="kpb-card">
      <div className="kpb-card-head wrap">
        <h2 className="kpb-h2">{t.tabAudit}</h2>
        <div className="kpb-toolbar">
          <button className="kpb-btn small" type="button" disabled={loading || verifyBusy} onClick={() => void load(limit)}>
            {loading ? <Spinner size={13} /> : null}
            {t.auditRefresh}
          </button>
          <button className="kpb-btn small" type="button" disabled={loading || verifyBusy} onClick={() => void verifyChain()}>
            {verifyBusy ? <Spinner size={13} /> : null}
            {t.auditVerify}
          </button>
        </div>
      </div>

      <div className="kpb-filters">
        <label className="kpb-filter">
          <span className="kpb-k">{t.auditFilterAction}</span>
          <select className="kpb-select small" value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="">{t.auditAllActions}</option>
            {actionOptions.map((a) => (
              <option key={a} value={a}>
                {ACTIONS[a] ? (lang === "zh" ? ACTIONS[a].zh : ACTIONS[a].en) : a}
              </option>
            ))}
          </select>
        </label>
        <label className="kpb-filter grow">
          <span className="kpb-k">{t.auditFilterEntry}</span>
          <input
            className="kpb-input"
            placeholder={t.auditFilterPlaceholder}
            value={entryInput}
            onChange={(e) => setEntryInput(e.target.value)}
            aria-label={t.auditFilterEntry}
          />
        </label>
        {hasFilters && (
          <button className="kpb-btn small ghost" type="button" onClick={clearFilters}>
            {t.auditClearFilters}
          </button>
        )}
      </div>

      {verify && verify.ok === true && (
        <div className={`kpb-notice ${verify.result?.ok ? "ok" : "error"}`} role="status">
          {verify.result?.ok
            ? `${t.auditOk} · ${t.auditLines}: ${verify.result?.lines ?? "?"}`
            : `${t.auditBad} · ${t.auditFirstBad}: ${verify.result?.first_bad ?? "?"} · ${verify.result?.error || ""}`}
          {verify.at ? ` · ${fmt(t.auditVerifyAt, { time: fmtDateTime(verify.at) })}` : ""}
        </div>
      )}
      {verify && verify.ok === false && (
        <div className="kpb-notice error" role="alert">
          <ErrorDetails text={verify.error || t.defaultErr} />
        </div>
      )}
      {error && (
        <div className="kpb-notice error" role="alert">
          {t.auditLoadFailed}
          <ErrorDetails text={error} />
        </div>
      )}

      {!items && !error ? (
        <Skeleton lines={8} />
      ) : items && items.length === 0 ? (
        <div className="kpb-empty">{hasFilters ? t.auditNoMatch : t.auditEmpty}</div>
      ) : (
        <div aria-busy={loading}>
          {(items || []).slice().reverse().map((it, i) => (
            <AuditRow key={String(it.hash ?? it.seq ?? i)} it={it} />
          ))}
        </div>
      )}

      <div className="kpb-list-footer">
        <span className="kpb-hint">
          {fmt(t.auditShowing, { n: items ? items.length : 0, max: MAX })}
          {hasMore ? " · …" : ""}
        </span>
        {hasMore && limit < MAX && (
          <button className="kpb-btn small" type="button" disabled={loading} onClick={loadMore}>
            {loading ? <Spinner size={13} /> : null}
            {t.auditLoadMore}
          </button>
        )}
        {!hasMore && items && items.length > 0 && limit >= MAX && <span className="kpb-hint">{t.auditLoadedAll}</span>}
      </div>
      <p className="kpb-hint" style={{ marginTop: 10, marginBottom: 0 }}>{t.auditNote}</p>
    </div>
  );
}
