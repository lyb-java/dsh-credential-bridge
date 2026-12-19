import { useCallback, useEffect, useRef, useState } from "react";
import { api, type CredentialEntry } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { fmtDateTime, fmtRelative } from "../format";
import { CopyButton, ErrorDetails, ProgressRing, Skeleton, Spinner, useNow } from "../ui";
import type { TabProps } from "./OverviewTab";

const AUTO_TOTP_LIMIT = 24;
const PAGE_SIZE = 50;

function TotpCell({ entry, auto, lang }: { entry: string; auto: boolean; lang: "zh" | "en" }) {
  const t = STRINGS[lang];
  const [enabled, setEnabled] = useState(auto);
  const [code, setCode] = useState<string | null>(null);
  const [period, setPeriod] = useState(30);
  const [endsAt, setEndsAt] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const fetchCode = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setLoading(true);
    const r = await api("totp", { entry });
    inFlight.current = false;
    if (!alive.current) return;
    setLoading(false);
    if (r.ok && r.code) {
      const p = Number(r.period) || 30;
      setCode(String(r.code));
      setPeriod(p);
      setEndsAt(Date.now() + (Number(r.remaining) || p) * 1000);
      setError(null);
    } else {
      setCode(null);
      setEndsAt(0);
      setError(r.error || t.totpError);
    }
  }, [entry, t.totpError]);

  useEffect(() => {
    if (enabled) void fetchCode();
  }, [enabled, fetchCode]);

  const now = useNow(250, enabled && endsAt > 0);
  useEffect(() => {
    if (!enabled || !endsAt) return;
    if (now >= endsAt + 250) void fetchCode();
  }, [enabled, endsAt, now, fetchCode]);

  const remaining = endsAt ? Math.max(0, Math.ceil((endsAt - now) / 1000)) : 0;

  if (!enabled) {
    return (
      <button type="button" className="kpb-btn small" onClick={() => setEnabled(true)}>
        {t.totpShow}
      </button>
    );
  }
  if (error) {
    return (
      <span className="kpb-totp err">
        <span className="kpb-hint" title={error}>{t.totpError}</span>
        <button type="button" className="kpb-btn small" onClick={() => void fetchCode()}>{t.retry}</button>
      </span>
    );
  }
  if (!code) {
    return (
      <span className="kpb-totp">
        <Spinner size={13} />
        <span className="kpb-hint">{t.auditLoading}</span>
      </span>
    );
  }
  const grouped = code.length > 4 ? `${code.slice(0, code.length - 3)} ${code.slice(-3)}` : code;
  return (
    <span className="kpb-totp">
      <ProgressRing remaining={remaining} total={period} size={28} label={fmt(t.totpRemaining, { n: remaining })} />
      <span className="kpb-totp-code" title={t.totpRemaining.replace("{n}", String(remaining))}>{grouped}</span>
      <CopyButton text={code} label={t.copy} className="kpb-btn small ghost" />
      <button type="button" className="kpb-btn small ghost" onClick={() => setEnabled(false)}>
        {t.totpHide}
      </button>
    </span>
  );
}

export function CredentialsTab({ status, onOpenTab, onToast }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [items, setItems] = useState<CredentialEntry[] | null>(null);
  const [count, setCount] = useState(0);
  const [truncated, setTruncated] = useState(false);
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reqId = useRef(0);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const unlocked = !!status?.online && status?.health?.locked !== true;
  const online = !!status?.online;

  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(query.trim()), 280);
    return () => window.clearTimeout(id);
  }, [query]);

  const load = useCallback(async (q: string) => {
    const my = ++reqId.current;
    setLoading(true);
    const r = await api("entries", { query: q, limit: 1000 });
    if (!alive.current || my !== reqId.current) return;
    setLoading(false);
    if (r.ok && Array.isArray(r.items)) {
      setItems(r.items as CredentialEntry[]);
      setCount(Number(r.count) || r.items.length);
      setTruncated(r.truncated === true);
      setVisibleCount(PAGE_SIZE);
      setError(null);
    } else {
      setError(r.error || t.defaultErr);
    }
  }, [t.defaultErr]);

  useEffect(() => {
    if (!unlocked) {
      setItems(null);
      setVisibleCount(PAGE_SIZE);
      setError(null);
      return;
    }
    void load(debounced);
  }, [unlocked, debounced, load]);

  if (!status) {
    return (
      <div className="kpb-card" aria-busy="true">
        <div className="kpb-skel-head short" />
        <Skeleton lines={6} />
      </div>
    );
  }
  if (!online || !unlocked) {
    const showStart = !online;
    return (
      <div className="kpb-card warn">
        <div className="kpb-alert-title">
          <span className="kpb-dot bad" />
          {showStart ? t.offlineTitle : t.credLockedTitle}
        </div>
        <p className="kpb-text">{showStart ? t.credOfflineHint : t.credLockedHint}</p>
        <div className="kpb-actions">
          <button className="kpb-btn primary" type="button" onClick={() => onOpenTab("overview")}>
            {showStart ? t.goStart : t.goUnlock}
          </button>
        </div>
      </div>
    );
  }

  const allItems = items || [];
  const shownItems = allItems.slice(0, visibleCount);
  const hasMore = allItems.length > shownItems.length;
  let summary: string = t.loading;
  if (items) {
    summary =
      allItems.length > PAGE_SIZE
        ? fmt(t.entriesShowing, { shown: shownItems.length, total: allItems.length })
        : fmt(t.entriesCount, { n: count });
  }

  return (
    <div className="kpb-card">
      <div className="kpb-card-head wrap">
        <div>
          <h2 className="kpb-h2">{t.tabCredentials}</h2>
          <div className="kpb-hint">{summary}{truncated ? t.entriesTruncated : ""}</div>
        </div>
        <div className="kpb-toolbar">
          <input
            className="kpb-input kpb-search"
            type="search"
            placeholder={t.searchPlaceholder}
            aria-label={t.searchPlaceholder}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query && (
            <button type="button" className="kpb-btn small ghost" onClick={() => setQuery("")} title={t.clearSearch} aria-label={t.clearSearch}>
              ×
            </button>
          )}
          <button type="button" className="kpb-btn small" disabled={loading} onClick={() => void load(debounced)}>
            {loading ? <Spinner size={13} /> : null}
            {t.refresh}
          </button>
        </div>
      </div>
      {error && (
        <div className="kpb-notice error" role="alert">
          {error}
          <div className="kpb-actions" style={{ marginTop: 8 }}>
            <button className="kpb-btn small" type="button" onClick={() => void load(debounced)}>{t.retry}</button>
          </div>
        </div>
      )}
      {!items && !error ? (
        <Skeleton lines={8} />
      ) : items && items.length === 0 ? (
        <div className="kpb-empty">{t.noEntries}</div>
      ) : (
        <div className="kpb-entries" aria-busy={loading}>
          {shownItems.map((it, idx) => {
            const used = it.last_used ? fmtRelative(it.last_used, lang) : t.neverUsed;
            const hosts = it.allowed_hosts || [];
            const urlHost = (() => {
              try {
                const u = new URL(it.url);
                return u.hostname.toLowerCase();
              } catch {
                return "";
              }
            })();
            return (
              <div className="kpb-entry" key={`${it.path || it.title || "entry"}::${it.username || ""}::${idx}`}>
                <div className="kpb-entry-top">
                  <div className="kpb-entry-id">
                    <div className="kpb-entry-title-row">
                      <span className="kpb-entry-title">{it.title || it.path}</span>
                      {it.has_totp && <span className="kpb-tag accent">TOTP</span>}
                    </div>
                    {it.title && it.path && it.path !== it.title && <div className="kpb-entry-path">{it.path}</div>}
                    <div className="kpb-entry-url" title={it.url}>{it.url || "—"}</div>
                  </div>
                  <div className="kpb-entry-actions">
                    <span className="kpb-entry-user">
                      <span className="kpb-k">{t.usernameLabel || (lang === "zh" ? "用户名" : "Username")}</span>{" "}
                      <span className="kpb-mono">{it.username || t.noUsername}</span>
                    </span>
                    <CopyButton
                      text={it.username || ""}
                      label={t.copyUsername}
                      className="kpb-btn small"
                      disabled={!it.username}
                      title={t.copyUsername}
                    />
                  </div>
                </div>
                <div className="kpb-entry-meta">
                  <span className="kpb-entry-hosts">
                    <span className="kpb-k">{t.allowedHosts}</span>{" "}
                    {hosts.length === 0 ? (
                      <span className="kpb-hint">{t.noHosts}</span>
                    ) : (
                      hosts.map((h) => (
                        <span key={h} className={`kpb-tag ${h === urlHost ? "accent" : ""}`}>{h}</span>
                      ))
                    )}
                  </span>
                  <span className="kpb-entry-used" title={it.last_used ? fmtDateTime(it.last_used) : ""}>
                    <span className="kpb-k">{t.lastUsed}</span>{" "}
                    <span title={it.use_count ? fmt(t.usesCount, { n: it.use_count }) : ""}>{used}</span>
                    {it.use_count ? <span className="kpb-hint"> · {fmt(t.usesCount, { n: it.use_count })}</span> : null}
                  </span>
                  {it.has_totp && (
                    <TotpCell entry={it.path || it.title} auto={idx < AUTO_TOTP_LIMIT} lang={lang} />
                  )}
                </div>
              </div>
            );
          })}
          {allItems.length > PAGE_SIZE && (
            <div className="kpb-list-footer">
              <span className="kpb-hint">
                {fmt(t.entriesShowing, { shown: shownItems.length, total: allItems.length })}
              </span>
              {hasMore && (
                <button
                  type="button"
                  className="kpb-btn small"
                  onClick={() => setVisibleCount((n) => n + PAGE_SIZE)}
                >
                  {t.entriesShowMore}
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
