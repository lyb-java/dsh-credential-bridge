import { useCallback, useEffect, useState } from "react";
import type { BridgeStatus } from "./api";
import { getStatusSnapshot, refreshStatus, subscribeStatus } from "./status";
import { STRINGS, useLang } from "./i18n";
import { CSS } from "./styles";
import { KeyGlyph, RefreshGlyph } from "./icons";
import { Spinner, ToastHost, type ToastMessage } from "./ui";
import type { TabId } from "./types";
import { OverviewTab, type TabProps } from "./tabs/OverviewTab";
import { CredentialsTab } from "./tabs/CredentialsTab";
import { PolicyTab } from "./tabs/PolicyTab";
import { AuditTab } from "./tabs/AuditTab";
import { ApprovalsTab } from "./tabs/ApprovalsTab";
import { DiagnosticsTab } from "./tabs/DiagnosticsTab";

const TAB_ORDER: TabId[] = ["overview", "credentials", "policy", "audit", "approvals", "diagnostics"];

export function BridgePage() {
  const lang = useLang();
  const t = STRINGS[lang];
  const [status, setStatus] = useState<BridgeStatus | null>(() => getStatusSnapshot());
  const [statusError, setStatusError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>("overview");
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const refresh = useCallback(async () => await refreshStatus(), []);

  useEffect(
    () =>
      subscribeStatus((s, err) => {
        setStatus(s);
        setStatusError(err);
      }),
    [],
  );

  const onToast = useCallback((kind: "ok" | "error", text: string) => {
    setToast({ id: Date.now() + Math.floor(Math.random() * 1000), kind, text });
  }, []);
  const closeToast = useCallback((id: number) => {
    setToast((prev) => (prev && prev.id === id ? null : prev));
  }, []);

  const refreshNow = async () => {
    setRefreshing(true);
    await refresh();
    setRefreshing(false);
  };

  const online = !!status?.online;
  const locked = online && status?.health?.locked === true;
  const degraded = statusError !== null;
  const stateDot = degraded ? (status ? "warn" : "bad") : !status ? "" : !online ? "bad" : locked ? "locked" : "ok";
  const stateText = degraded
    ? status
      ? t.statusStale
      : t.statusUnreadable
    : !status
      ? t.loading
      : !online
        ? t.offline
        : locked
          ? t.locked
          : t.running;
  const pending = Number(status?.pendingApprovals) || 0;
  const sessionKeep = online && !locked && (status?.policy?.lockMode === "dsh_session" || status?.health?.lock_mode === "dsh_session");

  const labels: Record<TabId, string> = {
    overview: t.tabOverview,
    credentials: t.tabCredentials,
    policy: t.tabPolicy,
    audit: t.tabAudit,
    approvals: t.tabApprovals,
    diagnostics: t.tabDiagnostics,
  };
  const tabProps: TabProps = {
    status,
    statusError,
    onRefresh: refresh,
    onToast,
    onOpenTab: setTab,
  };

  const onTabKey = (e: React.KeyboardEvent<HTMLButtonElement>, id: TabId) => {
    const idx = TAB_ORDER.indexOf(id);
    let next: TabId | null = null;
    if (e.key === "ArrowRight") next = TAB_ORDER[(idx + 1) % TAB_ORDER.length];
    else if (e.key === "ArrowLeft") next = TAB_ORDER[(idx - 1 + TAB_ORDER.length) % TAB_ORDER.length];
    else if (e.key === "Home") next = TAB_ORDER[0];
    else if (e.key === "End") next = TAB_ORDER[TAB_ORDER.length - 1];
    if (next) {
      e.preventDefault();
      setTab(next);
      const el = document.getElementById(`kpb-tab-${next}`) as HTMLButtonElement | null;
      el?.focus();
    }
  };

  return (
    <div className="kpb-page">
      <style>{CSS}</style>
      <div className="kpb-head">
        <div className="kpb-logo">
          <KeyGlyph size={24} />
        </div>
        <div>
          <h1 className="kpb-title">{t.title}</h1>
          <div className="kpb-sub">{t.subtitle}</div>
        </div>
        <div className="kpb-head-right">
          <span className="kpb-badge">
            <span className={`kpb-dot ${stateDot}`} />
            {stateText}
          </span>
          {sessionKeep ? (
            <span className="kpb-badge" style={{ color: "var(--dsw-alias-state-warn-primary)" }}>
              {t.headerSessionKeep}
            </span>
          ) : null}
          {online && status?.health?.version ? <span className="kpb-badge quiet">broker v{status.health.version}</span> : null}
          <button
            className="kpb-btn icon"
            type="button"
            title={t.refresh}
            aria-label={t.refresh}
            disabled={refreshing}
            onClick={() => void refreshNow()}
          >
            {refreshing ? <Spinner size={14} /> : <RefreshGlyph />}
          </button>
        </div>
      </div>

      {degraded ? (
        <div className="kpb-notice warn" role="status">
          {t.statusStale}
          {statusError ? ` · ${statusError}` : ""}
        </div>
      ) : null}

      <div className="kpb-tabs" role="tablist" aria-label={t.title}>
        {TAB_ORDER.map((id) => (
          <button
            key={id}
            id={`kpb-tab-${id}`}
            className={`kpb-tab ${tab === id ? "active" : ""}`}
            type="button"
            role="tab"
            aria-selected={tab === id}
            aria-controls={`kpb-panel-${id}`}
            tabIndex={tab === id ? 0 : -1}
            onClick={() => setTab(id)}
            onKeyDown={(e) => onTabKey(e, id)}
          >
            {labels[id]}
            {id === "approvals" && pending > 0 ? <span className="kpb-tab-badge" aria-label={`${pending}`}>{pending}</span> : null}
          </button>
        ))}
      </div>

      <div id={`kpb-panel-${tab}`} role="tabpanel" aria-labelledby={`kpb-tab-${tab}`}>
        {tab === "overview" && <OverviewTab {...tabProps} />}
        {tab === "credentials" && <CredentialsTab {...tabProps} />}
        {tab === "policy" && <PolicyTab {...tabProps} />}
        {tab === "audit" && <AuditTab {...tabProps} />}
        {tab === "approvals" && <ApprovalsTab {...tabProps} />}
        {tab === "diagnostics" && <DiagnosticsTab {...tabProps} />}
      </div>

      <div className="kpb-footer">{t.memoryFooter}</div>
      <ToastHost toast={toast} onClose={closeToast} />
    </div>
  );
}
