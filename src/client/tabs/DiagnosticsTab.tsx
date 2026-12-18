import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Diagnostics } from "../api";
import { STRINGS, fmt, useLang } from "../i18n";
import { fmtDateTime, fmtUptime } from "../format";
import { ErrorDetails, Skeleton, Spinner } from "../ui";
import type { TabProps } from "./OverviewTab";

type CheckState = "ok" | "bad" | "warn" | "neutral";

function CheckRow({
  state,
  label,
  detail,
  path,
}: {
  state: CheckState;
  label: string;
  detail: string;
  path?: string | null;
}) {
  const glyph = state === "ok" ? "✓" : state === "bad" ? "✕" : state === "warn" ? "!" : "·";
  return (
    <div className="kpb-check-row">
      <span className={`kpb-check-icon ${state}`} aria-hidden="true">{glyph}</span>
      <div className="kpb-check-main">
        <div className="kpb-check-label">{label}</div>
        <div className="kpb-check-detail">{detail}</div>
        {path && path !== detail ? <div className="kpb-check-path">{path}</div> : null}
      </div>
    </div>
  );
}

export function DiagnosticsTab({ status, onRefresh, onToast }: TabProps) {
  const lang = useLang();
  const t = STRINGS[lang];
  const [diag, setDiag] = useState<Diagnostics | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const [busy, setBusy] = useState("");
  const [confirmRestart, setConfirmRestart] = useState(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    const r = await api("diagnostics");
    if (!alive.current) return;
    setLoading(false);
    if (r && r.ok !== false) {
      setDiag(r as Diagnostics);
      setError(null);
      setCheckedAt(Date.now());
    } else {
      setError(r?.error || t.defaultErr);
    }
  }, [t.defaultErr]);

  useEffect(() => {
    void load();
    // Re-check when broker comes online/goes offline or vault lock state flips.
  }, [load, status?.online, status?.health?.locked]);

  const start = async () => {
    setBusy("start");
    const r = await api("start");
    if (!r.ok) onToast("error", `${t.startFailed}：${r.error || t.defaultErr}`);
    else onToast("ok", r.locked ? t.startedLocked : t.startedUnlocked);
    await onRefresh();
    await load();
    setBusy("");
  };

  const restart = async () => {
    setConfirmRestart(false);
    setBusy("restart");
    const r = await api("restart");
    if (!r.ok) onToast("error", `${t.startFailed}：${r.error || t.defaultErr}`);
    else onToast("ok", r.locked ? t.startedLocked : t.startedUnlocked);
    await onRefresh();
    await load();
    setBusy("");
  };

  if (!diag && !error) {
    return (
      <div className="kpb-card" aria-busy="true">
        <div className="kpb-skel-head short" />
        <Skeleton lines={7} />
      </div>
    );
  }

  const paths = diag?.paths;
  const h = diag?.health;
  const audit = diag?.audit;

  return (
    <>
      <div className="kpb-card">
        <div className="kpb-card-head">
          <div>
            <h2 className="kpb-h2">{t.diagTitle}</h2>
            <div className="kpb-hint" style={{ marginTop: 4 }}>{t.diagHint}</div>
          </div>
          <button className="kpb-btn small" type="button" disabled={loading || !!busy} onClick={() => void load()}>
            {loading ? <Spinner size={13} /> : null}
            {loading ? t.diagRunning : t.diagRun}
          </button>
        </div>

        {error && (
          <div className="kpb-notice error" role="alert">
            {error}
            <ErrorDetails text={error} />
          </div>
        )}

        {diag && (
          <>
            {!diag.online && (
              <div className="kpb-notice warn">
                {t.diagOfflineHint}
                {diag.error ? ` (${diag.error})` : ""}
              </div>
            )}
            <div className="kpb-checks">
              <CheckRow
                state={diag.online ? "ok" : "bad"}
                label={t.diagCheckBroker}
                detail={
                  diag.online && h
                    ? fmt(t.diagCheckVersion, {
                        version: h.version || "?",
                        port: h.port ?? diag.port ?? "?",
                        uptime: fmtUptime(Number(h.uptime_sec) || 0),
                      })
                    : diag.error || t.offlineTitle
                }
              />
              {diag.online && h && (
                <CheckRow
                  state={h.locked ? "warn" : "ok"}
                  label={t.diagCheckLocked}
                  detail={h.locked ? t.diagLocked : fmt(t.diagUnlocked, { n: h.entries ?? "?" })}
                />
              )}
              <CheckRow
                state={paths?.brokerScriptExists ? "ok" : "bad"}
                label={t.diagCheckScript}
                detail={paths?.brokerScriptExists ? t.diagOk : t.diagMissing}
                path={paths?.brokerScript}
              />
              <CheckRow
                state={paths?.configExists ? "ok" : "bad"}
                label={t.diagCheckConfig}
                detail={paths?.configExists ? t.diagOk : t.diagMissing}
                path={paths?.configPath}
              />
              <CheckRow
                state={paths?.tokenExists ? "ok" : "bad"}
                label={t.diagCheckToken}
                detail={paths?.tokenExists ? t.diagOk : t.diagMissing}
                path={paths?.stateDir}
              />
              <CheckRow
                state={paths?.databaseExists ? "ok" : "bad"}
                label={t.diagCheckDatabase}
                detail={paths?.databaseExists ? t.diagOk : t.diagMissing}
                path={paths?.database || "—"}
              />
              <CheckRow
                state={paths?.masterDpapiExists ? "ok" : "warn"}
                label={t.diagCheckDpapi}
                detail={
                  paths?.masterDpapiExists && paths.masterDpapiMtime
                    ? fmt(t.diagDpapiPresent, { time: fmtDateTime(paths.masterDpapiMtime) })
                    : t.diagDpapiAbsent
                }
              />
              <CheckRow
                state={diag.pythonAvailable === false ? "bad" : "neutral"}
                label={t.diagCheckPython}
                detail={diag.pythonAvailable === false ? t.diagPythonUnknown : diag.python || "—"}
              />
              <CheckRow
                state={!audit ? "neutral" : audit.ok ? "ok" : "bad"}
                label={t.diagCheckAudit}
                detail={
                  !audit
                    ? t.diagAuditNotRun
                    : audit.ok
                      ? fmt(t.diagAuditOk, { n: audit.lines ?? "?" })
                      : fmt(t.diagAuditBad, { line: audit.first_bad ?? "?" }) + (audit.error ? ` · ${audit.error}` : "")
                }
              />
            </div>
            <div className="kpb-list-footer">
              <span className="kpb-hint">
                {checkedAt ? fmt(t.diagLastVerified, { time: fmtDateTime(checkedAt) }) : ""}
              </span>
              <div className="kpb-toolbar">
                {diag.online ? (
                  !confirmRestart && (
                    <button className="kpb-btn" type="button" disabled={!!busy || loading} onClick={() => setConfirmRestart(true)}>
                      {busy === "restart" ? <Spinner /> : null}
                      {busy === "restart" ? t.diagRestarting : t.diagRestart}
                    </button>
                  )
                ) : (
                  <button className="kpb-btn primary" type="button" disabled={!!busy || loading} onClick={() => void start()}>
                    {busy === "start" ? <Spinner /> : null}
                    {busy === "start" ? t.starting : t.diagStart}
                  </button>
                )}
              </div>
            </div>
            {confirmRestart && (
              <div className="kpb-notice kpb-confirm" role="alert" style={{ marginTop: 12, marginBottom: 0 }}>
                <div className="kpb-alert-title" style={{ fontSize: 13 }}>{t.diagRestartConfirmTitle}</div>
                <div className="kpb-hint">{t.diagRestartConfirmHint}</div>
                <div className="kpb-actions" style={{ marginTop: 10 }}>
                  <button className="kpb-btn primary" type="button" disabled={!!busy} onClick={() => void restart()}>
                    {busy === "restart" ? <Spinner /> : null}
                    {busy === "restart" ? t.diagRestarting : t.diagRestartConfirm}
                  </button>
                  <button className="kpb-btn ghost" type="button" disabled={!!busy} onClick={() => setConfirmRestart(false)}>
                    {t.cancel}
                  </button>
                </div>
              </div>
            )}
            <p className="kpb-hint" style={{ marginTop: 12, marginBottom: 0 }}>{t.diagHintFix}</p>
          </>
        )}
      </div>
    </>
  );
}
