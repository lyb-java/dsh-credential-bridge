import { useCallback, useEffect, useRef, useState } from "react";
import { api, type PendingApproval } from "./api";
import { STRINGS, fmt, useLang } from "./i18n";
import { CSS } from "./styles";
import { ShieldGlyph } from "./icons";
import { ProgressRing, useNow } from "./ui";

function playBeep() {
  try {
    const Ctor = (window as any).AudioContext || (window as any).webkitAudioContext;
    if (!Ctor) return;
    const ctx = new Ctor();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.value = 880;
    gain.gain.setValueAtTime(0.0001, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.08, ctx.currentTime + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.4);
    osc.onended = () => {
      try {
        void ctx.close();
      } catch {
        /* ignore */
      }
    };
  } catch {
    /* audio is a best-effort nicety, never required */
  }
}

function notifyDesktop(body: string) {
  try {
    const N = (window as any).Notification;
    if (typeof N === "function" && N.permission === "granted") {
      new N("凭证桥 · Credential bridge", { body, tag: "kpb-approval" });
    }
  } catch {
    /* optional */
  }
}

/**
 * Frame-wide approval card (shell.overlay). Polls the broker's pending queue through
 * the Host bridge while the page is visible; shows only while a request is waiting.
 *
 * Safety defaults: the least-privilege "allow once" is the primary action, Escape
 * denies, focus moves onto the card (never onto an allow button), and a failed
 * decision or a stale poll is shown explicitly instead of silently keeping the card.
 */
export function ApprovalOverlay() {
  const lang = useLang();
  const t = STRINGS[lang];
  const [items, setItems] = useState<PendingApproval[]>([]);
  const [busy, setBusy] = useState(false);
  const [pollError, setPollError] = useState<string | null>(null);
  const [decideError, setDecideError] = useState<string | null>(null);
  const [visible, setVisible] = useState(() => typeof document === "undefined" || document.visibilityState !== "hidden");
  const cardRef = useRef<HTMLDivElement | null>(null);
  const previousFocus = useRef<Element | null>(null);
  const itemsRef = useRef<PendingApproval[]>(items);
  itemsRef.current = items;
  const busyRef = useRef(false);
  busyRef.current = busy;
  const seenIds = useRef<Set<string>>(new Set());
  const alive = useRef(true);
  const inFlight = useRef(false);

  const applyResponse = useCallback((r: any) => {
    if (r && r.ok && Array.isArray(r.items)) {
      const next = r.items as PendingApproval[];
      const fresh = next.filter((it) => !seenIds.current.has(it.id));
      for (const it of next) seenIds.current.add(it.id);
      if (next.length === 0) seenIds.current.clear();
      if (fresh.length > 0) {
        playBeep();
        const first = fresh[0];
        notifyDesktop(`${first.entry} · ${first.action} → ${first.host}`);
      }
      setItems(next);
      setPollError(null);
    } else {
      setPollError((r && r.error) || "poll failed");
    }
  }, []);

  const poll = useCallback(async () => {
    // Never stack overlapping polls: a slow broker must not build up a queue.
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const r = await api("approvals");
      if (alive.current) applyResponse(r);
    } finally {
      inFlight.current = false;
    }
  }, [applyResponse]);

  useEffect(() => {
    alive.current = true;
    void poll();
    const onVis = () => {
      const isVisible = document.visibilityState === "visible";
      setVisible(isVisible);
      if (isVisible) void poll();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      alive.current = false;
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [poll]);

  // Adaptive cadence: fast while a card is waiting, slow (and cheap) while idle.
  useEffect(() => {
    if (!visible) return;
    const id = window.setInterval(() => void poll(), items.length > 0 ? 1000 : 4000);
    return () => window.clearInterval(id);
  }, [visible, items.length, poll]);

  const now = useNow(250, items.length > 0);
  const currentId = items[0]?.id ?? null;

  // Move focus onto the card (not onto an allow button) and restore it afterwards.
  useEffect(() => {
    if (!currentId) return;
    if (!previousFocus.current) previousFocus.current = document.activeElement;
    const raf = requestAnimationFrame(() => cardRef.current?.focus());
    return () => {
      cancelAnimationFrame(raf);
      if (!itemsRef.current.length) {
        const prev = previousFocus.current as HTMLElement | null;
        previousFocus.current = null;
        if (prev && typeof prev.focus === "function" && document.contains(prev)) prev.focus();
      }
    };
  }, [currentId]);

  useEffect(() => setDecideError(null), [currentId]);

  const decide = useCallback(
    async (choice: "once" | "until_lock" | "deny") => {
      const item = itemsRef.current[0];
      if (!item || busyRef.current) return;
      setBusy(true);
      setDecideError(null);
      const r = await api("approval-decide", { id: item.id, choice });
      if (r && r.ok) {
        setItems((prev) => prev.filter((x) => x.id !== item.id));
      } else {
        setDecideError((r && r.error) || "approval request failed");
      }
      setBusy(false);
      void poll();
    },
    [poll],
  );

  // Escape denies from anywhere while a card is open.
  useEffect(() => {
    if (!currentId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        void decide("deny");
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [currentId, decide]);

  if (items.length === 0) return null;
  const item = items[0];
  const total = Number(item.timeout) || 45;
  // Clamp to the timeout: a stale clock must never show more than `total` seconds.
  const remaining = Math.min(total, Math.max(0, Math.ceil(Number(item.created || 0) + total - now / 1000)));
  const stale = remaining <= 0;

  return (
    <div
      className="kpb-overlay"
      ref={cardRef}
      tabIndex={-1}
      role="alertdialog"
      aria-modal="false"
      aria-labelledby="kpb-approval-title"
      style={{ outline: "none" }}
    >
      <style>{CSS}</style>
      <div className="kpb-overlay-head">
        <span style={{ display: "inline-flex", color: "var(--dsw-alias-state-warn-primary)" }}>
          <ShieldGlyph size={18} />
        </span>
        <h3 className="kpb-alert-title" id="kpb-approval-title">{t.approveTitle}</h3>
        <span style={{ marginLeft: "auto" }}>
          <ProgressRing
            remaining={remaining}
            total={total}
            size={30}
            label={`${remaining} ${t.autoDenyIn}`}
          />
        </span>
      </div>
      <div className="kpb-text" style={{ fontSize: 12.5 }}>{t.approveAsk}</div>
      <div className="kpb-overlay-fields">
        <div className="kpb-overlay-field">
          <span className="k">{t.approveEntry}</span>
          <span className="v">{item.entry}</span>
        </div>
        <div className="kpb-overlay-field">
          <span className="k">{t.approveAction}</span>
          <span className="v">{item.action}</span>
        </div>
        <div className="kpb-overlay-field">
          <span className="k">{t.approveHost}</span>
          <span className="v" style={{ fontFamily: "ui-monospace, Consolas, monospace" }}>{item.host}</span>
        </div>
      </div>
      {item.detail && (
        <>
          <div className="kpb-hint" style={{ marginBottom: 4 }}>{t.approveReason}</div>
          <pre>{item.detail}</pre>
        </>
      )}
      {(pollError || decideError) && (
        <div className="kpb-notice error" style={{ marginTop: 10, marginBottom: 0, padding: "6px 9px" }} role="alert">
          {decideError ? fmt(t.approvalDecideFailed, { error: decideError }) : pollError}
        </div>
      )}
      <div className="kpb-overlay-actions">
        <button className="kpb-btn small danger" type="button" disabled={busy} onClick={() => void decide("deny")}>
          {t.deny}
        </button>
        <span style={{ flex: "1 1 auto" }} />
        <button className="kpb-btn small" type="button" disabled={busy || stale} onClick={() => void decide("until_lock")}>
          {fmt(t.allowUntilLockScoped, { host: item.host })}
        </button>
        <button className="kpb-btn small primary" type="button" disabled={busy || stale} onClick={() => void decide("once")}>
          {t.allowOnce}
        </button>
      </div>
      <div className="kpb-overlay-meta">
        <span>{stale ? t.approvalStale : `${remaining} ${t.autoDenyIn}`}</span>
        <span>
          {items.length > 1 && <>{fmt(t.moreWaiting, { n: items.length - 1 })}</>}
          {!visible ? ` · ${lang === "zh" ? "后台暂停轮询" : "polling paused in background"}` : ""}
        </span>
      </div>
    </div>
  );
}
