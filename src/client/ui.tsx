import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { STRINGS, useLang } from "./i18n";

export interface ToastMessage {
  id: number;
  kind: "ok" | "error";
  text: string;
}

export function Spinner({ size = 14 }: { size?: number }) {
  return <span className="kpb-spin" style={{ width: size, height: size }} aria-hidden="true" />;
}

export function Skeleton({ lines = 3 }: { lines?: number }) {
  return (
    <div className="kpb-skeleton" aria-hidden="true">
      {Array.from({ length: lines }).map((_, i) => (
        <div key={i} className="kpb-skel-line" style={{ width: `${88 - ((i * 17) % 34)}%` }} />
      ))}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      className={`kpb-toggle ${checked ? "on" : ""}`}
      disabled={disabled}
      onClick={() => onChange(!checked)}
    >
      <span className="kpb-toggle-knob" />
    </button>
  );
}

/** Clipboard helper with a fallback for non-secure / restricted contexts. */
async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall back below */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export function CopyButton({
  text,
  label,
  copiedLabel,
  failedLabel,
  className = "kpb-btn small",
  disabled,
  title,
}: {
  text: string;
  label: string;
  copiedLabel?: string;
  failedLabel?: string;
  className?: string;
  disabled?: boolean;
  title?: string;
}) {
  const lang = useLang();
  const t = STRINGS[lang];
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      if (timer.current !== null) window.clearTimeout(timer.current);
    };
  }, []);
  const doCopy = useCallback(async () => {
    if (disabled) return;
    const ok = await copyToClipboard(text);
    if (!alive.current) return;
    setState(ok ? "copied" : "failed");
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      if (alive.current) setState("idle");
    }, 1800);
  }, [disabled, text]);
  const current = state === "copied" ? copiedLabel || t.copied : state === "failed" ? failedLabel || t.copyFailed : label;
  return (
    <button
      type="button"
      className={`${className} ${state === "copied" ? "copied" : ""}`}
      disabled={disabled}
      onClick={() => void doCopy()}
      title={title || label}
      aria-live="polite"
    >
      {current}
    </button>
  );
}

export function ToastHost({ toast, onClose }: { toast: ToastMessage | null; onClose: (id: number) => void }) {
  const lang = useLang();
  const t = STRINGS[lang];
  useEffect(() => {
    if (!toast) return;
    const delay = toast.kind === "ok" ? 4200 : 8000;
    const id = window.setTimeout(() => onClose(toast.id), delay);
    return () => window.clearTimeout(id);
  }, [toast, onClose]);
  if (!toast) return null;
  return (
    <div className="kpb-toast-wrap" aria-live="polite">
      <div className={`kpb-toast ${toast.kind}`} role={toast.kind === "error" ? "alert" : "status"}>
        <span className="kpb-toast-text">{toast.text}</span>
        <button
          type="button"
          className="kpb-toast-close"
          aria-label={t.close}
          title={t.close}
          onClick={() => onClose(toast.id)}
        >
          ×
        </button>
      </div>
    </div>
  );
}

export function ErrorDetails({ text }: { text: string }) {
  const lang = useLang();
  const t = STRINGS[lang];
  return (
    <details className="kpb-err-details">
      <summary>{t.errorDetails}</summary>
      <pre>{text}</pre>
    </details>
  );
}

/** A ticking clock only while `active`; used for countdowns and relative times. */
export function useNow(intervalMs = 1000, active = true): number {
  const [now, setNow] = useState(() => Date.now());
  // Layout effect: when a countdown becomes active, refresh the clock before
  // the browser paints, so a card never flashes a stale remaining time.
  useLayoutEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [active, intervalMs]);
  return now;
}

export function ProgressRing({
  remaining,
  total = 30,
  size = 28,
  label,
}: {
  remaining: number;
  total?: number;
  size?: number;
  label?: string;
}) {
  const safeTotal = Math.max(1, total);
  const clamped = Math.max(0, Math.min(safeTotal, remaining));
  const r = (size - 5) / 2;
  const c = 2 * Math.PI * r;
  const frac = clamped / safeTotal;
  return (
    <span className="kpb-ring" style={{ width: size, height: size }} title={label} aria-label={label}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} className="kpb-ring-bg" strokeWidth="2.4" fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          className="kpb-ring-fg"
          strokeWidth="2.4"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - frac)}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      {remaining > 0 ? <span className="kpb-ring-text">{remaining}</span> : null}
    </span>
  );
}
