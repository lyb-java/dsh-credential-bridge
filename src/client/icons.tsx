import { useEffect, useState, type CSSProperties } from "react";
import { api } from "./api";

interface IconProps {
  size?: number;
  style?: CSSProperties;
}

const base = (size: number, style?: CSSProperties) => ({
  width: size,
  height: size,
  viewBox: "0 0 24 24",
  fill: "none",
  "aria-hidden": true as const,
  style: { display: "block", flex: "none", ...(style || {}) },
});

/** Original key / keyhole glyph used by the sidebar entry and panel header. */
export function KeyGlyph({ size = 20, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <circle cx="8.1" cy="15.9" r="3.6" stroke="currentColor" strokeWidth="1.7" />
      <path
        d="M10.75 13.25 19.5 4.5M16.2 7.8l2.5 2.5M13.6 10.4l2.1 2.1"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function RefreshGlyph({ size = 15, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <path
        d="M20 12a8 8 0 1 1-2.3-5.6M20 4.5V9h-4.5"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function LockGlyph({ size = 15, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <rect x="5" y="10.5" width="14" height="9.5" rx="2" stroke="currentColor" strokeWidth="1.7" />
      <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
    </svg>
  );
}

export function ShieldGlyph({ size = 15, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <path
        d="M12 3.5 19 6v6c0 4.2-2.8 7.2-7 8.5-4.2-1.3-7-4.3-7-8.5V6l7-2.5Z"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinejoin="round"
      />
      <path d="m9 12 2.2 2.2L15.2 10" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function ClockGlyph({ size = 15, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <circle cx="12" cy="12" r="8.2" stroke="currentColor" strokeWidth="1.7" />
      <path d="M12 7.4V12l3 1.8" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function ListGlyph({ size = 15, style }: IconProps) {
  return (
    <svg {...base(size, style)}>
      <path
        d="M8.5 6.5h11M8.5 12h11M8.5 17.5h11M4.6 6.5h.01M4.6 12h.01M4.6 17.5h.01"
        stroke="currentColor"
        strokeWidth="1.9"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * The sidebar entry (sidebar.panellist). Receives { size, active }.
 * A small status dot is layered on top: amber=locked, red=pending approval,
 * green=unlocked, grey=offline. It polls only while the document is visible.
 */
export function PanelIcon(props: { size?: number; active?: boolean } = {}) {
  const size = typeof props.size === "number" ? props.size : 18;
  const [state, setState] = useState<"unknown" | "offline" | "locked" | "unlocked">("unknown");
  const [pending, setPending] = useState(false);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      const r = await api("status");
      if (!alive) return;
      if (r && r.ok !== false && r.online) {
        setState(r.health?.locked === true ? "locked" : "unlocked");
        setPending(Number(r.pendingApprovals) > 0);
      } else if (r && r.ok !== false) {
        setState("offline");
        setPending(false);
      } else {
        setState("unknown");
        setPending(false);
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 6000);
    const onVis = () => {
      if (document.visibilityState === "visible") void tick();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      alive = false;
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, []);
  const dotColor = pending
    ? "var(--dsw-alias-state-error-primary)"
    : state === "locked"
      ? "var(--dsw-alias-state-warn-primary)"
      : state === "unlocked"
        ? "var(--dsw-alias-state-success-primary)"
        : state === "offline"
          ? "var(--dsw-alias-state-idle-primary)"
          : "transparent";
  return (
    <span
      style={{
        position: "relative",
        display: "inline-flex",
        color: props.active ? "var(--dsw-alias-brand-primary)" : "currentColor",
      }}
    >
      <KeyGlyph size={size} />
      {dotColor !== "transparent" && (
        <span
          aria-hidden="true"
          style={{
            position: "absolute",
            top: -2,
            right: -2,
            width: 7,
            height: 7,
            borderRadius: "50%",
            background: dotColor,
            boxShadow: "0 0 0 2px var(--dsw-alias-bg-base)",
          }}
        />
      )}
    </span>
  );
}
