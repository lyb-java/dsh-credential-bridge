import { api, type BridgeStatus } from "./api";

type Listener = (status: BridgeStatus | null, error: string | null) => void;

const POLL_MS = 4000;
let snapshot: BridgeStatus | null = null;
let lastError: string | null = null;
let inflight: Promise<BridgeStatus | null> | null = null;
let timer: number | null = null;
const listeners = new Set<Listener>();

function publish(): void {
  for (const listener of listeners) listener(snapshot, lastError);
}

/** One request in flight, shared by every surface that shows bridge state. */
export function refreshStatus(): Promise<BridgeStatus | null> {
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const r = await api("status");
      if (r && r.ok === true) {
        snapshot = r as BridgeStatus;
        lastError = null;
      } else {
        // Keep the last good snapshot; a transient poll failure must not flicker offline.
        lastError = r?.error || "status request failed";
      }
    } catch (e: unknown) {
      lastError = e instanceof Error ? e.message : String(e);
    }
    publish();
    return snapshot;
  })().finally(() => {
    inflight = null;
  });
  return inflight;
}

export function getStatusSnapshot(): BridgeStatus | null {
  return snapshot;
}

function onVisible(): void {
  if (document.visibilityState === "visible") void refreshStatus();
}

function start(): void {
  if (timer !== null) return;
  timer = window.setInterval(() => {
    if (document.visibilityState === "visible") void refreshStatus();
  }, POLL_MS);
  document.addEventListener("visibilitychange", onVisible);
}

function stop(): void {
  if (timer === null) return;
  window.clearInterval(timer);
  timer = null;
  document.removeEventListener("visibilitychange", onVisible);
}

/**
 * Subscribe to the shared status poll. The sidebar icon and the workbench both
 * use this: one timer and one in-flight request instead of two independent polls.
 */
export function subscribeStatus(listener: Listener): () => void {
  listeners.add(listener);
  listener(snapshot, lastError);
  start();
  if (document.visibilityState === "visible") void refreshStatus();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) stop();
  };
}
