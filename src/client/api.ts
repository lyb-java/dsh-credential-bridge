/** Same-origin calls to the Host half of this plugin. */

function endpoint(op: string): string {
  try {
    return new URL(`api/dsh-kp-bridge/${op}`, document.baseURI).toString();
  } catch {
    return `/api/dsh-kp-bridge/${op}`;
  }
}

export async function api(op: string, payload: Record<string, unknown> = {}): Promise<any> {
  try {
    const res = await fetch(endpoint(op), {
      method: "POST",
      headers: { "content-type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(payload ?? {}),
    });
    const text = await res.text();
    try {
      return JSON.parse(text);
    } catch {
      return { ok: false, error: `HTTP ${res.status}` };
    }
  } catch (e: any) {
    return { ok: false, error: String(e?.message || e) };
  }
}

export interface BridgeHealth {
  ok: boolean;
  version: string;
  locked: boolean;
  entries: number | null;
  database: string;
  database_exists?: boolean;
  unlock: string;
  remembered: boolean;
  remembered_at?: number | null;
  unlocked_at?: number | null;
  uptime_sec: number;
  port: number;
  idle_lock_minutes: number;
  lock_mode?: "standard" | "dsh_session";
  managed?: boolean;
  owner_pid?: number | null;
  last_activity_sec?: number;
}

export interface BridgePolicy {
  hostEnforcement: "off" | "enforce";
  approveUnknownHosts: boolean;
  approvalMode: "dsh" | "tk";
  approvalTimeoutSec?: number;
  idleLockMinutes: number;
  entryHosts?: Record<string, string[]>;
  defaultAllowHosts?: string[];
  lockOnLockScreen?: boolean;
  lockOnResume?: boolean;
  autoUnlock?: boolean;
  requireHello?: boolean;
  lockMode?: "standard" | "dsh_session";
}

export interface BridgeGrant {
  entry: string;
  host: string;
  action: string;
}

export interface BridgeStatus {
  ok: boolean;
  online: boolean;
  error?: string;
  health?: BridgeHealth;
  policy?: BridgePolicy;
  grants?: BridgeGrant[];
  pendingApprovals?: number;
  service?: {
    engine: "node";
    engineReady: boolean;
    needsRestart?: boolean;
    configExists: boolean;
    configError?: string;
    stateDir?: string;
    tokenExists?: boolean;
    database?: string | null;
    databaseExists?: boolean;
  };
}

export interface CredentialEntry {
  path: string;
  title: string;
  username: string;
  url: string;
  has_totp?: boolean;
  allowed_hosts?: string[];
  last_used?: string | null;
  use_count?: number;
}

export interface AuditRecord {
  seq?: number;
  ts?: string;
  action?: string;
  entry?: string;
  argv?: string[];
  host?: string;
  method?: string;
  status?: number;
  rc?: number;
  q?: string;
  n?: number;
  ok?: boolean;
  choice?: string;
  reason?: string;
  error?: string;
  blocked?: string;
  [k: string]: unknown;
}

export interface PendingApproval {
  id: string;
  entry: string;
  action: string;
  host: string;
  detail?: string;
  created: number;
  timeout: number;
  decision?: string | null;
}

export interface ApprovalHistory {
  id?: string;
  entry?: string;
  action?: string;
  host?: string;
  detail?: string;
  created?: number;
  timeout?: number;
  decision?: "once" | "until_lock" | "deny" | "timeout" | string;
  decided_at?: number;
}

export interface Diagnostics {
  ok: boolean;
  online: boolean;
  health?: BridgeHealth | null;
  error?: string;
  paths?: {
    configPath: string;
    configExists: boolean;
    stateDir: string;
    tokenExists: boolean;
    tokenMtime?: number | null;
    masterDpapiExists: boolean;
    masterDpapiMtime?: number | null;
    database: string | null;
    databaseExists: boolean;
  };
  port?: number;
  audit?: { ok?: boolean; lines?: number; first_bad?: number | null; error?: string | null } | null;
}
