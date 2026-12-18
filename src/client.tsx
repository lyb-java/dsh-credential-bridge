import { BridgePage } from "./client/App";
import { ApprovalOverlay } from "./client/ApprovalOverlay";
import { PanelIcon } from "./client/icons";
import { detectLang } from "./client/i18n";

/**
 * Client half of dsh-credential-bridge.
 * Sidebar entry + main page + a frame-wide approval card. All data comes from
 * the Host half via same-origin /api/dsh-kp-bridge/*.
 */
export const inject = ["slots"];

export function apply(ctx: any): void {
  ctx.slots.inject("sidebar.panellist", () =>
    ctx.slots.register(
      {
        name: "sidebar.panellist",
        id: "dsh-credential-bridge",
        order: 22,
        label: () => (detectLang() === "zh" ? "凭证桥" : "Credential bridge"),
      },
      PanelIcon,
    ),
  );

  ctx.slots.inject("main", () =>
    ctx.slots.register(
      {
        name: "main",
        key: "dsh-credential-bridge",
      },
      BridgePage,
    ),
  );

  ctx.slots.inject("shell.overlay", () =>
    ctx.slots.register(
      {
        name: "shell.overlay",
        id: "dsh-credential-bridge.approval",
        order: 35,
      },
      ApprovalOverlay,
    ),
  );
}
