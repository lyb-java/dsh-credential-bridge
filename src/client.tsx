import { BridgePage } from "./client/App";
import { ApprovalOverlay } from "./client/ApprovalOverlay";
import { PanelIcon } from "./client/icons";
import { NS, bindLocale, currentLang, en, unbindLocale, zh } from "./client/i18n";

/**
 * Client half of dsh-credential-bridge.
 * Sidebar entry + main page + a frame-wide approval card. All data comes from
 * the Host half via same-origin /api/dsh-kp-bridge/*.
 */
export const inject = ["slots", "locale"];

export function apply(ctx: any): void {
  // Register the workbench dictionaries with DSH's Client locale service and
  // follow its active locale (which also persists and drives <html lang>).
  ctx.effect(() => {
    const locale = ctx.locale;
    bindLocale(locale);
    const disposers = [locale.register(NS, "zh", zh), locale.register(NS, "en", en)];
    return () => {
      for (const off of disposers.reverse()) {
        try {
          off();
        } catch {
          /* already disposed */
        }
      }
      unbindLocale(locale);
    };
  }, "dsh-credential-bridge: locale dictionaries");

  ctx.slots.inject("sidebar.panellist", () =>
    ctx.slots.register(
      {
        name: "sidebar.panellist",
        id: "dsh-credential-bridge",
        order: 22,
        label: () => (currentLang() === "zh" ? "凭证桥" : "Credential bridge"),
        locale: NS,
      },
      PanelIcon,
    ),
  );

  ctx.slots.inject("main", () =>
    ctx.slots.register(
      {
        name: "main",
        key: "dsh-credential-bridge",
        locale: NS,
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
        locale: NS,
      },
      ApprovalOverlay,
    ),
  );
}
