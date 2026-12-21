/** All classes are prefixed kpb- and use only DSH theme tokens (--dsw-alias-*, --dsw-specific-*). */
export const CSS = `
.kpb-page, .kpb-overlay, .kpb-btn, .kpb-input, .kpb-tab {
  font-family: inherit;
  -webkit-font-smoothing: antialiased;
  box-sizing: border-box;
}
.kpb-page * { box-sizing: border-box; }
.kpb-page {
  max-width: 920px;
  margin: 0 auto;
  padding: 28px 32px 56px;
  color: var(--dsw-alias-label-primary);
  font-size: 13px;
  line-height: 1.55;
  height: 100%;
  overflow-y: auto;
  overflow-x: hidden;
}
.kpb-head { display: flex; align-items: flex-start; gap: 14px; margin-bottom: 20px; flex-wrap: wrap; }
.kpb-logo {
  width: 44px; height: 44px; flex: none; border-radius: 13px;
  display: grid; place-items: center;
  background: var(--dsw-alias-bg-layer-2);
  border: 1px solid var(--dsw-alias-border-l1);
  color: var(--dsw-alias-brand-primary);
}
.kpb-title { margin: 0; font-size: 22px; font-weight: 650; letter-spacing: -0.01em; line-height: 1.25; }
.kpb-sub { margin-top: 3px; font-size: 12px; color: var(--dsw-alias-label-secondary); }
.kpb-head-right { margin-left: auto; display: flex; align-items: center; gap: 8px; padding-top: 6px; }
.kpb-badge {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 3px 10px; border-radius: 999px;
  font-size: 11.5px; line-height: 1.5; color: var(--dsw-alias-label-secondary);
  background: var(--dsw-alias-bg-layer-1); border: 1px solid var(--dsw-alias-border-l1);
  white-space: nowrap;
}
.kpb-badge.quiet { color: var(--dsw-alias-label-tertiary); }
.kpb-dot { width: 7px; height: 7px; border-radius: 50%; flex: none; background: var(--dsw-alias-state-idle-primary); }
.kpb-dot.ok { background: var(--dsw-alias-state-success-primary); }
.kpb-dot.locked { background: var(--dsw-alias-state-warn-primary); }
.kpb-dot.warn { background: var(--dsw-alias-state-warn-primary); }
.kpb-dot.bad { background: var(--dsw-alias-state-error-primary); }

.kpb-btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  font-size: 12.5px; font-weight: 500; line-height: 1.4; padding: 7px 13px;
  border-radius: 8px; border: 1px solid var(--dsw-alias-border-l1);
  background: var(--dsw-alias-bg-layer-1); color: var(--dsw-alias-label-primary);
  cursor: pointer; white-space: nowrap;
  transition: background-color .12s ease, border-color .12s ease, opacity .12s ease;
}
.kpb-btn:hover:not(:disabled) { background: var(--dsw-alias-bg-layer-2); border-color: var(--dsw-alias-border-l2); }
.kpb-btn:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); outline-offset: 2px; }
.kpb-btn:disabled { opacity: .48; cursor: default; }
.kpb-btn.primary { background: var(--dsw-alias-brand-primary); border-color: var(--dsw-alias-brand-primary); color: var(--dsw-alias-label-primary-foreground); font-weight: 600; }
.kpb-btn.primary:hover:not(:disabled) { background: var(--dsw-alias-brand-primary); border-color: var(--dsw-alias-brand-primary); opacity: .9; filter: none; }
.kpb-btn.primary .kpb-spin { border-color: var(--dsw-alias-label-primary-foreground); border-top-color: transparent; opacity: .75; }
.kpb-btn.small { padding: 5px 10px; font-size: 12px; border-radius: 7px; }
.kpb-btn.icon { width: 30px; height: 30px; padding: 0; }
.kpb-btn.danger { color: var(--dsw-alias-state-error-primary); background: transparent; border-color: transparent; }
.kpb-btn.danger:hover:not(:disabled) { background: var(--dsw-alias-bg-layer-2); border-color: var(--dsw-alias-border-l1); }
.kpb-btn.ghost { background: transparent; border-color: transparent; color: var(--dsw-alias-label-secondary); padding-left: 8px; padding-right: 8px; }
.kpb-btn.ghost:hover:not(:disabled) { background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); border-color: transparent; }

.kpb-card {
  background: var(--dsw-alias-bg-layer-1);
  border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 14px; padding: 18px 20px; margin-bottom: 14px;
}
.kpb-card.warn { border-color: var(--dsw-alias-state-warn-primary); }
.kpb-card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
.kpb-h2 { margin: 0; font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 8px; color: var(--dsw-alias-label-primary); }
.kpb-alert-title { font-size: 14px; font-weight: 650; margin-bottom: 5px; color: var(--dsw-alias-label-primary); display: flex; align-items: center; gap: 8px; }
.kpb-text { color: var(--dsw-alias-label-secondary); line-height: 1.65; margin: 0; }
.kpb-text strong { color: var(--dsw-alias-label-primary); font-weight: 600; }
.kpb-hint { font-size: 11.5px; color: var(--dsw-alias-label-tertiary); line-height: 1.55; }
.kpb-form { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 12px; }
.kpb-input {
  flex: 1 1 240px; min-width: 200px; font-size: 13px; padding: 8px 11px;
  border-radius: 8px; border: 1px solid var(--dsw-alias-border-l2);
  background: var(--dsw-alias-bg-base); color: var(--dsw-alias-label-primary);
  outline: none;
}
.kpb-input::placeholder { color: var(--dsw-alias-label-tertiary); }
.kpb-input:focus { border-color: var(--dsw-alias-brand-primary); box-shadow: 0 0 0 2px var(--dsw-alias-brand-primary); }
.kpb-check { display: flex; align-items: flex-start; gap: 8px; margin-top: 10px; font-size: 12.5px; color: var(--dsw-alias-label-secondary); cursor: pointer; user-select: none; }
.kpb-check input { margin: 3px 0 0; accent-color: var(--dsw-alias-brand-primary); flex: none; }
.kpb-check span small { display: block; margin-top: 2px; color: var(--dsw-alias-label-tertiary); font-size: 11.5px; line-height: 1.5; }

.kpb-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
.kpb-stat {
  background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 10px; padding: 10px 13px; min-width: 0;
}
.kpb-stat .k { font-size: 11.5px; color: var(--dsw-alias-label-tertiary); margin-bottom: 3px; }
.kpb-stat .v { font-size: 15px; font-weight: 600; color: var(--dsw-alias-label-primary); font-variant-numeric: tabular-nums; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kpb-stat .v.small { font-size: 12.5px; font-weight: 500; }
.kpb-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 14px; }
.kpb-actions .spacer { flex: 1 1 auto; }
.kpb-notice {
  padding: 9px 12px; border-radius: 9px; font-size: 12.5px; margin-bottom: 12px;
  background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1);
  color: var(--dsw-alias-label-primary); line-height: 1.55;
}
.kpb-notice.error { border-color: var(--dsw-alias-state-error-primary); color: var(--dsw-alias-state-error-primary); }
.kpb-notice.ok { border-color: var(--dsw-alias-state-success-primary); color: var(--dsw-alias-state-success-primary); }

.kpb-tabs { display: flex; gap: 2px; margin: 4px 0 14px; border-bottom: 1px solid var(--dsw-alias-border-l1); }
.kpb-tab {
  appearance: none; background: none; border: none; cursor: pointer;
  font-size: 13px; line-height: 1.4; padding: 8px 12px; margin-bottom: 0;
  color: var(--dsw-alias-label-secondary); border-bottom: 2px solid transparent;
}
.kpb-tab:hover { color: var(--dsw-alias-label-primary); }
.kpb-tab.active { color: var(--dsw-alias-label-primary); font-weight: 600; border-bottom-color: var(--dsw-alias-brand-primary); }
.kpb-tab:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); outline-offset: -2px; border-radius: 6px 6px 0 0; }

.kpb-policy-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px 22px; }
.kpb-policy-item .k { font-size: 11.5px; color: var(--dsw-alias-label-tertiary); margin-bottom: 2px; }
.kpb-policy-item .v { font-size: 12.5px; color: var(--dsw-alias-label-primary); line-height: 1.5; }
.kpb-tag {
  display: inline-flex; align-items: center; padding: 1px 7px; border-radius: 5px;
  font-size: 11px; font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  color: var(--dsw-alias-label-secondary); background: var(--dsw-alias-bg-layer-2);
  border: 1px solid var(--dsw-alias-border-l1);
}
.kpb-audit-row { display: grid; grid-template-columns: 146px minmax(0, 1fr) auto; gap: 12px; padding: 10px 2px; border-top: 1px solid var(--dsw-alias-border-l1); align-items: baseline; font-size: 12.5px; }
.kpb-audit-row:first-child { border-top: none; }
.kpb-audit-time { color: var(--dsw-alias-label-tertiary); font-size: 11.5px; font-variant-numeric: tabular-nums; white-space: nowrap; }
.kpb-audit-main { min-width: 0; }
.kpb-audit-action { font-weight: 600; color: var(--dsw-alias-label-primary); margin-right: 6px; }
.kpb-audit-detail { color: var(--dsw-alias-label-secondary); overflow-wrap: anywhere; word-break: break-word; font-size: 12px; }
.kpb-audit-status { font-size: 11.5px; white-space: nowrap; color: var(--dsw-alias-label-tertiary); }
.kpb-audit-status.ok { color: var(--dsw-alias-state-success-primary); }
.kpb-audit-status.bad { color: var(--dsw-alias-state-error-primary); }
.kpb-empty { color: var(--dsw-alias-label-tertiary); padding: 18px 0; text-align: center; font-size: 12.5px; }
.kpb-footer { margin-top: 18px; color: var(--dsw-alias-label-tertiary); font-size: 11.5px; line-height: 1.65; }
.kpb-spin { width: 14px; height: 14px; border-radius: 50%; border: 2px solid var(--dsw-alias-border-l2); border-top-color: var(--dsw-alias-brand-primary); animation: kpb-spin .8s linear infinite; flex: none; }
@keyframes kpb-spin { to { transform: rotate(360deg); } }

.kpb-overlay {
  position: fixed; right: 24px; bottom: 24px; width: 392px; max-width: calc(100vw - 28px);
  z-index: 9999; pointer-events: auto;
  background: var(--dsw-alias-bg-overlay); color: var(--dsw-alias-label-primary);
  border: 1px solid var(--dsw-alias-border-l2); border-radius: 16px;
  padding: 16px 18px; font-size: 13px; line-height: 1.55;
  box-shadow: 0 12px 32px rgb(0 0 0 / 0.18);
}
.kpb-overlay-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
.kpb-overlay-head .kpb-alert-title { margin: 0; }
.kpb-overlay-fields { display: grid; gap: 5px; margin: 10px 0 10px; }
.kpb-overlay-field { display: flex; gap: 8px; font-size: 12.5px; align-items: baseline; }
.kpb-overlay-field .k { flex: none; min-width: 66px; color: var(--dsw-alias-label-tertiary); font-size: 11.5px; }
.kpb-overlay-field .v { color: var(--dsw-alias-label-primary); overflow-wrap: anywhere; font-weight: 500; }
.kpb-overlay pre {
  margin: 0; padding: 8px 10px; border-radius: 8px; background: var(--dsw-alias-bg-layer-2);
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 11.5px;
  color: var(--dsw-alias-label-secondary); white-space: pre-wrap; word-break: break-word;
  max-height: 110px; overflow: auto;
}
.kpb-overlay-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; align-items: center; }
.kpb-overlay-meta { display: flex; justify-content: space-between; gap: 8px; margin-top: 10px; font-size: 11.5px; color: var(--dsw-alias-label-tertiary); }

/* ---- v0.2: workbench tabs, forms, toasts, micro-interactions ---- */
.kpb-tabs { overflow-x: auto; overflow-y: hidden; scrollbar-width: thin; }
.kpb-tab { display: inline-flex; align-items: center; gap: 6px; flex: none; white-space: nowrap; }
.kpb-tab-badge {
  min-width: 16px; height: 16px; padding: 0 4px; border-radius: 999px; font-size: 10.5px; font-weight: 650;
  display: inline-flex; align-items: center; justify-content: center;
  border: 1px solid var(--dsw-alias-state-error-primary); color: var(--dsw-alias-state-error-primary);
  background: var(--dsw-alias-bg-layer-2);
}
.kpb-btn.copied { color: var(--dsw-alias-state-success-primary); border-color: var(--dsw-alias-state-success-primary); }
.kpb-btn.icon .kpb-spin { width: 14px !important; height: 14px !important; }

.kpb-skeleton { display: grid; gap: 10px; padding: 4px 0; }
.kpb-skel-head { height: 18px; width: 46%; border-radius: 6px; background: var(--dsw-alias-bg-layer-2); margin-bottom: 14px; animation: kpb-pulse 1.4s ease-in-out infinite; }
.kpb-skel-head.short { width: 30%; }
.kpb-skel-line { height: 11px; border-radius: 6px; background: var(--dsw-alias-bg-layer-2); animation: kpb-pulse 1.4s ease-in-out infinite; }
@keyframes kpb-pulse { 0%, 100% { opacity: .5; } 50% { opacity: 1; } }

.kpb-inline-warn {
  display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
  padding: 7px 10px; margin-bottom: 12px; border-radius: 8px;
  border: 1px solid var(--dsw-alias-state-warn-primary); font-size: 12px; color: var(--dsw-alias-label-secondary);
}
.kpb-meta-line { display: flex; flex-direction: column; gap: 3px; margin-top: 10px; font-size: 11.5px; color: var(--dsw-alias-label-tertiary); }
.kpb-subpanel { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--dsw-alias-border-l1); }
.kpb-confirm { border-color: var(--dsw-alias-state-warn-primary); }
.kpb-notice.warn { border-color: var(--dsw-alias-state-warn-primary); color: var(--dsw-alias-label-primary); }
.kpb-card-head.wrap { flex-wrap: wrap; align-items: flex-start; }
.kpb-toolbar { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; }
.kpb-input.kpb-search { flex: 0 1 280px; min-width: 160px; }
.kpb-err-details { margin-top: 6px; font-size: 11.5px; color: var(--dsw-alias-label-tertiary); }
.kpb-err-details summary { cursor: pointer; }
.kpb-err-details pre {
  margin: 6px 0 0; padding: 8px 10px; border-radius: 8px; background: var(--dsw-alias-bg-layer-2);
  border: 1px solid var(--dsw-alias-border-l1); color: var(--dsw-alias-label-secondary);
  font-size: 11.5px; white-space: pre-wrap; word-break: break-word; max-height: 160px; overflow: auto;
}
.kpb-err-details.inline { margin: 0; }

/* credentials */
.kpb-entries { margin-top: 6px; }
.kpb-entry { padding: 12px 2px; border-top: 1px solid var(--dsw-alias-border-l1); }
.kpb-entry:first-child { border-top: none; }
.kpb-entry-top { display: flex; gap: 14px; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; }
.kpb-entry-id { min-width: 0; flex: 1 1 320px; }
.kpb-entry-title-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.kpb-entry-title { font-weight: 600; font-size: 13px; color: var(--dsw-alias-label-primary); overflow-wrap: anywhere; }
.kpb-entry-path { margin-top: 2px; font-size: 11px; color: var(--dsw-alias-label-tertiary); overflow-wrap: anywhere; }
.kpb-entry-url { margin-top: 2px; font-size: 11.5px; color: var(--dsw-alias-label-secondary); overflow-wrap: anywhere; word-break: break-all; }
.kpb-entry-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kpb-entry-user { font-size: 12px; color: var(--dsw-alias-label-secondary); display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
.kpb-k { font-size: 11px; color: var(--dsw-alias-label-tertiary); }
.kpb-mono { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; overflow-wrap: anywhere; }
.kpb-entry-meta { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; margin-top: 8px; font-size: 11.5px; color: var(--dsw-alias-label-secondary); }
.kpb-entry-hosts { display: inline-flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.kpb-entry-used { display: inline-flex; align-items: center; gap: 4px; }
.kpb-tag.accent { border-color: var(--dsw-alias-brand-primary); color: var(--dsw-alias-label-primary); }
.kpb-tag.warn { border-color: var(--dsw-alias-state-warn-primary); color: var(--dsw-alias-state-warn-primary); }
.kpb-tag.editable { padding: 1px 4px 1px 7px; gap: 2px; }
.kpb-tag-x {
  appearance: none; background: none; border: none; color: var(--dsw-alias-label-tertiary);
  cursor: pointer; font-size: 13px; line-height: 1; padding: 0 2px; border-radius: 4px;
}
.kpb-tag-x:hover { color: var(--dsw-alias-state-error-primary); }
.kpb-tag-x:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); }
.kpb-totp { display: inline-flex; align-items: center; gap: 5px; flex-wrap: wrap; }
.kpb-totp-code {
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 14px; font-weight: 650;
  letter-spacing: .04em; color: var(--dsw-alias-label-primary); font-variant-numeric: tabular-nums;
}
.kpb-totp.err { color: var(--dsw-alias-state-error-primary); }
.kpb-ring { position: relative; display: inline-flex; align-items: center; justify-content: center; flex: none; }
.kpb-ring svg { display: block; }
.kpb-ring-bg { stroke: var(--dsw-alias-border-l2); }
.kpb-ring-fg { stroke: var(--dsw-alias-brand-primary); transition: stroke-dashoffset .25s linear; }
.kpb-ring-text {
  position: absolute; font-size: 8px; line-height: 1; font-weight: 650;
  color: var(--dsw-alias-label-secondary); font-variant-numeric: tabular-nums;
}

/* policy form */
.kpb-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 12px 16px; margin-top: 4px; }
.kpb-field {
  display: flex; flex-direction: column; gap: 5px; min-width: 0;
  padding: 10px 12px; border: 1px solid var(--dsw-alias-border-l1); border-radius: 10px;
  background: var(--dsw-alias-bg-layer-2);
}
.kpb-field-row { flex-direction: row; align-items: center; justify-content: space-between; gap: 12px; }
.kpb-label { font-size: 12.5px; font-weight: 600; color: var(--dsw-alias-label-primary); line-height: 1.45; }
.kpb-select {
  width: 100%; font: inherit; font-size: 12.5px; padding: 7px 9px; border-radius: 8px;
  border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-base);
  color: var(--dsw-alias-label-primary); outline: none;
}
.kpb-select:focus { border-color: var(--dsw-alias-brand-primary); box-shadow: 0 0 0 2px var(--dsw-alias-brand-primary); }
.kpb-select.small { width: auto; padding: 5px 8px; font-size: 12px; }
.kpb-select:disabled { opacity: .5; cursor: default; }
.kpb-toggle {
  box-sizing: border-box;
  position: relative; flex: none; width: 36px; height: 20px; border-radius: 999px; padding: 2px;
  border: 0; background: var(--dsw-alias-border-l3);
  cursor: pointer; transition: background-color .15s ease;
}
.kpb-toggle-knob {
  position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%;
  background: var(--dsw-alias-switch-thumb); transition: transform .15s ease, background-color .15s ease;
}
.kpb-toggle.on { background: var(--dsw-alias-brand-primary); }
.kpb-toggle.on .kpb-toggle-knob { transform: translateX(16px); background: var(--dsw-alias-label-primary-foreground); }
.kpb-toggle:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); outline-offset: 2px; }
.kpb-toggle:disabled { opacity: .5; cursor: default; }
.kpb-entryhost-editor {
  margin-top: 12px; padding: 12px; border: 1px solid var(--dsw-alias-border-l1);
  border-radius: 10px; background: var(--dsw-alias-bg-layer-2);
}
.kpb-tag-list { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; min-height: 24px; }
.kpb-savebar { padding: 14px 18px; }

/* audit filters and lists */
.kpb-filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin: 4px 0 12px; }
.kpb-filter { display: flex; flex-direction: column; gap: 4px; min-width: 130px; }
.kpb-filter.grow { flex: 1 1 200px; }
.kpb-filter .kpb-input { min-width: 120px; flex: none; }
.kpb-list-footer { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
.kpb-h3 { margin: 0 0 8px; font-size: 12.5px; font-weight: 650; color: var(--dsw-alias-label-primary); display: flex; align-items: center; gap: 6px; }
.kpb-count {
  font-size: 11px; font-weight: 600; min-width: 18px; text-align: center; padding: 1px 6px; border-radius: 999px;
  border: 1px solid var(--dsw-alias-border-l1); color: var(--dsw-alias-label-secondary); background: var(--dsw-alias-bg-layer-2);
}
.kpb-pending {
  border: 1px solid var(--dsw-alias-state-warn-primary); border-radius: 10px;
  padding: 10px 12px; margin-bottom: 10px; background: var(--dsw-alias-bg-layer-2);
}
.kpb-pending-head { display: flex; gap: 10px; align-items: flex-start; }
.kpb-pending-info { min-width: 0; }
.kpb-pending-title { font-size: 12.5px; color: var(--dsw-alias-label-primary); overflow-wrap: anywhere; }
.kpb-table { border-top: 1px solid var(--dsw-alias-border-l1); }
.kpb-grant-row, .kpb-history-row {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 9px 2px; border-bottom: 1px solid var(--dsw-alias-border-l1); font-size: 12px;
}
.kpb-grant-main, .kpb-history-main { min-width: 0; overflow-wrap: anywhere; }
.kpb-grant-entry { font-weight: 600; color: var(--dsw-alias-label-primary); }
.kpb-history-time { color: var(--dsw-alias-label-tertiary); font-size: 11.5px; white-space: nowrap; }
.kpb-decision {
  display: inline-flex; padding: 1px 6px; border-radius: 5px; font-size: 11px;
  border: 1px solid var(--dsw-alias-border-l1); color: var(--dsw-alias-label-secondary);
  background: var(--dsw-alias-bg-layer-2);
}
.kpb-decision.once { color: var(--dsw-alias-state-success-primary); border-color: var(--dsw-alias-state-success-primary); }
.kpb-decision.until_lock { color: var(--dsw-alias-state-warn-primary); border-color: var(--dsw-alias-state-warn-primary); }
.kpb-decision.deny, .kpb-decision.timeout { color: var(--dsw-alias-state-error-primary); border-color: var(--dsw-alias-state-error-primary); }
.kpb-empty.small { padding: 8px 0; text-align: left; }

/* diagnostics */
.kpb-checks { margin-top: 4px; }
.kpb-check-row { display: flex; gap: 10px; align-items: flex-start; padding: 9px 2px; border-top: 1px solid var(--dsw-alias-border-l1); }
.kpb-check-row:first-child { border-top: none; }
.kpb-check-icon {
  width: 20px; height: 20px; flex: none; border-radius: 50%; display: grid; place-items: center;
  font-size: 11.5px; font-weight: 700; border: 1px solid var(--dsw-alias-border-l2);
  color: var(--dsw-alias-label-tertiary); background: var(--dsw-alias-bg-layer-2); margin-top: 1px;
}
.kpb-check-icon.ok { color: var(--dsw-alias-state-success-primary); border-color: var(--dsw-alias-state-success-primary); }
.kpb-check-icon.bad { color: var(--dsw-alias-state-error-primary); border-color: var(--dsw-alias-state-error-primary); }
.kpb-check-icon.warn { color: var(--dsw-alias-state-warn-primary); border-color: var(--dsw-alias-state-warn-primary); }
.kpb-check-main { min-width: 0; flex: 1; }
.kpb-check-label { font-size: 12.5px; font-weight: 600; color: var(--dsw-alias-label-primary); }
.kpb-check-detail { font-size: 12px; color: var(--dsw-alias-label-secondary); margin-top: 2px; overflow-wrap: anywhere; }
.kpb-check-path {
  font-size: 11px; color: var(--dsw-alias-label-tertiary);
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; margin-top: 1px; overflow-wrap: anywhere;
}

/* toast */
.kpb-toast-wrap {
  position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); z-index: 10000;
  width: min(520px, calc(100vw - 28px)); pointer-events: none;
}
.kpb-toast {
  pointer-events: auto; display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px;
  border-radius: 10px; border: 1px solid var(--dsw-alias-border-l2);
  background: var(--dsw-alias-bg-overlay); color: var(--dsw-alias-label-primary);
  box-shadow: 0 10px 28px rgb(0 0 0 / .22); font-size: 12.5px; line-height: 1.5;
}
.kpb-toast.ok { border-color: var(--dsw-alias-state-success-primary); }
.kpb-toast.error { border-color: var(--dsw-alias-state-error-primary); }
.kpb-toast-text { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.kpb-toast-close {
  appearance: none; background: none; border: none; color: var(--dsw-alias-label-tertiary);
  cursor: pointer; font-size: 16px; line-height: 1; padding: 0 2px;
}
.kpb-toast-close:hover { color: var(--dsw-alias-label-primary); }
.kpb-toast-close:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary); }

@media (max-width: 720px) {
  .kpb-page { padding: 18px 16px 40px; }
  .kpb-audit-row { grid-template-columns: minmax(0, 1fr) auto; gap: 4px 10px; }
  .kpb-audit-time { grid-column: 1 / -1; }
  .kpb-overlay { right: 12px; left: 12px; bottom: 12px; width: auto; max-width: none; }
  .kpb-head { gap: 10px; }
  .kpb-head-right { margin-left: 0; padding-top: 0; }
  .kpb-entry-top { flex-direction: column; gap: 8px; }
  .kpb-entry-actions { justify-content: flex-start; }
  .kpb-form-grid { grid-template-columns: 1fr; }
  .kpb-toolbar { width: 100%; flex-wrap: wrap; }
  .kpb-input.kpb-search { flex: 1 1 180px; }
  .kpb-grant-row, .kpb-history-row { align-items: flex-start; flex-direction: column; }
  .kpb-toast-wrap { bottom: 12px; }
}

@media (prefers-reduced-motion: reduce) {
  .kpb-spin { animation: none; }
  .kpb-skeleton > *, .kpb-skel-head { animation: none !important; }
  .kpb-btn, .kpb-ring-fg, .kpb-toggle, .kpb-toggle-knob { transition: none !important; }
}
`;
