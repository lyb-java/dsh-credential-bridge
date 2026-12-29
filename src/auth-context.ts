/**
 * Bind a context that can read DSH's `connection` service.
 *
 * DSH 0.4 renamed the associated service key from `connection.authentication`
 * to `connection:authentication` (dot keys are still normalized on 0.4 but
 * deprecated); DSH 0.3 only knows the dotted key. Subscribe to both and keep
 * the first context that resolves, so one build supports both host lines.
 */
export function bindConnectionAuthContext(
  sctx: any,
  onChange: (actx: any) => void,
  onDispose?: (actx: any) => void,
): void {
  if (typeof sctx?.inject !== "function") return;
  let bound = false;
  const bind = (actx: any) => {
    if (bound) return;
    bound = true;
    onChange(actx);
    try {
      actx.effect(
        () => () => {
          bound = false;
          onDispose?.(actx);
        },
        "kp-bridge: connection auth context",
      );
    } catch {
      /* host without effect: keep the context for this activation */
    }
  };
  for (const key of ["connection:authentication", "connection.authentication"]) {
    try {
      sctx.inject([key], bind);
    } catch {
      /* this host does not know the other key */
    }
  }
}
