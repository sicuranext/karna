/* What the console shows comes from registries: navigation entries and
 * Settings sections, each with an optional `show(ctx)`. ctx carries what the
 * edition offers (capabilities, from GET /api/capabilities) and what the
 * caller may do (me, from GET /api/me). The UI never checks an edition name;
 * the server refuses what is not allowed anyway. */

// Mirrors karna_console_server/capabilities.py DEFAULTS.
export const DEFAULT_CAPABILITIES = Object.freeze({
  identity: "single-admin",
  setup: false,
  kong_connections: false,
  ai_profiles: false,
  retention: Object.freeze({ editable: false, min_days: null, max_days: null }),
});

export function resolveCapabilities(raw) {
  const out = { ...DEFAULT_CAPABILITIES, retention: { ...DEFAULT_CAPABILITIES.retention } };
  if (!raw || typeof raw !== "object") return out;
  for (const [key, value] of Object.entries(raw)) {
    if (key === "retention" && value && typeof value === "object") out.retention = { ...out.retention, ...value };
    else out[key] = value;
  }
  return out;
}

// Every action the shared server knows (karna_console_server/authz.py ACTIONS).
export const ALL_ACTIONS = Object.freeze([
  "events.read", "config.read", "config.write", "audit.read", "assistant.use", "assistant.apply",
  "kong.raw", "settings.read", "settings.write",
]);

// Who is signed in, when there is no server to ask (sample and demo builds).
export const OFFLINE_ME = Object.freeze({ id: "demo", name: "demo", actions: ALL_ACTIONS, services: null });

export function makeContext({ capabilities, me, mode }) {
  const actions = new Set((me && me.actions) || []);
  return {
    capabilities: resolveCapabilities(capabilities),
    me: me || null,
    mode,
    can: (action) => actions.has(action),
  };
}

/* The entries to show, in `order` (then registration order). */
export function visible(items, ctx) {
  return (items || [])
    .map((item, index) => ({ item, index }))
    .filter(({ item }) => !item.show || item.show(ctx))
    .sort((a, b) => (a.item.order ?? 0) - (b.item.order ?? 0) || a.index - b.index)
    .map(({ item }) => item);
}

/* Changes may be made from this console: a real backend and config.write, or
 * the demo build (its changes stay in the tab). The sample build reads only. */
export function canWrite(ctx) {
  if (ctx.mode === "demo") return true;
  return ctx.mode === "live" && ctx.can("config.write");
}
