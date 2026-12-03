import React from "react";
import { Brand, PoweredBy } from "../components/brand.jsx";
import { Icon } from "../components/icons.jsx";
import { LoadingScreen, ErrorScreen } from "../components/states.jsx";
import { CommandPalette } from "../components/CommandPalette.jsx";
import { ConfirmProvider } from "../components/ConfirmProvider.jsx";
import { useDashboard, MODE } from "../data/index.js";
import { api } from "../data/api.js";
import { useRoute } from "./router.js";
import { ConsoleContext, useConsole } from "./context.jsx";
import { OFFLINE_ME, canWrite, makeContext, visible } from "./registry.js";
import { DEFAULT_NAV, DEFAULT_SETTINGS_SECTIONS } from "./defaults.jsx";

/* createConsole(edition) returns the console's root component.
 *
 * edition = {
 *   auth: {
 *     Provider,        wraps the app; holds the session
 *     useSession(),    -> { ready, authed, id, name, logout }; id changes when another user signs in
 *     SignIn,          the sign-in screen, shown while not authed
 *     AfterSignIn?,    wraps the signed-in app (a first-run setup, for instance)
 *   },
 *   nav?(defaults),               -> the navigation entries
 *   settingsSections?(defaults),  -> the Settings page sections
 *   offlineCapabilities?,         capabilities of the sample and demo builds
 *   settingsIntro?,               the line under the Settings title
 * }
 *
 * A navigation entry is { id, label, icon, view, order?, show?(ctx) }; a
 * Settings section is { id, component, order?, show?(ctx) }. ctx comes from
 * registry.makeContext: capabilities, me, mode, can(action). */
export function createConsole(edition) {
  const auth = edition.auth;
  const navEntries = (edition.nav || ((d) => d))(DEFAULT_NAV);
  const settingsSections = (edition.settingsSections || ((d) => d))(DEFAULT_SETTINGS_SECTIONS);
  const offlineCapabilities = edition.offlineCapabilities || {};
  const settingsIntro = edition.settingsIntro || null;

  function Sidebar({ view, nav, data, items }) {
    const session = auth.useSession();
    return (
      <nav className="sidebar">
        <div className="sb-brand">
          <span className="seal"><Brand size={30} /></span>
          <div>
            <div className="word">Karna</div>
            <div className="sub">WAF Console</div>
          </div>
        </div>

        {!data.kongConnected && (
          <div className="row" style={{ gap: 8, margin: "12px 12px 0", padding: "9px 11px", borderRadius: "var(--r-md)",
            background: "var(--danger-soft)", color: "var(--danger)", border: "1px solid color-mix(in srgb, var(--danger) 28%, transparent)" }}>
            <Icon name="flame" size={14} />
            <span style={{ fontSize: 12, fontWeight: 500 }}>Kong Admin unreachable</span>
          </div>
        )}

        <div className="sb-nav">
          <div className="sb-group">
            {items.map((it) => (
              <button key={it.id} className={"sb-item" + (view === it.id ? " active" : "")} onClick={() => nav(it.id)}>
                <Icon name={it.icon} size={17} />
                <span>{it.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="sb-foot">
          {session.authed ? (
            <React.Fragment>
              <span className="mono" style={{ fontSize: 11, color: "var(--fg-3)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={session.name}>{session.name}</span>
              <span className="spacer" style={{ flex: 1 }} />
              <button className="icon-btn" title="Sign out" aria-label="Sign out" onClick={session.logout}><Icon name="arrowr" size={16} /></button>
            </React.Fragment>
          ) : (
            <React.Fragment>
              <span className="mono" style={{ fontSize: 11, color: "var(--fg-3)" }}>karna {data.engine.version}</span>
              <span className="spacer" style={{ flex: 1 }} />
              <span className="mono" style={{ fontSize: 11, color: "var(--fg-4)" }}>{MODE === "demo" ? "live demo" : "read-only"}</span>
            </React.Fragment>
          )}
        </div>
      </nav>
    );
  }

  function Topbar({ onSearch, onOpenConnections, data }) {
    const connection = data.kongConnection || {};
    const kongVersion = connection.metadata?.version;
    const kongName = connection.name || "Active Kong";
    const kongEndpoint = connection.url || "Endpoint not configured";
    const karnaVersion = data.engine?.version && data.engine.version !== "unknown"
      ? data.engine.version
      : "unknown";
    const copy = (
      <div className="topbar-target-copy">
        <span className="topbar-label">
          {kongName}
          {connection.metadata?.hostname && <span> · {connection.metadata.hostname}</span>}
        </span>
        <span className="topbar-state">
          <strong>{data.kongConnected ? `Kong ${kongVersion || "connected"}` : "Kong unreachable"}</strong>
          {connection.url && <span className="topbar-endpoint mono">{kongEndpoint}</span>}
          <span className="topbar-separator" aria-hidden="true">/</span>
          <span>Karna {karnaVersion}</span>
        </span>
      </div>
    );
    return (
      <React.Fragment>
        <header className="topbar">
          {onOpenConnections ? (
            <button type="button" className="topbar-context topbar-target" onClick={onOpenConnections}
              aria-label={`Open Kong connections. Active target: ${kongName}, ${kongEndpoint}`}>
              <span className={"system-dot " + (data.kongConnected ? "online" : "offline")} />
              {copy}
              <Icon name="chev" size={12} />
            </button>
          ) : (
            <div className="topbar-context topbar-target">
              <span className={"system-dot " + (data.kongConnected ? "online" : "offline")} />
              {copy}
            </div>
          )}
          <span className="spacer" />
          <PoweredBy />
          <button className="search search-btn" onClick={onSearch} aria-label="Search (Cmd+K)">
            <Icon name="search" size={15} />
            <span className="ph">Search services, rules, events…</span>
            <span className="kbd">⌘K</span>
          </button>
        </header>
        <div className="scanline" />
      </React.Fragment>
    );
  }

  function MobileNav({ view, nav, items }) {
    return (
      <nav className="mobile-nav" aria-label="Primary navigation">
        {items.map((it) => (
          <button key={it.id} className={view === it.id ? "active" : ""} onClick={() => nav(it.id)}>
            <Icon name={it.icon} size={18} />
            <span>{it.label}</span>
          </button>
        ))}
      </nav>
    );
  }

  function DashboardApp() {
    const ctx = useConsole();
    const items = React.useMemo(() => visible(navEntries, ctx), [ctx]);
    const views = React.useMemo(() => new Set(items.map((it) => it.id)), [items]);
    const {
      data, loading, error, refresh, refreshFresh, refreshInventory,
      inventoryRefreshing, inventoryError, mode,
    } = useDashboard();
    const { route, nav, navReplace } = useRoute(views, items[0]?.id || "overview");
    const [paletteOpen, setPaletteOpen] = React.useState(false);
    const [ruleDraft, setRuleDraft] = React.useState(null);
    const openRuleDraft = React.useCallback((draft) => {
      setRuleDraft(draft);
      nav("rules");
    }, [nav]);
    const clearRuleDraft = React.useCallback(() => setRuleDraft(null), []);

    // Live mode: poll for fresh data every 15s.
    React.useEffect(() => {
      if (mode !== "live") return;
      const t = setInterval(refresh, 15000);
      return () => clearInterval(t);
    }, [mode, refresh]);

    // ⌘K / Ctrl+K opens the palette from anywhere.
    React.useEffect(() => {
      const onKey = (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
          e.preventDefault();
          setPaletteOpen((o) => !o);
        }
      };
      window.addEventListener("keydown", onKey);
      return () => window.removeEventListener("keydown", onKey);
    }, []);

    // Scroll to top when the view (not just the param) changes.
    const view = route.view;
    React.useEffect(() => {
      const vp = document.querySelector(".view");
      if (vp) vp.scrollTop = 0;
    }, [view]);

    if (loading && !data) return <LoadingScreen />;
    if (error && !data) return <ErrorScreen error={error} onRetry={refresh} />;

    const writable = canWrite(ctx);
    const common = {
      data, nav, navReplace, writable, refresh, refreshFresh, refreshInventory,
      inventoryRefreshing, inventoryError, param: route.param,
      ruleDraft, openRuleDraft, clearRuleDraft,
    };
    const entry = items.find((it) => it.id === view) || items[0];
    const View = entry?.view;
    const openConnections = ctx.capabilities.kong_connections && views.has("settings") ? () => nav("settings") : null;

    return (
      <div className="app" data-theme="dark" data-accent="gold" data-density="airy" data-charts="rich">
        <Sidebar view={entry?.id} nav={nav} data={data} items={items} />
        <div className="main">
          {MODE === "demo" && <DemoBanner />}
          <Topbar onSearch={() => setPaletteOpen(true)} onOpenConnections={openConnections} data={data} />
          <div className="view" key={entry?.id}>
            <React.Suspense fallback={<LoadingScreen />}>{View && <View {...common} />}</React.Suspense>
          </div>
        </div>
        <MobileNav view={entry?.id} nav={nav} items={items} />
        <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} data={data} nav={nav} />
      </div>
    );
  }

  /* Capabilities (public) and the caller's permissions, then the app. */
  function ConsoleState({ children }) {
    const session = auth.useSession();
    const live = MODE === "live";
    const [capabilities, setCapabilities] = React.useState(live ? null : offlineCapabilities);
    const [me, setMe] = React.useState(live ? null : OFFLINE_ME);

    React.useEffect(() => {
      if (!live) return;
      api.capabilities().then(setCapabilities).catch(() => setCapabilities({}));
    }, [live]);
    // Who is signed in decides what may be done: reload on every change of user.
    const sessionUser = session.authed ? (session.id ?? session.name ?? "") : null;
    React.useEffect(() => {
      if (!live) return;
      setMe(null);
      if (sessionUser === null) return;
      let alive = true;
      api.myself().then((value) => { if (alive) setMe(value); }).catch(() => { if (alive) setMe({ actions: [] }); });
      return () => { alive = false; };
    }, [live, sessionUser]);

    const ctx = React.useMemo(() => ({
      ...makeContext({ capabilities: capabilities || {}, me, mode: MODE }),
      session, nav: navEntries, settingsSections, settingsIntro,
    }), [capabilities, me, session]);

    if (capabilities === null) return <LoadingScreen />;
    return <ConsoleContext.Provider value={ctx}>{children}</ConsoleContext.Provider>;
  }

  function Gate() {
    const session = auth.useSession();
    const ctx = useConsole();
    if (MODE !== "live") return <DashboardApp />;
    if (!session.ready) return <LoadingScreen />;
    if (!session.authed) return <auth.SignIn />;
    if (!ctx.me) return <LoadingScreen />;
    const AfterSignIn = auth.AfterSignIn;
    return AfterSignIn ? <AfterSignIn><DashboardApp /></AfterSignIn> : <DashboardApp />;
  }

  return function ConsoleApp() {
    return (
      <auth.Provider>
        <ConsoleState>
          <ConfirmProvider>
            <Gate />
          </ConfirmProvider>
        </ConsoleState>
      </auth.Provider>
    );
  };
}

/* The public demo says what it is: sample data, changes kept in this tab only. */
function DemoBanner() {
  return (
    <div className="demo-banner" role="note">
      <span><strong>Live demo.</strong> Sample data, no real traffic. Your changes stay in this browser tab and reset when you reload.</span>
      <a href="https://github.com/sicuranext/karna" target="_blank" rel="noreferrer noopener">Get Karna <Icon name="arrowr" size={12} /></a>
    </div>
  );
}
