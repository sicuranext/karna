import { AuthProvider, useAuth } from "./AuthProvider.jsx";
import Login from "./Login.jsx";
import { SetupGate } from "./SetupGate.jsx";
import { AIProfilesSettings } from "./AIProfilesSettings.jsx";
import { AccountCard, KongConnectionsCard, LogRetentionCard } from "./SettingsCards.jsx";

/* The self-hosted console: one admin signing in with email and password, a
 * first-run setup, and Settings sections for the operator's own Kong
 * connections, AI profiles, event retention and the admin account. */

function useSession() {
  const { ready, authed, email, logout } = useAuth();
  return { ready, authed, id: email, name: email, logout };
}

export const selfhosted = {
  auth: { Provider: AuthProvider, useSession, SignIn: Login, AfterSignIn: SetupGate },
  settingsSections: (defaults) => [
    ...defaults,
    { id: "kong-connections", component: KongConnectionsCard, order: 10, show: (ctx) => ctx.capabilities.kong_connections },
    { id: "ai-profiles", component: AIProfilesSettings, order: 20, show: (ctx) => ctx.capabilities.ai_profiles },
    { id: "retention", component: LogRetentionCard, order: 30, show: (ctx) => ctx.capabilities.retention.editable },
    { id: "account", component: AccountCard, order: 60 },
  ],
  settingsIntro: "Kong Admin API connections, AI profiles, audit storage, Redis backend, and console access.",
  // The sample and demo builds have no server to ask: they show this edition.
  offlineCapabilities: {
    identity: "single-admin", setup: false, kong_connections: true, ai_profiles: true,
    retention: { editable: true, min_days: 1, max_days: 3650 },
  },
};
