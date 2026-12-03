import React from "react";
import Overview from "../views/Overview.jsx";
import Events from "../views/Events.jsx";
import Services from "../views/Services.jsx";
import Rules from "../views/Rules.jsx";
import Audit from "../views/Audit.jsx";
import Settings from "../views/Settings.jsx";
import { EventStoreSection, RedisSection } from "./SharedSettings.jsx";

const Assistant = React.lazy(() => import("../views/Assistant.jsx"));

/* The navigation and Settings sections every edition starts from. An edition
 * adds, removes or reorders them in createConsole({ nav, settingsSections }).
 * Orders leave room between entries for the edition's own. */
export const DEFAULT_NAV = [
  { id: "overview", label: "Overview", icon: "grid", view: Overview, order: 10,
    show: (ctx) => ctx.mode !== "live" || (ctx.can("events.read") && ctx.can("config.read")) },
  { id: "events", label: "Events", icon: "pulse", view: Events, order: 20,
    show: (ctx) => ctx.mode !== "live" || ctx.can("events.read") },
  { id: "services", label: "Services", icon: "cube", view: Services, order: 30,
    show: (ctx) => ctx.mode !== "live" || ctx.can("config.read") },
  { id: "rules", label: "Rules", icon: "layers", view: Rules, order: 40,
    show: (ctx) => ctx.mode !== "live" || ctx.can("config.read") },
  { id: "assistant", label: "Assistant", icon: "chat", view: Assistant, order: 50,
    show: (ctx) => ctx.mode !== "live" || ctx.can("assistant.use") },
  { id: "audit", label: "Audit", icon: "history", view: Audit, order: 60,
    show: (ctx) => ctx.mode !== "live" || ctx.can("audit.read") },
  { id: "settings", label: "Settings", icon: "gear", view: Settings, order: 70 },
];

export const DEFAULT_SETTINGS_SECTIONS = [
  { id: "redis", component: RedisSection, order: 40 },
  { id: "event-store", component: EventStoreSection, order: 50 },
];
