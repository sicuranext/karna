import React from "react";
import { LoadingScreen } from "@sicuranext/karna-console-ui/components/states.jsx";
import { api } from "@sicuranext/karna-console-ui/data/api.js";
import Setup from "./Setup.jsx";

// The first-run setup shows until it is finished or skipped once (kept on the
// server), and again on #/setup ("Run setup again" in Settings).
const SETUP_HASH = "#/setup";

export function SetupGate({ children }) {
  const [completed, setCompleted] = React.useState(null);
  const [forced, setForced] = React.useState(() => window.location.hash === SETUP_HASH);

  React.useEffect(() => {
    api.setupState()
      .then((s) => setCompleted(Boolean(s.completed)))
      .catch(() => setCompleted(true));     // never lock the console out over this
    const onHash = () => setForced(window.location.hash === SETUP_HASH);
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  if (completed === null) return <LoadingScreen />;
  if (!completed || forced) {
    return <Setup onDone={(view) => {
      window.history.replaceState(null, "", `#/${view || "overview"}`);
      setForced(false);
      setCompleted(true);
    }} />;
  }
  return children;
}
