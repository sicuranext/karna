import React from "react";
import ReactDOM from "react-dom/client";

// Self-hosted fonts — vendored at build time, never fetched from a CDN.
import "@sicuranext/karna-console-ui/styles/fonts.css";

import "@sicuranext/karna-console-ui/styles/karna-dash.css";
import { createConsole } from "@sicuranext/karna-console-ui/console/createConsole.jsx";
import { selfhosted } from "./selfhosted/index.jsx";

const App = createConsole(selfhosted);

const boot = document.querySelector("#app .boot");
if (boot) boot.remove();

ReactDOM.createRoot(document.getElementById("app")).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
