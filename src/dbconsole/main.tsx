import React from "react";
import { createRoot } from "react-dom/client";
import { Studio } from "./Studio";
import { hydratePrefs } from "./prefs";
import "@/styles/fonts.css";
import "@/styles/tokens.css";
import "@/styles/ui.css";
import "@/styles/ui-extra.css";
import "./dbconsole.css";
import "./css/filters.css";
import "./css/cells.css";
import "./css/grid.css";
import "./css/side.css";
import "./css/schema.css";
import "./css/objects.css";
import "./css/migrate.css";
import "./css/sqled.css";
import "./css/results.css";
import "./css/library.css";
import "./css/plan.css";
import "./css/health.css";
import "./css/monitor.css";
import "./css/security.css";
import "./css/data.css";
import "./css/shell.css";

/* saved theme before first paint; without one, tokens.css follows the OS */
const saved = localStorage.getItem("dbc-theme");
if (saved) document.documentElement.setAttribute("data-vt", saved);

/* the signed-in user's server prefs land in localStorage before the views read it (capped at ~1.5 s) */
hydratePrefs().finally(() => createRoot(document.getElementById("root")!).render(<Studio />));
