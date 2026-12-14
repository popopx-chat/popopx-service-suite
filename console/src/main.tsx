import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app";
import { SetupWizard } from "./setup";
import "./theme.css";

/* One bundle, two surfaces: the setup wizard is served by the thin
 * `app.setup_app` on the same `/setup` path before a deployment is
 * configured, and the console renders for everything else. */
const isSetup = window.location.pathname.replace(/\/+$/, "") === "/setup";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {isSetup ? <SetupWizard /> : <App />}
  </StrictMode>,
);
