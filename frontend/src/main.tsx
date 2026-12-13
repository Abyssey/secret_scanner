import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { LayerProvider } from "@astryxdesign/core/Layer";
import { App } from "./App";
import { ColorModeProvider } from "./colorMode";

if (window.location.search && window.location.search.includes("token=")) {
  window.history.replaceState({}, document.title, "/");
}

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <ColorModeProvider>
        <LayerProvider>
          <App />
        </LayerProvider>
      </ColorModeProvider>
    </StrictMode>,
  );
}
