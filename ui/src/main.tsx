import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { translate } from "./lib/i18n";
import { useStore } from "./store";
import "./styles.css";

window.addEventListener("singport:runtime-error", () => {
  const { lang, toast } = useStore.getState();
  toast("danger", translate(lang, "common.runtimeError"));
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
