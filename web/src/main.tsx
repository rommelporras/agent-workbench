import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";

try {
  document.documentElement.classList.toggle("dark", localStorage.getItem("agw.theme") !== "light");
} catch { /* Keep the default theme when storage is unavailable. */ }

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
