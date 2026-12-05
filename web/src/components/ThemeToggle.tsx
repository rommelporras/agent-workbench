import { useState } from "react";
import { Moon, Sun } from "lucide-react";
import { Button } from "./ui/button";

export function ThemeToggle() {
  const [isDark, setDark] = useState(document.documentElement.classList.contains("dark"));
  const Icon = isDark ? Sun : Moon;
  return <Button variant="outline" onClick={() => {
    document.documentElement.classList.toggle("dark", !isDark);
    setDark(!isDark);
    try { localStorage.setItem("agw.theme", isDark ? "light" : "dark"); }
    catch { /* Storage can be unavailable in private browsing. */ }
  }}><Icon size={16} />{isDark ? "Light theme" : "Dark theme"}</Button>;
}
