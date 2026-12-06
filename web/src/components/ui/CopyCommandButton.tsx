import { useState } from "react";
import { Button } from "./button";

export function CopyCommandButton({ command, label = "Copy command" }: { command: string; label?: string }) {
  const [message, setMessage] = useState("");
  return <div className="command">
    <code>{command}</code>
    <Button variant="outline" onClick={async () => {
      try { await navigator.clipboard.writeText(command); setMessage("Copied"); }
      catch { setMessage("Select the text to copy it manually."); }
    }}>{label}</Button>
    <span role="status">{message}</span>
  </div>;
}
