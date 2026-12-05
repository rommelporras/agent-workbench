import { useState } from "react";
import { Button } from "./button";

export function CopyCommandButton({ command }: { command: string }) {
  const [message, setMessage] = useState("");
  return <div className="command">
    <code>{command}</code>
    <Button variant="outline" onClick={async () => {
      try { await navigator.clipboard.writeText(command); setMessage("Copied"); }
      catch { setMessage("Select the command to copy it manually."); }
    }}>Copy command</Button>
    <span role="status">{message}</span>
  </div>;
}
