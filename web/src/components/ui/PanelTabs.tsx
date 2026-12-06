import { useRef } from "react";
import { Button } from "./button";

interface PanelTabsProps {
  label: string;
  panelID: string;
  choices: readonly string[];
  selected: string;
  onSelect: (choice: string) => void;
  disabled?: string;
}

export function PanelTabs({ label, panelID, choices, selected, onSelect, disabled }: PanelTabsProps) {
  const list = useRef<HTMLDivElement>(null);
  return <div role="tablist" aria-label={label} ref={list} className="flex flex-wrap gap-2">
    {choices.map((choice, index) => <Button key={choice} role="tab" id={panelID + "-tab-" + index}
      aria-controls={panelID} aria-selected={choice === selected} tabIndex={choice === selected ? 0 : -1}
      disabled={choice === disabled} variant={choice === selected ? "default" : "outline"}
      onClick={() => onSelect(choice)} onKeyDown={event => {
        const tabs = Array.from(list.current?.querySelectorAll<HTMLButtonElement>("button:enabled") ?? []);
        const current = tabs.indexOf(event.currentTarget);
        let next;
        switch (event.key) {
          case "Home": next = 0; break;
          case "End": next = tabs.length - 1; break;
          case "ArrowLeft": next = (current + tabs.length - 1) % tabs.length; break;
          case "ArrowRight": next = (current + 1) % tabs.length; break;
          default: return;
        }
        event.preventDefault();
        tabs[next].focus();
        tabs[next].click();
      }}>{choice}</Button>)}
  </div>;
}
