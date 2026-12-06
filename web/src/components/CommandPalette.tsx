import { useEffect, useRef, useState } from "react";
import { fetchSearch, type SearchHit } from "../lib/api";
import { Button } from "./ui/button";

export function CommandPalette({ views, onNavigate, onHit }: {
  views: readonly { id: string; label: string }[];
  onNavigate: (id: string) => void;
  onHit: (hit: SearchHit) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState("");
  const openDialog = () => {
    if (dialog.current && !dialog.current.open && !document.querySelector("dialog[open]")) {
      dialog.current.showModal();
    }
  };
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        openDialog();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (!query.trim()) {
      setSearching(false);
      return;
    }
    const controller = new AbortController();
    setSearching(true);
    const timer = setTimeout(async () => {
      try {
        const result = await fetchSearch({ q: query.trim(), limit: 8, signal: controller.signal });
        if (!controller.signal.aborted) setHits(result.hits);
      } catch {
        if (!controller.signal.aborted) setError("Search unavailable.");
      } finally {
        if (!controller.signal.aborted) setSearching(false);
      }
    }, 220);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query]);
  function changeQuery(value: string) {
    setQuery(value);
    setHits([]);
    setError("");
    setSearching(Boolean(value.trim()));
  }
  const filteredViews = views.filter(view => view.label.toLowerCase().includes(query.toLowerCase()));
  return <>
    <Button variant="outline" onClick={openDialog}>Command palette <kbd>⌘/Ctrl K</kbd></Button>
    <dialog ref={dialog} aria-label="Command palette" onClose={() => changeQuery("")}>
      <strong>Command palette</strong>
      <input autoFocus aria-label="Find a view or search records" placeholder="Find a view or search records" value={query} onChange={event => changeQuery(event.target.value)} />
      <div className="palette-results">
        {filteredViews.map(view =>
          <Button key={view.id} variant="secondary" onClick={() => { dialog.current?.close(); onNavigate(view.id); }}>{view.label}</Button>)}
        {hits.map(hit => <Button key={hit.scope + hit.kind + hit.id} variant="outline" onClick={() => { dialog.current?.close(); onHit(hit); }}>{hit.title} · {hit.scope}</Button>)}
        {!searching && !error && query.trim() && filteredViews.length === 0 && hits.length === 0 && (
          <p>No matching views or records.</p>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      <Button variant="outline" onClick={() => dialog.current?.close()}>Close</Button>
    </dialog>
  </>;
}
