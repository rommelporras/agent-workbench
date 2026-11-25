import { parseSafeMarkdown } from "../lib/safeMarkdown";

interface SafeMarkdownPreviewProps {
  markdown: string;
}

/**
 * Renders untrusted Markdown as inert React text nodes (no dangerouslySetInnerHTML,
 * no raw HTML interpretation, no clickable external links or image fetches).
 */
export function SafeMarkdownPreview({ markdown }: SafeMarkdownPreviewProps) {
  const blocks = parseSafeMarkdown(markdown);

  return (
    <div className="space-y-2 text-xs leading-relaxed text-zinc-300 font-sans" data-testid="safe-markdown-preview">
      {blocks.map((block, idx) => {
        switch (block.kind) {
          case "heading": {
            const cls =
              block.level === 1
                ? "text-sm font-semibold text-zinc-100"
                : block.level === 2
                  ? "text-xs font-semibold uppercase tracking-wide text-emerald-300 pt-1"
                  : "text-xs font-medium text-zinc-200";
            return (
              <div key={idx} className={cls}>
                {block.text}
              </div>
            );
          }
          case "list":
            return (
              <ul key={idx} className="list-disc pl-4 space-y-1 text-zinc-300">
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx} className="break-words">
                    {item}
                  </li>
                ))}
              </ul>
            );
          case "code":
            return (
              <pre
                key={idx}
                className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300"
              >
                <code>{block.lines.join("\n")}</code>
              </pre>
            );
          case "paragraph":
            return (
              <p key={idx} className="break-words text-zinc-300">
                {block.text}
              </p>
            );
        }
      })}
    </div>
  );
}
