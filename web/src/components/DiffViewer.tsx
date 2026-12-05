export function DiffViewer({ diff }: { diff: string }) {
  return <pre data-testid="config-file-diff"><code>{diff.split("\n").map((line, index) => {
    const tone = line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : undefined;
    return <span key={index} className={tone}>{index > 0 && "\n"}{line}</span>;
  })}</code></pre>;
}
