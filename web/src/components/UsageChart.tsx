type UsageRow = { label: string; input: number; output: number; requests: number; models?: string[] };
export function UsageChart({ title, category, rows }: { title: string; category: string; rows: UsageRow[] }) {
  const peak = Math.max(1, ...rows.map(row => row.input + row.output));
  return <figure>
    <figcaption>{title}</figcaption>
    <svg role="img" aria-label={`${title} chart`} viewBox={`0 0 ${Math.max(1, rows.length) * 24} 64`} preserveAspectRatio="none" className="usage-chart">
      {rows.map((row, index) => {
        const height = (row.input + row.output) * 60 / peak;
        return <rect key={row.label} x={index * 24 + 2} y={64 - height} width="20" height={height} fill="currentColor">
          <title>{row.label} · {row.input + row.output} tokens</title></rect>;
      })}
    </svg>
    <table aria-label={`${title} data`}><thead><tr><th>{category}</th><th>Requests</th><th>Input</th><th>Output</th></tr></thead>
      <tbody>{rows.map(row => <tr key={row.label}><th scope="row">{row.label}{row.models?.length ? " · " + row.models.join(", ") : ""}</th><td>{row.requests}</td><td>{row.input.toLocaleString()}</td><td>{row.output.toLocaleString()}</td></tr>)}</tbody>
    </table>
  </figure>;
}
