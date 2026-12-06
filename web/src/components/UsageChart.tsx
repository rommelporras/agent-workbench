type UsageRow = { label: string; input: number; output: number; requests: number; models?: string[] };

const compactNumber = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

export function UsageChart({ title, category, rows }: { title: string; category: string; rows: UsageRow[] }) {
  const peak = Math.max(1, ...rows.map((row) => row.input + row.output));
  const axisX = 50;
  const axisTop = 18;
  const baseline = 112;
  const width = 416;
  const slot = width / Math.max(rows.length, 1);
  const maxLabelLength = Math.max(4, Math.min(12, Math.floor(slot / 6)));

  return (
    <figure className="usage-figure">
      <figcaption className="font-semibold">{title}</figcaption>
      <p className="text-xs text-zinc-400">Combined tokens</p>
      <svg role="img" aria-label={`${title} chart`} viewBox="0 0 480 144" className="usage-chart">
        <path d={`M${axisX} ${axisTop} V${baseline} H${axisX + width}`} className="usage-axis" />
        <g className="usage-axis-label" textAnchor="end">
          <text x={axisX - 6} y={axisTop + 4}>{compactNumber.format(peak)}</text>
          <text x={axisX - 6} y={baseline + 4}>0</text>
        </g>
        {rows.map((row, index) => {
          const total = row.input + row.output;
          const height = total * (baseline - axisTop) / peak;
          const center = axisX + (index + 0.5) * slot;
          const barWidth = Math.min(36, slot * 0.64);
          const shortLabel = category === "Date" ? row.label.slice(5) : row.label;
          const label = shortLabel.length > maxLabelLength
            ? `${shortLabel.slice(0, maxLabelLength - 1)}…`
            : shortLabel;
          return (
            <g key={row.label}>
              <rect x={center - barWidth / 2} y={baseline - height} width={barWidth} height={height} fill="currentColor">
                <title>{row.label} · {total.toLocaleString()} tokens</title>
              </rect>
              <text x={center} y={baseline - height - 4} textAnchor="middle" className="usage-axis-label">
                {compactNumber.format(total)}
              </text>
              <text x={center} y={baseline + 16} textAnchor="middle" className="usage-axis-label">{label}</text>
            </g>
          );
        })}
      </svg>
      <table aria-label={`${title} data`} className="usage-table">
        <thead>
          <tr><th scope="col">{category}</th><th scope="col">Requests</th><th scope="col">Input</th><th scope="col">Output</th></tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.label}>
              <th scope="row">{row.label}{row.models?.length ? " · " + row.models.join(", ") : ""}</th>
              <td>{row.requests}</td>
              <td>{row.input.toLocaleString()}</td>
              <td>{row.output.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}
