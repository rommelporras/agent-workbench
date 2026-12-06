export function MetricStrip({ metrics }: { metrics: Record<string, string | number | undefined> }) {
  return <dl className="metrics">
    {Object.entries(metrics).map(([label, value]) =>
      <div key={label}><dt>{label}</dt><dd>{value?.toLocaleString() ?? "—"}</dd></div>)}
  </dl>;
}
