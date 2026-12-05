interface BarItem {
  label: string;
  value: number;
}

export function HorizontalBarChart({ items }: { items: BarItem[] }) {
  const max = Math.max(...items.map((item) => item.value), 0);
  return (
    <ul className="overview-bar-chart">
      {items.map((item) => (
        <li key={item.label}>
          <span className="overview-bar-label">{item.label}</span>
          <span className="overview-bar-track" aria-hidden="true">
            <span
              style={{
                width: `${max ? (item.value / max) * 100 : 0}%`,
              }}
            />
          </span>
          <span className="overview-bar-value">
            {item.value.toLocaleString()}
          </span>
        </li>
      ))}
    </ul>
  );
}
