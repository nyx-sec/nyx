import { Link } from 'react-router-dom';

export interface BarItem {
  id?: string;
  label: string;
  value: number;
  valueLabel?: string;
  title?: string;
  color?: string;
  to?: string;
}

export function HorizontalBarChart({ items }: { items: BarItem[] }) {
  const max = Math.max(...items.map((item) => item.value), 0);
  return (
    <ul className="overview-bar-chart">
      {items.map((item) => (
        <li key={item.id ?? item.label}>
          <span className="overview-bar-label">
            {item.to ? (
              <Link to={item.to} title={item.title}>
                {item.label}
              </Link>
            ) : (
              item.label
            )}
          </span>
          <span className="overview-bar-track" aria-hidden="true">
            <span
              style={{
                width: `${max ? (item.value / max) * 100 : 0}%`,
                background: item.color,
              }}
            />
          </span>
          <span className="overview-bar-value">
            {item.valueLabel ?? item.value.toLocaleString()}
          </span>
        </li>
      ))}
    </ul>
  );
}
