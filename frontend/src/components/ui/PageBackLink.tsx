import { Link } from 'react-router-dom';

export function PageBackLink({ to, label }: { to: string; label: string }) {
  return (
    <Link to={to} className="page-back-link" aria-label={`Back to ${label}`}>
      <span aria-hidden="true">←</span>
      {label}
    </Link>
  );
}
