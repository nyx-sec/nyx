import {
  createPath,
  matchPath,
  parsePath,
  useLocation,
} from 'react-router-dom';

function originLabel(path: string): string | undefined {
  const { pathname } = parsePath(path);
  if (!pathname || pathname.startsWith('//') || pathname.includes('\\')) return;
  if (pathname === '/') return 'Overview';
  if (matchPath('/findings', pathname)) return 'Findings';
  if (matchPath('/triage', pathname)) return 'Triage';
  if (matchPath('/explorer', pathname)) return 'Explorer';
  if (matchPath('/scans/compare/:left/:right', pathname))
    return 'Compare scans';
  if (matchPath('/scans/:id', pathname)) return 'Scan';
}

export function useFindingOrigin() {
  const location = useLocation();
  const current = createPath(location);
  const label = originLabel(current);
  if (label) return { path: current, label };

  // A related finding or a historical occurrence inherits the original queue.
  const saved: unknown = location.state?.findingOrigin;
  if (typeof saved === 'string') {
    const savedLabel = originLabel(saved);
    if (savedLabel) return { path: saved, label: savedLabel };
  }
  return { path: '/findings', label: 'Findings' };
}
