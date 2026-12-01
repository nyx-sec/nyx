import { Link, matchPath, useLocation } from 'react-router-dom';
import { scopedFindingRoute } from '../../api/queries/findings';
import { useTargets } from '../../api/queries/targets';
import type { TargetView } from '../../api/types';
import { CommandIcon } from '../icons/Icons';
import { PageBackLink } from '../ui/PageBackLink';

const SECTION_TITLES: Record<string, string> = {
  overview: 'Overview',
  findings: 'Findings',
  scans: 'Scans',
  rules: 'Rules',
  triage: 'Triage',
  config: 'Config',
  explorer: 'Explorer',
  surface: 'Surface',
  debug: 'Debug',
};

const ROUTE_TITLES: Record<string, string> = {
  '/debug/cfg': 'CFG Viewer',
  '/debug/ssa': 'SSA Viewer',
  '/debug/call-graph': 'Call Graph',
  '/debug/taint': 'Taint Debugger',
  '/debug/summaries': 'Summaries',
};

function pathToSection(pathname: string): string {
  if (pathname === '/') return 'overview';
  const first = pathname.split('/')[1];
  return first || 'overview';
}

interface Crumb {
  label: string;
  path?: string;
  title?: string;
}

function buildBreadcrumbs(pathname: string, targets?: TargetView[]): Crumb[] {
  const finding = matchPath(scopedFindingRoute, pathname);
  if (finding) {
    const target = targets?.find(
      (entry) => entry.id === finding.params.targetId,
    );
    return [
      { label: 'Findings', path: '/findings' },
      { label: target?.name ?? finding.params.targetId!, title: target?.path },
      { label: `Scan ${finding.params.scanId?.slice(0, 8)}` },
      { label: `Finding ${finding.params.id}` },
    ];
  }
  const section = pathToSection(pathname);
  const sectionTitle = SECTION_TITLES[section] ?? section;
  const crumbs: Crumb[] = [];

  const sectionPath = section === 'overview' ? '/' : `/${section}`;
  crumbs.push({ label: sectionTitle, path: sectionPath });

  if (ROUTE_TITLES[pathname]) {
    crumbs.push({ label: ROUTE_TITLES[pathname] });
  } else {
    const parts = pathname.split('/').filter(Boolean);
    if (section === 'scans' && parts[1]) {
      const id = parts[1];
      crumbs.push(
        id === 'compare'
          ? { label: 'Compare' }
          : { label: id.slice(0, 8), title: id },
      );
    } else if (parts.length > 1) {
      crumbs.push({ label: parts.slice(1).join('/') });
    }
  }

  return crumbs;
}

interface HeaderBarProps {
  summaryRef?: (element: HTMLDivElement | null) => void;
  onStartScan?: () => void;
  onOpenPalette?: () => void;
}

const PALETTE_HINT =
  typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform)
    ? '⌘K'
    : 'Ctrl K';

export function HeaderBar({
  onStartScan,
  onOpenPalette,
  summaryRef,
}: HeaderBarProps) {
  const { pathname } = useLocation();
  const { data: targets } = useTargets();
  const crumbs = buildBreadcrumbs(pathname, targets);
  const hasPageTitle = /^\/(triage|surface)\/?$/i.test(pathname);

  return (
    <header className="header-bar">
      <div className="header-left">
        {hasPageTitle ? (
          <h1 className="header-page-title">{crumbs[0].label}</h1>
        ) : (
          <nav className="breadcrumbs" aria-label="Breadcrumb">
            {crumbs.map((crumb, i) => {
              const isLast = i === crumbs.length - 1;
              return (
                <span key={i}>
                  {i > 0 && (
                    <span className="breadcrumb-sep" aria-hidden="true">
                      /
                    </span>
                  )}
                  {isLast || !crumb.path ? (
                    <span
                      className="breadcrumb-current"
                      title={crumb.title}
                      aria-current={isLast ? 'page' : undefined}
                    >
                      {crumb.label}
                    </span>
                  ) : crumb.path === '/findings' || crumb.path === '/rules' ? (
                    <PageBackLink to={crumb.path} label={crumb.label} />
                  ) : (
                    <Link to={crumb.path} className="breadcrumb-link">
                      {crumb.label}
                    </Link>
                  )}
                </span>
              );
            })}
          </nav>
        )}
      </div>
      <div className="header-summary" ref={summaryRef} />
      <div className="header-right">
        {onOpenPalette && (
          <button
            type="button"
            className="btn btn-ghost btn-sm palette-trigger"
            onClick={onOpenPalette}
            aria-label="Open command palette"
            title={`Command palette (${PALETTE_HINT})`}
          >
            <CommandIcon size={12} />
            <span>Commands</span>
            <kbd>{PALETTE_HINT}</kbd>
          </button>
        )}
        {onStartScan && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={onStartScan}
          >
            Start scan
          </button>
        )}
      </div>
    </header>
  );
}
