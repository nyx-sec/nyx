import { Link, matchPath, useLocation } from 'react-router-dom';
import { scopedFindingRoute } from '../../api/queries/findings';
import { useFindingOrigin } from '../../hooks/useFindingOrigin';
import { useTargets } from '../../api/queries/targets';
import type { TargetView } from '../../api/types';
import { CommandIcon } from '../icons/Icons';
import { PageBackLink } from '../ui/PageBackLink';
import './HeaderBar.css';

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
  back?: boolean;
}

function buildBreadcrumbs(
  pathname: string,
  origin: ReturnType<typeof useFindingOrigin>,
  targets?: TargetView[],
): Crumb[] {
  const finding = matchPath(scopedFindingRoute, pathname);
  if (finding) {
    const { targetId, scanId, id } = finding.params;
    const target = targets?.find((entry) => entry.id === targetId);
    return [
      { ...origin, back: true },
      { label: target?.name ?? targetId!, title: target?.path ?? targetId },
      { label: `Scan ${scanId?.slice(0, 8)}`, title: scanId },
      { label: `Finding ${id}` },
    ];
  }
  const legacy = matchPath('/findings/:id', pathname);
  if (legacy)
    return [
      { ...origin, back: true },
      { label: `Finding ${legacy.params.id}` },
    ];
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
  const { pathname, search } = useLocation();
  const { data: targets } = useTargets();
  const origin = useFindingOrigin();
  const crumbs = buildBreadcrumbs(pathname, origin, targets);
  const ruleDetail = !!matchPath('/rules/:id', pathname);
  const hasPageTitle = /^\/(triage|surface)\/?$/i.test(pathname);

  return (
    <header className="header-bar">
      <div className="header-left">
        {hasPageTitle ? (
          <h1 className="header-page-title">{crumbs[0].label}</h1>
        ) : (
          <nav
            className={
              crumbs[0].back
                ? 'breadcrumbs finding-breadcrumbs'
                : ruleDetail
                  ? 'breadcrumbs rule-breadcrumbs'
                  : 'breadcrumbs'
            }
            aria-label="Breadcrumb"
          >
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
                  ) : crumb.back || crumb.path === '/rules' ? (
                    <PageBackLink
                      to={ruleDetail ? crumb.path + search : crumb.path}
                      label={crumb.label}
                    />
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
