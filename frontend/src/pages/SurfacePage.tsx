import { useMemo, useState } from 'react';
import { useSurfaceMap } from '../api/queries/surface';
import { LoadingState } from '../components/ui/LoadingState';
import { ErrorState } from '../components/ui/ErrorState';
import { EmptyState } from '../components/ui/EmptyState';
import { usePageTitle } from '../hooks/usePageTitle';
import { SurfaceGraphCanvas } from '../graph/components/SurfaceGraphCanvas';
import type {
  SurfaceEdge,
  SurfaceEdgeKind,
  SurfaceMap,
  SurfaceNode,
} from '../api/types';

const EDGE_KIND_LABELS: Record<SurfaceEdgeKind, string> = {
  calls: 'Calls',
  reads_from: 'Reads',
  writes_to: 'Writes',
  talks_to: 'Talks to',
  reaches: 'Reaches',
  triggers: 'Triggers',
  auth_required_on: 'Auth required',
};

const NODE_KINDS: Record<
  SurfaceNode['node'],
  { label: string; color: string }
> = {
  entry_point: { label: 'Entry point', color: 'var(--success)' },
  data_store: { label: 'Data store', color: 'var(--sev-medium)' },
  external_service: { label: 'External service', color: 'var(--accent)' },
  dangerous_local: { label: 'Dangerous local', color: 'var(--sev-high)' },
};

function nodeTitle(node: SurfaceNode): string {
  switch (node.node) {
    case 'entry_point':
      return `${node.method} ${node.route}`;
    case 'data_store':
      return `${node.kind}: ${node.label}`;
    case 'external_service':
      return `${node.kind}: ${node.label}`;
    case 'dangerous_local':
      return node.function_name;
  }
}

function nodeSubtitle(node: SurfaceNode): string {
  switch (node.node) {
    case 'entry_point':
      return `${node.framework} → ${node.handler_name}`;
    case 'data_store':
      return 'Data store';
    case 'external_service':
      return 'External service';
    case 'dangerous_local':
      return `cap=0x${node.cap_bits.toString(16)}`;
  }
}

function nodeLocation(node: SurfaceNode): string {
  const loc =
    node.node === 'entry_point' ? node.handler_location : node.location;
  return `${loc.file}:${loc.line}`;
}

function NodeCard({
  node,
  selected,
  onClick,
}: {
  node: SurfaceNode;
  selected: boolean;
  onClick: () => void;
}) {
  const { label, color } = NODE_KINDS[node.node];
  return (
    <button
      type="button"
      onClick={onClick}
      className={`surface-node-card${selected ? ' selected' : ''}`}
      style={{
        border: `1px solid ${selected ? color : 'var(--border)'}`,
        borderLeft: `4px solid ${color}`,
      }}
      aria-pressed={selected}
    >
      <span className="surface-node-card-meta">
        {label}
        {node.node === 'entry_point' && node.auth_required ? ' · auth' : ''}
      </span>
      <span className="surface-node-card-title">{nodeTitle(node)}</span>
      {(node.node === 'entry_point' || node.node === 'dangerous_local') && (
        <span className="surface-node-card-subtitle">{nodeSubtitle(node)}</span>
      )}
      <code className="surface-node-card-loc">{nodeLocation(node)}</code>
    </button>
  );
}

function SurfaceLegend({ map }: { map: SurfaceMap }) {
  const counts = useMemo(() => {
    const total = new Map<SurfaceNode['node'], number>();
    for (const { node } of map.nodes)
      total.set(node, (total.get(node) ?? 0) + 1);
    return total;
  }, [map.nodes]);
  return (
    <ul className="surface-legend" aria-label="Map legend">
      {Array.from(counts, ([kind, count]) => (
        <li key={kind}>
          <span
            className="surface-legend-dot"
            style={{ background: NODE_KINDS[kind].color }}
          />
          <span>
            <strong>{count.toLocaleString()}</strong>{' '}
            {NODE_KINDS[kind].label.toLowerCase()}
            {count === 1 ? '' : 's'}
          </span>
        </li>
      ))}
      <li>
        <span className="surface-legend-edge" />
        <span>
          {map.edges.length ? (
            <>
              <strong>{map.edges.length.toLocaleString()}</strong>{' '}
              {map.edges.length === 1 ? 'edge' : 'edges'}
            </>
          ) : (
            'No edges'
          )}
        </span>
      </li>
    </ul>
  );
}

function NeighborList({
  map,
  index,
}: {
  map: SurfaceMap;
  index: number | null;
}) {
  if (index === null) {
    return (
      <p className="surface-neighbor-empty">
        Select a node to inspect its connections.
      </p>
    );
  }
  const node = map.nodes[index];
  if (!node) return null;

  const outgoing: SurfaceEdge[] = map.edges.filter((e) => e.from === index);
  const incoming: SurfaceEdge[] = map.edges.filter((e) => e.to === index);

  const renderEdges = (edges: SurfaceEdge[], direction: 'in' | 'out') => {
    return (
      <ul className="surface-neighbor-edges">
        {edges.map((e, i) => {
          const otherIdx = direction === 'in' ? e.from : e.to;
          const other = map.nodes[otherIdx];
          if (!other) return null;
          return (
            <li key={`${direction}-${i}`} className="surface-neighbor-edge">
              <span className="surface-neighbor-edge-kind">
                {EDGE_KIND_LABELS[e.kind]}
              </span>
              <span>
                {direction === 'in' ? '←' : '→'}{' '}
                <strong>{nodeTitle(other)}</strong>
              </span>
              <code className="surface-neighbor-edge-loc">
                {nodeLocation(other)}
              </code>
            </li>
          );
        })}
      </ul>
    );
  };

  return (
    <div>
      <h3 className="surface-neighbor-title">{nodeTitle(node)}</h3>
      <p className="surface-neighbor-subtitle">
        {nodeSubtitle(node)} — <code>{nodeLocation(node)}</code>
      </p>
      {outgoing.length > 0 && (
        <>
          <h4>Outbound</h4>
          {renderEdges(outgoing, 'out')}
        </>
      )}
      {incoming.length > 0 && (
        <>
          <h4>Inbound</h4>
          {renderEdges(incoming, 'in')}
        </>
      )}
      {!outgoing.length && !incoming.length && (
        <p className="surface-neighbor-empty">No edges for this node.</p>
      )}
    </div>
  );
}

type NodeKindFilter = 'all' | SurfaceNode['node'];
type SurfaceViewMode = 'list' | 'graph';

export function SurfacePage() {
  usePageTitle('Surface');
  const { data, isLoading, error } = useSurfaceMap();
  const [selected, setSelected] = useState<number | null>(null);
  const [filter, setFilter] = useState<NodeKindFilter>('all');
  const [query, setQuery] = useState('');
  const [viewMode, setViewMode] = useState<SurfaceViewMode>('list');

  const visible = useMemo(() => {
    if (!data) return [] as Array<{ node: SurfaceNode; index: number }>;
    const q = query.trim().toLowerCase();
    return data.nodes
      .map((node, index) => ({ node, index }))
      .filter(({ node }) => filter === 'all' || node.node === filter)
      .filter(({ node }) => {
        if (!q) return true;
        return (
          nodeTitle(node).toLowerCase().includes(q) ||
          nodeSubtitle(node).toLowerCase().includes(q) ||
          nodeLocation(node).toLowerCase().includes(q)
        );
      });
  }, [data, filter, query]);

  if (isLoading) return <LoadingState message="Loading surface map..." />;
  if (error) return <ErrorState message={error.message} />;
  if (!data || data.nodes.length === 0) {
    return (
      <>
        <header className="surface-header">
          <h1>Surface map</h1>
        </header>
        <EmptyState message="No surface nodes found.">
          <p>
            Run an indexed scan or use <code>nyx surface</code> to build the
            map.
          </p>
        </EmptyState>
      </>
    );
  }

  return (
    <div className="page-content">
      <header className="surface-header">
        <h1>Surface map</h1>
        <SurfaceLegend map={data} />
      </header>
      <div className="surface-filter-row">
        <input
          type="search"
          aria-label="Filter surface nodes"
          value={query}
          placeholder="Filter by name, label, or path"
          onChange={(e) => setQuery(e.target.value)}
          className="surface-filter-input"
          disabled={viewMode === 'graph'}
        />
        <select
          aria-label="Node kind"
          value={filter}
          onChange={(e) => setFilter(e.target.value as NodeKindFilter)}
          className="surface-filter-select"
          disabled={viewMode === 'graph'}
        >
          <option value="all">All node kinds</option>
          <option value="entry_point">Entry points</option>
          <option value="data_store">Data stores</option>
          <option value="external_service">External services</option>
          <option value="dangerous_local">Dangerous locals</option>
        </select>
        <div
          className="surface-view-toggle"
          role="tablist"
          aria-label="Surface view"
        >
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === 'list'}
            className={`surface-view-toggle-button${viewMode === 'list' ? ' selected' : ''}`}
            onClick={() => setViewMode('list')}
          >
            List
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === 'graph'}
            className={`surface-view-toggle-button${viewMode === 'graph' ? ' selected' : ''}`}
            onClick={() => setViewMode('graph')}
          >
            Graph
          </button>
        </div>
      </div>
      <div className="surface-grid">
        {viewMode === 'list' ? (
          <div className="surface-node-list">
            {visible.length === 0 ? (
              <p className="surface-node-list-empty">No nodes match.</p>
            ) : (
              visible.map(({ node, index }) => (
                <NodeCard
                  key={index}
                  node={node}
                  selected={selected === index}
                  onClick={() => setSelected(index)}
                />
              ))
            )}
          </div>
        ) : (
          <div className="surface-graph-frame">
            <SurfaceGraphCanvas
              data={data}
              selectedNodeId={selected}
              onSelectNode={(id) => setSelected(id)}
            />
          </div>
        )}
        {(selected !== null || data.edges.length > 0) && (
          <aside className="surface-sidebar">
            <NeighborList map={data} index={selected} />
          </aside>
        )}
      </div>
    </div>
  );
}
