import { useEffect, useRef } from 'react';
import type { SymbolEntry } from '../../api/types';
import { useReturnInputs } from '../../api/queries/explorer';
import './IndexedFunction.css';

export type LabeledSymbol = SymbolEntry & { label: string };

export function IndexedSymbolButton({
  symbol,
  selected,
  onSelect,
  compact = false,
}: {
  symbol: LabeledSymbol;
  selected: boolean;
  onSelect: (symbol: SymbolEntry) => void;
  compact?: boolean;
}) {
  const label = symbol.label;
  return (
    <button
      type="button"
      className={`explorer-symbol-item indexed-symbol${compact ? ' compact' : ''}`}
      aria-label={label}
      title={`Show return inputs for ${label}`}
      aria-description={
        !compact && symbol.finding_count > 0
          ? `${symbol.finding_count} findings`
          : undefined
      }
      aria-pressed={selected}
      disabled={!symbol.summary_id}
      onClick={() => onSelect(symbol)}
    >
      <span
        aria-hidden="true"
        className={`symbol-kind symbol-kind-${symbol.kind}`}
      >
        {symbol.kind === 'function' ? 'ƒ' : 'm'}
      </span>
      <span className="symbol-name">{label}</span>
      {compact && (
        <span className="symbol-open" aria-hidden="true">
          →
        </span>
      )}
      {!compact && symbol.finding_count > 0 && (
        <span
          className="tree-node-badge"
          title={`${symbol.finding_count} findings`}
        >
          {symbol.finding_count}
        </span>
      )}
    </button>
  );
}

const MAX_VISIBLE_INPUTS = 5;

export function ReturnInputsPanel({
  path,
  targetId,
  symbol,
}: {
  path: string;
  targetId?: string;
  symbol: LabeledSymbol;
}) {
  const { data, isPending, isError } = useReturnInputs(
    path,
    symbol.summary_id,
    targetId,
  );
  // The inspector stacks below Code on narrow screens and may be above
  // the viewport when selecting a symbol from a long list.
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    panel.current?.scrollIntoView({ block: 'nearest' });
  }, [path, symbol.summary_id, targetId]);
  const inputs = data?.inputs ?? [];
  const labels = inputs.map((input) => ({
    key: input.kind === 'receiver' ? 'receiver' : input.index,
    text:
      input.kind === 'receiver'
        ? 'Receiver'
        : input.name || `Parameter ${input.index + 1}`,
  }));
  const visible = labels.slice(0, MAX_VISIBLE_INPUTS);
  const hidden = labels.slice(MAX_VISIBLE_INPUTS);
  const midpoint = visible.length * 16;
  return (
    <section
      ref={panel}
      className="explorer-right-section return-inputs"
      aria-label="Inputs reaching the return value"
    >
      <h3>Inputs reaching the return value</h3>
      <code className="return-inputs-function">{symbol.label}</code>
      {isPending ? (
        <p role="status">Loading indexed summary…</p>
      ) : isError ? (
        <p role="status">Could not load the indexed summary.</p>
      ) : !data ? (
        <p>No return-flow summary is available in this index.</p>
      ) : !visible.length ? (
        <p>The index records no inputs reaching this return value.</p>
      ) : (
        <>
          <div className="return-inputs-diagram">
            <ul aria-label="Inputs">
              {visible.map((label) => (
                <li key={label.key} title={label.text}>
                  {label.text}
                </li>
              ))}
            </ul>
            <svg
              aria-hidden="true"
              viewBox={`0 0 40 ${visible.length * 32}`}
              className="return-inputs-edges"
              preserveAspectRatio="none"
            >
              {visible.map((_, i) => (
                <path
                  key={i}
                  d={`M0 ${i * 32 + 16} C20 ${i * 32 + 16}, 16 ${midpoint}, 32 ${midpoint}`}
                />
              ))}
              <path d={`M31 ${midpoint} h7 m-5 -4 5 4 -5 4`} />
            </svg>
            <code className="return-inputs-output">return</code>
          </div>
          {hidden.length > 0 && (
            <details className="return-inputs-more">
              <summary>
                {hidden.length} more {hidden.length === 1 ? 'input' : 'inputs'}
              </summary>
              <ul aria-label="Additional inputs">
                {hidden.map((label) => (
                  <li key={label.key}>{label.text}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}
