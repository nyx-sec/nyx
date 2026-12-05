import { useId, useState } from 'react';
import type { FunctionInfo } from '../../api/types';

interface Props {
  functions: FunctionInfo[];
  functionNameCounts: Map<string, number>;
  selectedFunction: string | null;
  onFunctionChange: (name: string | null) => void;
  allowAll: boolean;
}

export function FunctionSelector({
  functions,
  functionNameCounts,
  selectedFunction,
  onFunctionChange,
  allowAll,
}: Props) {
  const id = useId();
  const [showClosures, setShowClosures] = useState(false);
  const closureCount = functions.filter(
    (fn) => fn.func_kind === 'closure',
  ).length;
  const selectedClosure = functions.some(
    (fn) => fn.name === selectedFunction && fn.func_kind === 'closure',
  );
  const closuresVisible = showClosures || selectedClosure;
  const visible = closuresVisible
    ? functions
    : functions.filter((fn) => fn.func_kind !== 'closure');

  return (
    <div className="explorer-function-control">
      <div className="function-selector-field">
        <label htmlFor={id}>Function</label>
        <select
          id={id}
          value={selectedFunction ?? ''}
          onChange={(e) => onFunctionChange(e.target.value || null)}
          disabled={visible.length === 0}
          className="function-selector-select"
        >
          <option value="">
            {allowAll ? 'All functions' : 'Select a function'}
          </option>
          {visible.map((fn, index) => (
            <option
              key={`${fn.name}-${fn.line}-${index}`}
              value={fn.name}
              disabled={functionNameCounts.get(fn.name)! > 1}
            >
              {formatFunctionLabel(fn)}
              {functionNameCounts.get(fn.name)! > 1 && ' · ambiguous name'}
              {fn.source_caps.length > 0 &&
                ` [src: ${fn.source_caps.join(',')}]`}
              {fn.sink_caps.length > 0 && ` [sink: ${fn.sink_caps.join(',')}]`}
            </option>
          ))}
        </select>
      </div>
      {closureCount > 0 && (
        <label className="function-selector-toggle">
          <input
            type="checkbox"
            checked={closuresVisible}
            onChange={(e) => {
              if (!e.target.checked && selectedClosure) onFunctionChange(null);
              setShowClosures(e.target.checked);
            }}
          />
          <span>
            Show {closureCount} anonymous closure
            {closureCount === 1 ? '' : 's'}
          </span>
        </label>
      )}
    </div>
  );
}

function formatFunctionLabel(fn: FunctionInfo): string {
  const sig = `(${fn.param_count} params), L${fn.line}`;
  if (fn.func_kind === 'closure' && fn.container) {
    return `${fn.name} [closure in ${fn.container}] ${sig}`;
  }
  if (fn.func_kind === 'closure') {
    return `${fn.name} [closure] ${sig}`;
  }
  return `${fn.container ? fn.container + '::' : ''}${fn.name}${sig}`;
}
