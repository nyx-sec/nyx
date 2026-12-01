import { useId, useState } from 'react';
import { useBulkTriage } from '../../api/mutations/triage';
import type { FindingView } from '../../api/types';
import { Dropdown, DropdownItem } from '../ui/Dropdown';

function formatTriageState(state: string): string {
  return (state || 'open').replace(/_/g, ' ');
}

interface StatusOption {
  value: string;
  label: string;
}

const STATUS_GROUPS: { heading: string; options: StatusOption[] }[] = [
  {
    heading: 'Active',
    options: [
      { value: 'open', label: 'Open' },
      { value: 'investigating', label: 'Investigating' },
    ],
  },
  {
    heading: 'Resolved',
    options: [
      { value: 'fixed', label: 'Fixed' },
      { value: 'false_positive', label: 'False Positive' },
      { value: 'accepted_risk', label: 'Accepted Risk' },
      { value: 'suppressed', label: 'Suppressed' },
    ],
  },
];

export function StatusControl({ finding }: { finding: FindingView }) {
  const triage = useBulkTriage();
  const labelId = useId();
  const valueId = useId();
  const [noteDraft, setNoteDraft] = useState<{
    initial: string;
    text: string;
  } | null>(null);
  const currentState = finding.triage_state || 'open';
  const identity = {
    target_id: finding.target_id,
    scan_id: finding.scan_id,
    fingerprints: [finding.fingerprint],
  };

  const chooseStatus = (state: string, close: () => void) => {
    if (state !== currentState && !triage.isPending) {
      triage.mutate({ ...identity, state });
    }
    close();
  };

  return (
    <div className="status-control" data-fingerprint={finding.fingerprint}>
      <div className="status-control-row">
        <span className="status-label" id={labelId}>
          Current triage
        </span>
        <Dropdown
          trigger={({ open, buttonProps }) => (
            <button
              {...buttonProps}
              aria-labelledby={`${labelId} ${valueId}`}
              type="button"
              className={`status-trigger status-trigger-${currentState}`}
              disabled={triage.isPending}
            >
              <span className={`status-dot status-dot-${currentState}`} />
              <span className="status-value" id={valueId}>
                {formatTriageState(currentState)}
              </span>
              <span className={`status-caret${open ? ' open' : ''}`}>▾</span>
            </button>
          )}
        >
          {({ close }) => (
            <>
              {STATUS_GROUPS.map((group) => (
                <div className="status-group" key={group.heading}>
                  <div className="status-group-heading">{group.heading}</div>
                  {group.options.map((opt) => (
                    <DropdownItem
                      key={opt.value}
                      checked={opt.value === currentState}
                      onClick={() => chooseStatus(opt.value, close)}
                    >
                      {opt.label}
                    </DropdownItem>
                  ))}
                </div>
              ))}
            </>
          )}
        </Dropdown>
        {noteDraft === null && (
          <button
            type="button"
            className="status-note-toggle"
            onClick={() => {
              const initial = finding.triage_note ?? '';
              setNoteDraft({ initial, text: initial });
            }}
          >
            {finding.triage_note ? 'Edit note' : 'Add note'}
          </button>
        )}
      </div>
      {finding.triage_note && noteDraft === null && (
        <div className="status-current-note">
          <strong>Note:</strong> {finding.triage_note}
        </div>
      )}
      {noteDraft !== null && (
        <div className="status-note-input">
          <textarea
            aria-label="Triage note"
            placeholder="Context for the next person reading this…"
            rows={2}
            disabled={triage.isPending}
            value={noteDraft.text}
            onChange={(e) =>
              setNoteDraft({ ...noteDraft, text: e.target.value })
            }
            autoFocus
          />
          <div className="status-note-actions">
            <button
              className="btn btn-sm btn-primary"
              disabled={triage.isPending}
              onClick={() => {
                const note = noteDraft.text.trim();
                if (
                  noteDraft.text === noteDraft.initial ||
                  note === (finding.triage_note ?? '')
                ) {
                  setNoteDraft(null);
                  return;
                }
                triage.mutate(
                  { ...identity, note },
                  { onSuccess: () => setNoteDraft(null) },
                );
              }}
            >
              Save note
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={triage.isPending}
              onClick={() => setNoteDraft(null)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}
      {triage.isError && <p role="alert">{triage.error.message}</p>}
    </div>
  );
}
