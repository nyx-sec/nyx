import { Link } from 'react-router-dom';
import type { AuditEntry, SuppressionRule } from '../../api/types';
import { stateLabel } from './queueState';

export function SuppressionRulesTab({
  rules,
  onDelete,
}: {
  rules: SuppressionRule[];
  onDelete: (id: number) => void;
}) {
  if (rules.length === 0) {
    return (
      <div className="empty-state">
        <h3>No suppression rules</h3>
        <p>
          Select a finding on the <Link to="/findings">Findings</Link> page,
          then choose <strong>Suppress by pattern</strong> from the Suppress
          menu.
        </p>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="triage-rules-table">
        <thead>
          <tr>
            <th>Type</th>
            <th>Pattern</th>
            <th>State</th>
            <th>Note</th>
            <th>Created</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id}>
              <td data-label="Type">
                <span className="badge">{r.suppress_by}</span>
              </td>
              <td data-label="Pattern">
                <code>{r.match_value}</code>
              </td>
              <td data-label="State">
                <span className={`badge badge-triage-${r.state}`}>
                  {stateLabel(r.state)}
                </span>
              </td>
              <td data-label="Note">{r.note || '-'}</td>
              <td
                data-label="Created"
                style={{ fontSize: 'var(--text-xs)', whiteSpace: 'nowrap' }}
              >
                {r.created_at ? r.created_at.substring(0, 10) : '-'}
              </td>
              <td data-label="Action">
                <button
                  className="btn btn-sm btn-danger"
                  onClick={() => onDelete(r.id)}
                >
                  Delete
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function auditActionLabel(entry: AuditEntry): string {
  switch (entry.action) {
    case 'edit_note':
      return entry.note ? 'Note edited' : 'Note cleared';
    case 'import_note':
      return 'Note imported';
    case 'bulk_set_state':
      return 'Bulk edit';
    case 'set_state':
      return 'Edit';
    default:
      return stateLabel(entry.action);
  }
}

export function AuditLogTab({ entries }: { entries: AuditEntry[] }) {
  if (entries.length === 0) {
    return (
      <div className="empty-state">
        <h3>No audit entries yet</h3>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="triage-audit-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Fingerprint</th>
            <th>Action</th>
            <th>Transition</th>
            <th>Note</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td
                data-label="Time"
                style={{ fontSize: 'var(--text-xs)', whiteSpace: 'nowrap' }}
              >
                {e.timestamp
                  ? e.timestamp.substring(0, 19).replace('T', ' ')
                  : '-'}
              </td>
              <td
                data-label="Fingerprint"
                style={{ fontSize: 'var(--text-xs)' }}
              >
                <code title={e.fingerprint}>
                  {e.fingerprint.substring(0, 12)}
                </code>
              </td>
              <td data-label="Action">{auditActionLabel(e)}</td>
              <td data-label="Transition">
                {e.previous_state !== e.new_state && (
                  <>
                    <span className={`badge badge-triage-${e.previous_state}`}>
                      {stateLabel(e.previous_state)}
                    </span>
                    <span className="triage-arrow">&rarr;</span>
                  </>
                )}
                <span className={`badge badge-triage-${e.new_state}`}>
                  {stateLabel(e.new_state)}
                </span>
              </td>
              <td data-label="Note" style={{ fontSize: 'var(--text-xs)' }}>
                {e.note || '-'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
