import { FindingLink } from '../ui/FindingLink';
import { findingPath, useFindingHistory } from '../../api/queries/findings';
import type { FindingHistoryCell, FindingView } from '../../api/types';
import './FindingHistory.css';

const dayFormat = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
});

function cellLabel(cell: FindingHistoryCell) {
  if (cell.status === 'unavailable') return 'Unavailable';
  if (cell.status === 'absent') return 'Absent';
  return cell.match_count && cell.match_count > 1
    ? `${cell.match_count} matches`
    : 'Seen';
}

function scanCaption(
  date: Date | null,
  viewedDay: string | undefined,
  distance: number,
  scanId: string,
) {
  if (distance === 0) return 'This scan';
  if (!date) return scanId.slice(0, 8);
  if (date.toDateString() === viewedDay) {
    return distance === 1 ? 'Previous' : `${distance} scans ago`;
  }
  return dayFormat.format(date);
}

export function FindingHistory({
  finding,
}: {
  finding: Pick<FindingView, 'index' | 'target_id' | 'scan_id'>;
}) {
  const { data, isError } = useFindingHistory(finding.index, finding);
  const viewedTime = data?.[data.length - 1]?.started_at;
  const viewedDay = viewedTime
    ? new Date(viewedTime).toDateString()
    : undefined;
  return (
    <section className="finding-history" aria-label="Seen in recent scans">
      <h3>Seen in recent scans</h3>
      {data?.length ? (
        <ol>
          {data.map((cell, i) => {
            const viewed = cell.scan_id === finding.scan_id;
            const date = cell.started_at ? new Date(cell.started_at) : null;
            const validDate = date && Number.isFinite(date.getTime());
            const label = cellLabel(cell);
            const caption = scanCaption(
              validDate ? date : null,
              viewedDay,
              data.length - 1 - i,
              cell.scan_id,
            );
            const detail = [
              caption,
              cell.scan_id,
              validDate && date.toLocaleString(),
              label,
            ]
              .filter(Boolean)
              .join(' · ');
            const contents = (
              <>
                <span className="finding-history-status">{label}</span>
                <span className="finding-history-date">{caption}</span>
              </>
            );
            return (
              <li
                key={cell.scan_id}
                data-status={cell.status}
                aria-label={detail}
              >
                {cell.status === 'seen' &&
                cell.finding_index != null &&
                !viewed ? (
                  <FindingLink
                    to={findingPath(cell.finding_index, {
                      target_id: finding.target_id,
                      scan_id: cell.scan_id,
                    })}
                    aria-label={`Open finding · ${detail}`}
                    title={detail}
                  >
                    {contents}
                  </FindingLink>
                ) : (
                  <span
                    aria-current={viewed ? 'step' : undefined}
                    title={detail}
                  >
                    {contents}
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      ) : (
        <span className="finding-history-message">
          {isError || data ? 'Scan history unavailable' : 'Loading…'}
        </span>
      )}
    </section>
  );
}
