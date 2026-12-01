import { Modal } from '../components/ui/Modal';
import { CodeViewer } from '../components/data-display/CodeViewer';
import type { FindingView } from '../api/types';
import {
  highlightsForFile,
  sourcePath,
  type SourceLocation,
} from '../utils/sourceLocation';

interface CodeViewerModalProps {
  onClose: () => void;
  finding: FindingView;
  location: SourceLocation;
}

export function CodeViewerModal({
  onClose,
  finding,
  location,
}: CodeViewerModalProps) {
  const path = sourcePath(location.path, finding.scan_root);
  const sameFile = path === sourcePath(finding.path, finding.scan_root);

  return (
    <Modal open onClose={onClose} className="code-modal-overlay">
      <div
        className="code-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="source-viewer-title"
      >
        <div className="code-modal-header">
          <span className="code-modal-title" id="source-viewer-title">
            Working tree ·{' '}
            <code>
              {path}:{location.line}:{location.col}
            </code>
          </span>
          <button
            type="button"
            className="btn btn-sm code-modal-close"
            autoFocus
            onClick={onClose}
          >
            Close
          </button>
        </div>
        <div className="code-modal-body">
          <CodeViewer
            filePath={path}
            targetId={finding.target_id}
            language={sameFile ? finding.language : undefined}
            highlights={highlightsForFile(finding, path)}
            highlightLine={location.line}
          />
        </div>
      </div>
    </Modal>
  );
}
