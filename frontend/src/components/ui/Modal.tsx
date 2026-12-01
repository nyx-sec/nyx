import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  className?: string;
  children: ReactNode;
}

const focusable = [
  'button',
  'a[href]',
  'input:not([type="hidden"])',
  'select',
  'textarea',
  'summary',
  '[tabindex]',
].join(',');

export function Modal({ open, onClose, className, children }: ModalProps) {
  const overlayRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!open || !overlayRef.current) return;
    const overlay = overlayRef.current;
    const opener = document.activeElement;
    const controls = () =>
      Array.from(overlay.querySelectorAll<HTMLElement>(focusable)).filter(
        (node) =>
          node.tabIndex >= 0 &&
          !node.matches(':disabled') &&
          !node.closest('[hidden], [inert]'),
      );
    const first = () => controls()[0] ?? overlay;
    first().focus();
    const containFocus = (event: FocusEvent) => {
      if (event.target instanceof Node && !overlay.contains(event.target))
        first().focus();
    };
    document.addEventListener('focusin', containFocus);
    const containTab = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return;
      const items = controls();
      const last = items[items.length - 1];
      const edge = event.shiftKey ? items[0] : last;
      if (items.length < 2 || document.activeElement === edge) {
        event.preventDefault();
        (event.shiftKey ? (last ?? overlay) : (items[0] ?? overlay)).focus();
      }
    };
    overlay.addEventListener('keydown', containTab);
    return () => {
      document.removeEventListener('focusin', containFocus);
      overlay.removeEventListener('keydown', containTab);
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [open]);

  if (!open) return null;

  return createPortal(
    <div
      ref={overlayRef}
      tabIndex={-1}
      className={className || 'code-modal-overlay'}
      onKeyDown={(event) => {
        event.stopPropagation();
        if (event.key === 'Escape') {
          event.preventDefault();
          onClose();
        }
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {children}
    </div>,
    document.body,
  );
}
