import { createContext, useContext, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

export const HeaderSummaryTarget = createContext<HTMLDivElement | null>(null);

export function PageHeaderSummary({ children }: { children: ReactNode }) {
  const target = useContext(HeaderSummaryTarget);
  return target && createPortal(children, target);
}
