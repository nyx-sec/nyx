export type * from './types/config';
export type * from './types/debug';
export type * from './types/explorer';
export type * from './types/findings';
export type * from './types/overview';
export type * from './types/scans';
export type * from './types/surface';
export type * from './types/triage';

export interface HealthResponse {
  status: string;
  version: string;
  scan_root: string;
}
