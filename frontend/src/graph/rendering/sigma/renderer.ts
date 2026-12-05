import type Sigma from 'sigma';
import type SigmaWebGL1 from 'sigma-webgl1';
import type { SigmaEdgeAttributes, SigmaNodeAttributes } from '../../types';

export type GraphRenderer =
  | Sigma<SigmaNodeAttributes, SigmaEdgeAttributes>
  | SigmaWebGL1<SigmaNodeAttributes, SigmaEdgeAttributes>;
