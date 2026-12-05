import { Link, type LinkProps } from 'react-router-dom';
import { useFindingOrigin } from '../../hooks/useFindingOrigin';

export function FindingLink(props: Omit<LinkProps, 'state'>) {
  const origin = useFindingOrigin();
  return <Link {...props} state={{ findingOrigin: origin.path }} />;
}
