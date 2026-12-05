import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';

export function useViewSearchParams() {
  const [params, setParams] = useSearchParams();
  const update = useCallback(
    (changes: Record<string, string | string[] | null>, replace = false) => {
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          for (const [key, value] of Object.entries(changes)) {
            next.delete(key);
            if (Array.isArray(value)) {
              for (const entry of value) next.append(key, entry);
            } else if (value) next.set(key, value);
          }
          return next;
        },
        { replace },
      );
    },
    [setParams],
  );
  return [params, update] as const;
}
