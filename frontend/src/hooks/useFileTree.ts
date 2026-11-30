import { useState, useEffect, useCallback } from 'react';
import { useQueries, useQuery } from '@tanstack/react-query';
import { explorerTreeQuery } from '../api/queries/explorer';
import type { TreeEntry } from '../api/types';

export interface UseFileTreeReturn {
  rootEntries: TreeEntry[] | undefined;
  isLoading: boolean;
  expandedPaths: Set<string>;
  loadedChildren: Map<string, TreeEntry[]>;
  selectedPath: string | null;
  handleToggleExpand: (path: string) => void;
  handleSelectFile: (path: string) => void;
  setSelectedPath: (path: string | null) => void;
}

export function useFileTree(
  initialPath?: string | null,
  onSelectFile?: (path: string) => void,
): UseFileTreeReturn {
  const [selectedPath, setSelectedPath] = useState<string | null>(
    initialPath ?? null,
  );
  // Retain visited folders for Hotspots, which includes files from collapsed
  // branches. Each folder observes its tree query so updated badges reach it.
  const [folders, setFolders] = useState(new Map<string, boolean>());
  const paths = Array.from(folders.keys());
  const { data: rootEntries, isLoading } = useQuery(explorerTreeQuery());
  const childQueries = useQueries({ queries: paths.map(explorerTreeQuery) });
  const expandedPaths = new Set<string>();
  const loadedChildren = new Map<string, TreeEntry[]>();
  paths.forEach((path, index) => {
    if (folders.get(path)) expandedPaths.add(path);
    const entries = childQueries[index].data;
    if (entries) loadedChildren.set(path, entries);
  });

  // Sync external path changes (e.g. back/forward navigation).
  useEffect(() => {
    const normalized = initialPath ?? null;
    setSelectedPath((prev) => (prev !== normalized ? normalized : prev));
  }, [initialPath]);

  // Auto-expand ancestor directories for deep-linked files so the selected
  // file is visible in the tree once its parent directories load.
  useEffect(() => {
    if (!initialPath) {
      return;
    }

    const ancestors = getAncestorPaths(initialPath);
    if (ancestors.length === 0) {
      return;
    }

    setFolders((prev) => {
      if (ancestors.every((path) => prev.get(path))) return prev;
      const next = new Map(prev);
      for (const ancestor of ancestors) {
        next.set(ancestor, true);
      }
      return next;
    });
  }, [initialPath]);

  const handleToggleExpand = useCallback((path: string) => {
    setFolders((prev) => new Map(prev).set(path, !prev.get(path)));
  }, []);

  const handleSelectFile = useCallback(
    (path: string) => {
      setSelectedPath(path);
      onSelectFile?.(path);
    },
    [onSelectFile],
  );

  return {
    rootEntries,
    isLoading,
    expandedPaths,
    loadedChildren,
    selectedPath,
    handleToggleExpand,
    handleSelectFile,
    setSelectedPath,
  };
}

function getAncestorPaths(path: string): string[] {
  const parts = path.split('/').filter(Boolean);
  const ancestors: string[] = [];

  for (let i = 1; i < parts.length; i += 1) {
    ancestors.push(parts.slice(0, i).join('/'));
  }

  return ancestors;
}
