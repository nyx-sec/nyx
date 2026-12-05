import md5 from 'md5';

// MD5 only keys a per-call memo of computed labels.
export function labelAll(inputs: string[]): number {
  const memo = new Map<string, number>();
  for (const input of inputs) {
    const k = md5(input);
    if (!memo.has(k)) {
      memo.set(k, input.length);
    }
  }
  return memo.size;
}

// Math.random() only varies loading-skeleton bar widths.
export function applySkeletonWidths(bars: HTMLElement[]): void {
  for (const bar of bars) {
    bar.style.width = `${50 + Math.floor(Math.random() * 40)}%`;
  }
}
