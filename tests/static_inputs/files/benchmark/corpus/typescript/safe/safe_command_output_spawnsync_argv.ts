import { spawnSync } from 'child_process';

// The connection name goes back to nmcli as one argv element, with no shell.
export function bringUpFirstConnection(): string {
  const listing = spawnSync('nmcli', ['-t', '-f', 'NAME', 'connection', 'show'], { encoding: 'utf8' });
  const name = listing.stdout.split('\n')[0].trim();
  return spawnSync('nmcli', ['connection', 'up', '--', name], { encoding: 'utf8' }).stdout;
}
