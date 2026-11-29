import { spawnSync, execSync } from 'child_process';

// The connection name printed by nmcli is chosen by whoever named the network.
export function bringUpFirstConnection(): string {
  const listing = spawnSync('nmcli', ['-t', '-f', 'NAME', 'connection', 'show'], { encoding: 'utf8' });
  const name = listing.stdout.split('\n')[0].trim();
  return execSync(`nmcli connection up ${name}`).toString();
}
