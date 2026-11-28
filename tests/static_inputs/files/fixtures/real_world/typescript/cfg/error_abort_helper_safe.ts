import * as fs from 'fs';
import { Request, Response } from 'express';

// Ends the process; never returns to the caller.
function stopAll(): void {
  console.error('fatal');
  process.exit(1);
}

export function download(req: Request, res: Response) {
  const dest = req.query.dest as string;
  const error = checkDest(dest);
  if (error) {
    stopAll();
  }
  fs.writeFileSync(dest, req.body);
  res.send('ok');
}

function checkDest(d: string): string | null {
  return d.startsWith('/srv/') ? null : 'outside upload root';
}
