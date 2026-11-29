import * as fs from 'fs';
import { Request, Response } from 'express';

const controller = new AbortController();

// Cancels in-flight fetches; AbortController.abort() returns.
function stopPendingFetches(): void {
  controller.abort();
}

export function download(req: Request, res: Response) {
  const dest = req.query.dest as string;
  const error = checkDest(dest);
  if (error) {
    stopPendingFetches();
  }
  fs.writeFileSync(dest, req.body);
  res.send('ok');
}

function checkDest(d: string): string | null {
  return d.startsWith('/srv/') ? null : 'outside upload root';
}
