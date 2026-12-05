import express, { Request, Response } from 'express';
import path from 'node:path';
import { rimraf } from 'rimraf';

const app = express();

async function removeItem(root: string, name: string): Promise<void> {
  const base = path.resolve(root);
  const target = path.resolve(base, path.basename(name));
  if (target === base || path.dirname(target) !== base) return;
  await rimraf(target);
}

app.post('/items/delete', async (req: Request, res: Response) => {
  await removeItem('/srv/items', req.body.name);
  res.status(204).end();
});
