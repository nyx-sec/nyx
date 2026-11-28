import express, { Request, Response } from 'express';
import path from 'node:path';
import { rimraf } from 'rimraf';

const app = express();

// rimraf deletes the resolved path recursively.
async function removeItem(root: string, name: string): Promise<void> {
  const target = path.resolve(root, name);
  await rimraf(target);
}

app.post('/items/delete', async (req: Request, res: Response) => {
  await removeItem('/srv/items', req.body.name);
  res.status(204).end();
});
