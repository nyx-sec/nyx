import { exec } from 'child_process';

export function runTool(): void {
  const tool = process.env.APP_TOOL as string;
  exec(tool);
}
