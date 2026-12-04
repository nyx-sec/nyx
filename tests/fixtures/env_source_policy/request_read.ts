import { exec } from 'child_process';

export function runAgent(): void {
  const agent = process.env.HTTP_USER_AGENT as string;
  exec(agent);
}
