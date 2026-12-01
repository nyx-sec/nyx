#!/usr/bin/env node
/** Capture the README, documentation and website media against three saved scans. */
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { captureScenes } from './marketing-scenes.mjs';
import { browserTour } from './marketing-tour.mjs';

const script = fileURLToPath(import.meta.url);
const scripts = dirname(script);
const repo = dirname(scripts);
const preview = join(repo, '.github', 'ui-preview');
const modes = process.argv.slice(2);
const supported = ['--all', '--stills', '--gif', '--cli', '--combo'];
if (!modes.length || modes.some(mode => !supported.includes(mode))) {
  console.error('Usage: node scripts/capture-screenshots.mjs [--all | --stills | --gif | --cli | --combo]');
  process.exit(2);
}
const want = mode => modes.includes('--all') || modes.includes(mode);
const binary = resolve(process.env.NYX_BIN || join(repo, 'target', 'release', 'nyx'));
const output = resolve(process.env.OUT_DIR || join(repo, 'assets', 'screenshots'));

async function record() {
  if (!process.env.NYX_CURRENT_SCAN_ID) {
    execFileSync('python3', [join(preview, 'capture.py'), binary, '--run-command',
      process.execPath, script, ...modes], { stdio: 'inherit' });
    return;
  }

  const scratch = mkdtempSync(join(tmpdir(), 'nyx-media-'));
  const exported = join(scratch, 'export');
  const site = process.env.NYXSCAN_DIR;
  try {
    if (want('--stills') || want('--gif') || want('--combo')) {
      const { chromium } = createRequire(join(preview, 'package.json'))('playwright');
      const browser = await chromium.launch();
      try {
        const movie = want('--gif') || want('--combo');
        const page = await browser.newPage({
          viewport: { width: 1200, height: 744 }, deviceScaleFactor: 4 / 3,
          colorScheme: 'light', reducedMotion: movie ? 'no-preference' : 'reduce',
        });
        await captureScenes(page, process.env.NYX_URL, scratch, {
          stills: want('--stills'), tour: movie ? browserTour(page, scratch) : undefined,
        });
      } finally {
        await browser.close();
      }
    }
    if (want('--cli') || want('--combo')) {
      const args = [join(scripts, 'marketing-terminal.py'), '--binary', binary,
        '--project', process.env.SCAN_ROOT, '--out', scratch];
      if (want('--combo')) args.push('--combo');
      if (want('--cli')) args.push('--docs-dir', join(exported, 'docs'));
      execFileSync('python3', args, { stdio: 'inherit' });
    }
    const renderArgs = [join(scripts, 'render-marketing.py'), scratch, exported, ...modes];
    const siteOutput = join(scratch, 'site');
    if (site && site !== 'skip') renderArgs.push('--site-media', siteOutput);
    execFileSync('python3', renderArgs, { stdio: 'inherit' });
    mkdirSync(output, { recursive: true });
    cpSync(exported, output, { recursive: true });
    if (existsSync(siteOutput)) {
      mkdirSync(site, { recursive: true });
      cpSync(siteOutput, site, { recursive: true });
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

await record();
