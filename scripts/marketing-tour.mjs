import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as hold } from 'node:timers/promises';

// Chromium's screencast omits the system pointer. Paint one from the same
// pointer events that drive the app, including the moment the button goes down.
function installPointer({ x, y }) {
  const cursor = document.createElement('div');
  cursor.id = 'nyx-tour-pointer';
  cursor.ariaHidden = 'true';
  cursor.style.cssText = 'position:fixed;left:0;top:0;z-index:2147483647;pointer-events:none;width:22px;height:26px;';
  cursor.innerHTML = '<svg viewBox="0 0 22 26" width="22" height="26" style="filter:drop-shadow(0 1px 1px #0006)"><path d="M2 1.5 18 14l-7 .5 3.7 7.3-3.5 1.8L7.5 16 2 21Z" fill="#222" stroke="white" stroke-width="1.6" stroke-linejoin="round"/></svg>';
  const pulse = document.createElement('span');
  pulse.style.cssText = 'position:absolute;left:-12px;top:-12px;width:24px;height:24px;border-radius:50%;border:2px solid #14674c;background:#d1f2de77;box-shadow:0 0 0 1px white;opacity:0;';
  cursor.prepend(pulse);
  const move = (x, y) => { cursor.style.transform = `translate(${x - 2}px,${y - 2}px)`; };
  move(x, y);
  document.body.append(cursor);
  document.addEventListener('pointermove', event => move(event.clientX, event.clientY), true);
  document.addEventListener('pointerdown', () => {
    pulse.animate([{ opacity: 1, transform: 'scale(.45)' }, { opacity: 0, transform: 'scale(1.35)' }],
      { duration: 450, easing: 'ease-out' });
  }, true);
}

export function browserTour(page, dir) {
  const frames = [];
  let session;
  let firstStamp, firstArrival, failure;
  let pointer = { x: 206, y: 97 };

  async function start() {
    await page.evaluate(installPointer, pointer);
    await page.mouse.move(pointer.x, pointer.y);
    session = await page.context().newCDPSession(page);
    session.on('Page.screencastFrame', ({ data, metadata, sessionId }) => {
      try {
        // Use compositor time, so static reading pauses don't need redundant PNGs.
        firstStamp ??= metadata.timestamp;
        firstArrival ??= performance.now();
        const at = metadata.timestamp - firstStamp;
        if (!frames.length || at - frames.at(-1).at >= 1 / 30) {
          const file = `tour-${String(frames.length).padStart(5, '0')}.png`;
          writeFileSync(join(dir, file), Buffer.from(data, 'base64'));
          frames.push({ file, at });
        }
      } catch (error) {
        failure ??= error;
      }
      session.send('Page.screencastFrameAck', { sessionId }).catch(error => { failure ??= error; });
    });
    await session.send('Page.startScreencast', {
      format: 'png', maxWidth: 1600, maxHeight: 992, everyNthFrame: 1,
    });
    for (let tries = 0; !frames.length && !failure && tries < 200; tries++) await hold(25);
    if (failure || !frames.length) throw failure ?? new Error('Chromium did not deliver a video frame');
  }

  async function stop() {
    await session.send('Page.stopScreencast');
    if (failure) throw failure;
    const duration = Math.max((performance.now() - firstArrival) / 1000, frames.at(-1).at + .01);
    const manifest = ['ffconcat version 1.0'];
    for (const [i, { file, at }] of frames.entries()) {
      const end = frames[i + 1]?.at ?? duration;
      manifest.push(`file '${file}'`, 'option framerate 1000', `duration ${(end - at).toFixed(6)}`);
    }
    manifest.push(`file '${frames.at(-1).file}'`, 'option framerate 1000');
    writeFileSync(join(dir, 'walkthrough.ffconcat'), manifest.join('\n') + '\n');
    writeFileSync(join(dir, 'walkthrough.json'), JSON.stringify({ duration }));
    await session.detach();
    await page.evaluate(() => document.getElementById('nyx-tour-pointer')?.remove());
    console.log(`Recorded ${frames.length} browser frames over ${duration.toFixed(1)} seconds`);
  }

  async function moveTo(x, y) {
    const { x: fromX, y: fromY } = pointer;
    const distance = Math.hypot(x - fromX, y - fromY);
    const ms = Math.min(630, 170 + distance * .49);
    const started = performance.now();
    let t;
    do {
      t = Math.min(1, (performance.now() - started) / ms);
      const progress = t * t * (3 - 2 * t);
      await page.mouse.move(fromX + (x - fromX) * progress, fromY + (y - fromY) * progress);
      if (t < 1) await hold(20);
    } while (t < 1);
    pointer = { x, y };
  }

  async function scrollTo(locator) {
    await locator.evaluate(async el => {
      el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
      let last = el.getBoundingClientRect().top;
      let stationary = 0;
      const started = performance.now();
      do {
        await new Promise(resolve => requestAnimationFrame(resolve));
        const top = el.getBoundingClientRect().top;
        stationary = Math.abs(top - last) < .25 ? stationary + 1 : 0;
        last = top;
      } while (performance.now() - started < 160 || (stationary < 5 && performance.now() - started < 1500));
    });
  }

  async function click(locator) {
    await locator.waitFor({ state: 'visible' });
    const hit = await locator.evaluate(el => {
      const { x, y, width, height } = el.getBoundingClientRect();
      return el.contains(document.elementFromPoint(x + width / 2, y + height / 2));
    });
    if (!hit) await scrollTo(locator);
    const box = await locator.boundingBox();
    if (!box) throw new Error('Walkthrough click target disappeared');
    await moveTo(box.x + box.width / 2, box.y + box.height / 2);
    await hold(190);
    await locator.click({ delay: 130 });
    await hold(200);
  }

  return { start, stop, click, scrollTo, hold };
}
