import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, resolve } from 'node:path';

const DIST_DIR = resolve('app/dist');
const SCREENSHOT_DIR = resolve('docs/screenshots');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
  '.png': 'image/png',
};

function findChrome() {
  const candidates = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ];
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  throw new Error('No Chrome/Chromium/Edge binary found for E2E verification');
}

function startStaticServer() {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
      const fullPath = resolve(DIST_DIR, rel);
      if (!fullPath.startsWith(DIST_DIR) || !existsSync(fullPath)) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const ext = extname(fullPath);
      res.writeHead(200, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(readFileSync(fullPath));
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({ server, port: addr.port });
    });
  });
}

async function waitForDevTools(port, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await r.json();
      const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('Timed out waiting for Chrome DevTools target');
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        const handlers = this.listeners.get(msg.method) || [];
        for (const fn of handlers) fn(msg.params);
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Eval failed: ${res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/**
 * Hand-rolled PNG IHDR width/height parser (zero deps) + byte-length guard.
 * Converts 1x1 stub or blank screenshots from silent failures into CI errors.
 */
function parsePngIhdrDimensions(buf, label) {
  if (buf.byteLength < 24 || !buf.subarray(0, 8).equals(PNG_MAGIC)) {
    throw new Error(`Screenshot "${label}" is not a valid PNG (bytes=${buf.byteLength})`);
  }
  const chunkType = buf.subarray(12, 16).toString('ascii');
  if (chunkType !== 'IHDR') {
    throw new Error(`Screenshot "${label}" missing leading IHDR chunk (found "${chunkType}")`);
  }
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function saveAndValidateScreenshot(label, filePath, base64Data, { minWidth, minHeight, minBytes = 20_000 }) {
  const buf = Buffer.from(base64Data, 'base64');
  const { width, height } = parsePngIhdrDimensions(buf, label);
  if (buf.byteLength <= minBytes) {
    throw new Error(
      `Screenshot "${label}" failed byte-size gate: ${buf.byteLength} bytes (must be > ${minBytes})`,
    );
  }
  if (width < minWidth || height < minHeight) {
    throw new Error(
      `Screenshot "${label}" failed dimension gate: ${width}x${height} (must be >= ${minWidth}x${minHeight})`,
    );
  }
  writeFileSync(filePath, buf);
  return { label, bytes: buf.byteLength, width, height };
}

async function run() {
  if (!existsSync(join(DIST_DIR, 'index.html'))) {
    throw new Error('app/dist/index.html missing; run npm run build first');
  }

  const { server, port } = await startStaticServer();
  const cdpPort = 19222 + Math.floor(Math.random() * 500);
  const profileDir = mkdtempSync(join(tmpdir(), 'bleach-e2e-'));
  const chromePath = findChrome();

  const chromeArgs = [
    '--headless=new',
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-gpu',
    '--window-size=1280,840',
    'about:blank',
  ];
  if (process.platform === 'linux') {
    chromeArgs.unshift('--no-sandbox', '--disable-dev-shm-usage');
  }
  const chrome = spawn(chromePath, chromeArgs, { stdio: 'ignore' });

  try {
    const wsUrl = await waitForDevTools(cdpPort);
    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      ws.addEventListener('open', res, { once: true });
      ws.addEventListener('error', rej, { once: true });
    });
    const cdp = new CdpClient(ws);

    const requests = [];
    const failedRequests = [];
    const consoleErrors = [];
    const exceptions = [];
    const cspLogErrors = [];

    cdp.on('Network.requestWillBeSent', (p) => {
      requests.push({ url: p.request.url, type: p.type });
    });
    cdp.on('Network.loadingFailed', (p) => {
      failedRequests.push(p);
    });
    cdp.on('Runtime.consoleAPICalled', (p) => {
      if (p.type === 'error') {
        consoleErrors.push(p.args.map((a) => a.value || a.description).join(' '));
      }
    });
    cdp.on('Runtime.exceptionThrown', (p) => {
      exceptions.push(p.exceptionDetails?.text || 'exception');
    });
    cdp.on('Log.entryAdded', (p) => {
      if (p.entry?.level === 'error') {
        cspLogErrors.push(p.entry.text);
      }
    });

    await cdp.send('Page.enable');
    await cdp.send('Network.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Log.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1280,
      height: 840,
      deviceScaleFactor: 1,
      mobile: false,
    });

    const origin = `http://127.0.0.1:${port}`;
    await cdp.send('Page.navigate', { url: `${origin}/` });
    await sleep(1400);

    // Wait for fonts
    const fontCheck = await cdp.eval(`(async () => {
      await document.fonts.ready;
      return Array.from(document.fonts).map(f => ({ family: f.family, weight: f.weight, status: f.status }));
    })()`);

    const inlineStyleCount = await cdp.eval(`document.querySelectorAll('[style]').length`);
    if (inlineStyleCount !== 0) {
      throw new Error(`Expected 0 inline style= attributes, found ${inlineStyleCount}`);
    }

    // Verify zero fetch/XHR requests occurred and zero external origins contacted
    const externalReqs = requests.filter(
      (r) => !r.url.startsWith(origin) && !r.url.startsWith('blob:') && !r.url.startsWith('data:'),
    );
    const fetchReqs = requests.filter((r) => r.type === 'Fetch' || r.type === 'XHR');
    if (externalReqs.length > 0) {
      throw new Error(`External requests detected: ${JSON.stringify(externalReqs)}`);
    }
    if (fetchReqs.length > 0) {
      throw new Error(`Fetch/XHR requests detected under connect-src 'none': ${JSON.stringify(fetchReqs)}`);
    }
    if (failedRequests.length > 0 || consoleErrors.length > 0 || exceptions.length > 0 || cspLogErrors.length > 0) {
      throw new Error(
        `Runtime errors on load: failed=${JSON.stringify(failedRequests)} console=${JSON.stringify(consoleErrors)} exc=${JSON.stringify(exceptions)} log=${JSON.stringify(cspLogErrors)}`,
      );
    }

    const screenshotMeta = [];

    // Capture Landing Desktop screenshot
    const landingShot = await cdp.send('Page.captureScreenshot', { format: 'png' });
    screenshotMeta.push(
      saveAndValidateScreenshot(
        'bleach-landing',
        join(SCREENSHOT_DIR, 'bleach-landing.png'),
        landingShot.data,
        { minWidth: 801, minHeight: 601 },
      ),
    );

    // 1. Click Photo sample link
    await cdp.eval(`(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.trim() === 'Photo');
      if (!btn) throw new Error('Photo sample link missing');
      btn.click();
    })()`);
    await sleep(400);

    const photoText = await cdp.eval(`document.body.innerText`);
    if (!photoText.includes('EXIF GPS Coordinates') || !photoText.includes('SN-9482710-X') || !photoText.includes('C2PA') || !photoText.includes('BLEACH-TRAILING-CANARY')) {
      throw new Error('Sample Photo UV findings missing expected GPS/Serial/C2PA/Trailing artifacts');
    }

    // Toggle Dev View ON and scrub photo
    await cdp.eval(`(() => {
      const devBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Dev View'));
      devBtn.click();
    })()`);
    await sleep(250);

    await cdp.eval(`(() => {
      const scrubBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Download Clean Copy'));
      scrubBtn.click();
    })()`);
    await sleep(400);

    const scrubbedPhotoText = await cdp.eval(`document.body.innerText`);
    if (!scrubbedPhotoText.includes('Clean copy verified') || !scrubbedPhotoText.includes('0 surviving')) {
      throw new Error('Clean photo verification status missing 0 surviving confirmation');
    }
    if (!scrubbedPhotoText.includes('LSB Bit-Plane Analysis') || !scrubbedPhotoText.includes('Post-Scrub Byte Entropy Delta') || !scrubbedPhotoText.includes('Authoring Kinematics & Provenance')) {
      throw new Error('Dev View missing LSB bit-plane, Authoring Kinematics, or Post-Scrub Byte Entropy Delta section');
    }
    if (!scrubbedPhotoText.includes('Receipt (.json)')) {
      throw new Error('Scrub Receipt (.json) button missing after clean export');
    }

    const desktopOverflowPhoto = await cdp.eval(`document.documentElement.scrollWidth > window.innerWidth`);
    if (desktopOverflowPhoto) {
      throw new Error('Horizontal overflow detected on desktop Photo + Dev View');
    }

    const photoShot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
    screenshotMeta.push(
      saveAndValidateScreenshot(
        'bleach-photo-dev',
        join(SCREENSHOT_DIR, 'bleach-photo-dev.png'),
        photoShot.data,
        { minWidth: 801, minHeight: 601 },
      ),
    );

    // 2. Return to clean landing via New, close Dev View, click Text sample
    await cdp.eval(`(() => {
      const devBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Dev View'));
      devBtn.click();
      const newBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('New'));
      newBtn.click();
    })()`);
    await sleep(200);
    await cdp.eval(`(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.trim() === 'Text');
      if (!btn) throw new Error('Text sample link missing');
      btn.click();
    })()`);
    await sleep(300);

    const textView = await cdp.eval(`document.body.innerText`);
    if (!textView.includes('LEAK-ID:ENG-4092') || !textView.includes('CANARY#77') || !textView.includes('0 traps')) {
      throw new Error('Sample Text failed to decode LEAK-ID:ENG-4092 / CANARY#77 or show clean output');
    }
    const textShot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
    screenshotMeta.push(
      saveAndValidateScreenshot(
        'bleach-text-xray',
        join(SCREENSHOT_DIR, 'bleach-text-xray.png'),
        textShot.data,
        { minWidth: 801, minHeight: 601 },
      ),
    );

    // 3. Test PDF + DOCX + Audio roundtrips in live browser
    for (const label of ['PDF', 'DOCX', 'Audio']) {
      await cdp.eval(`(() => {
        const newBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('New'));
        newBtn.click();
      })()`);
      await sleep(150);
      await cdp.eval(`(() => {
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.trim() === '${label}');
        if (!btn) throw new Error('${label} sample link missing');
        btn.click();
      })()`);
      await sleep(300);
      await cdp.eval(`(() => {
        const scrubBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('Download Clean Copy'));
        scrubBtn.click();
      })()`);
      await sleep(300);
      const bodyTxt = await cdp.eval(`document.body.innerText`);
      if (!bodyTxt.includes('Clean copy verified') || !bodyTxt.includes('0 surviving')) {
        throw new Error(`${label} failed live scrub verification`);
      }
    }

    // 4. Mobile viewport check (390x844) on Photo
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });
    await cdp.eval(`(() => {
      const newBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('New'));
      newBtn.click();
    })()`);
    await sleep(150);
    await cdp.eval(`(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.trim() === 'Photo');
      btn.click();
    })()`);
    await sleep(350);

    const mobileOverflow = await cdp.eval(`document.documentElement.scrollWidth > window.innerWidth`);
    if (mobileOverflow) {
      throw new Error('Horizontal overflow detected on mobile 390x844 viewport');
    }
    const mobileShot = await cdp.send('Page.captureScreenshot', { format: 'png' });
    screenshotMeta.push(
      saveAndValidateScreenshot(
        'bleach-mobile',
        join(SCREENSHOT_DIR, 'bleach-mobile.png'),
        mobileShot.data,
        { minWidth: 780, minHeight: 1200 },
      ),
    );

    // 5. Adversarial test A: Fake-extension HTML/SVG polyglot renamed `.jpg` MUST fail magic-byte sniff & create 0 previews
    await cdp.eval(`(() => {
      const newBtn = Array.from(document.querySelectorAll('button')).find(b => b.textContent.includes('New'));
      if (newBtn) newBtn.click();
    })()`);
    await sleep(150);
    await cdp.eval(`(() => {
      const input = document.querySelector('input[type="file"]');
      const dt = new DataTransfer();
      const poly = new File(['<html><script>window.__xss=1</script></html>'], 'evil.jpg', { type: 'image/jpeg' });
      dt.items.add(poly);
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await sleep(300);
    const polyCheck = await cdp.eval(`({
      text: document.body.innerText,
      imgs: document.querySelectorAll('img').length,
      xss: window.__xss ?? null
    })`);
    if (!polyCheck.text.toLowerCase().includes('unsupported') || polyCheck.imgs !== 0 || polyCheck.xss !== null) {
      throw new Error(`Polyglot check failed: ${JSON.stringify(polyCheck)}`);
    }

    // 5b. Adversarial test A2: Unsupported HEIC file MUST refuse loudly naming HEIC
    await cdp.eval(`(() => {
      const input = document.querySelector('input[type="file"]');
      const dt = new DataTransfer();
      const heicBytes = new Uint8Array([0, 0, 0, 0x18, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63, 0, 0, 0, 0]);
      dt.items.add(new File([heicBytes], 'iphone-photo.heic', { type: 'image/heic' }));
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await sleep(300);
    const heicText = await cdp.eval(`document.body.innerText`);
    if (!heicText.includes('HEIC') || !heicText.includes('nothing was sanitized')) {
      throw new Error(`HEIC loud refusal failed: ${heicText.slice(0, 300)}`);
    }

    // 6. Adversarial test B: XSS payload + BiDi/ZWC pasted as text MUST render safely without executing
    await cdp.eval(`(() => {
      const ta = document.querySelector('#bleach-quick-paste');
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
      setter.call(ta, '<img src=x onerror="window.__xss=2">\\u200B\\u202E');
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await sleep(300);
    const xssCheck = await cdp.eval(`({
      text: document.body.innerText,
      xss: window.__xss ?? null
    })`);
    if (!xssCheck.text.includes('2 hidden traps found') || xssCheck.xss !== null) {
      throw new Error(`XSS text check failed: ${JSON.stringify(xssCheck)}`);
    }

    // 7. Storage persistence check (zero localStorage / sessionStorage / IndexedDB)
    const storageCheck = await cdp.eval(`(async () => {
      const dbs = indexedDB.databases ? await indexedDB.databases() : [];
      return { ls: localStorage.length, ss: sessionStorage.length, idb: dbs.length };
    })()`);
    if (storageCheck.ls !== 0 || storageCheck.ss !== 0 || storageCheck.idb !== 0) {
      throw new Error(`Unexpected browser storage persistence: ${JSON.stringify(storageCheck)}`);
    }

    // 8. Active CSP connect-src 'none' proof: attempting fetch('/') inside page MUST reject!
    const cspBlocksFetch = await cdp.eval(`(async () => {
      try {
        await fetch('/');
        return false;
      } catch {
        return true;
      }
    })()`);
    if (!cspBlocksFetch) {
      throw new Error("Expected CSP connect-src 'none' to block fetch('/'), but fetch succeeded!");
    }

    ws.close();
    console.log(
      JSON.stringify(
        {
          ok: true,
          fontsLoaded: fontCheck.filter((f) => f.status === 'loaded').length,
          inlineStyleCount,
          externalRequests: externalReqs.length,
          fetchXhrRequests: fetchReqs.length,
          consoleErrors: consoleErrors.length,
          cspBlocksFetch,
          storageCheck,
          desktopOverflowPhoto,
          mobileOverflow,
          screenshots: screenshotMeta,
        },
        null,
        2,
      ),
    );
  } finally {
    chrome.kill('SIGKILL');
    server.close();
    try {
      rmSync(profileDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup race on Windows
    }
  }
}

run().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});
