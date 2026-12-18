// Drives headless browsers against the dactyloscopy harvester server and
// records what each connecting client looks like on the wire.
//
// Two modes:
//
//   fresh   (default) a fresh browser process per sample, so every sample is
//           a full TLS handshake with no connection or session reuse.
//   session          one browser per round issuing several requests over its
//           lifetime (navigation, fetch, WebSocket, then a reopening
//           navigation), so repeated connections from the same browser are
//           observed — connection reuse, and session resumption if the server
//           issues session tickets.
//
// The server records fingerprints and headers itself; this driver only
// generates traffic and reports what it saw.
//
// Environment:
//   SERVER_URL   base URL of the harvester server (default https://harvester.local:8443)
//   CLIENTS      comma-separated browser list (default chromium,firefox,webkit)
//   MODE         fresh | session (default fresh)
//   SAMPLES      samples per browser in fresh mode (default 3)
//   ROUNDS       rounds in session mode (default 2)
//   RUN_ID       run identifier (default run-<epoch>)
//   HARVESTER_CA path to the harvester CA (default the one baked into the image)

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { chromium, firefox, webkit } from 'playwright-core';

const SERVER_URL = process.env.SERVER_URL ?? 'https://harvester.local:8443';
const CLIENTS = (process.env.CLIENTS ?? 'chromium,firefox,webkit')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const MODE = process.env.MODE ?? 'fresh';
const SAMPLES = Number.parseInt(process.env.SAMPLES ?? '3', 10);
const ROUNDS = Number.parseInt(process.env.ROUNDS ?? '2', 10);
const RUN_ID = process.env.RUN_ID ?? `run-${Date.now()}`;
const CA_PATH = process.env.HARVESTER_CA ?? '/usr/local/share/ca-certificates/harvester-ca.crt';

const LAUNCHERS = { chromium, firefox, webkit };

// Chromium runs as root inside the container and user namespaces aren't
// available, so its sandbox is disabled; the other browsers don't need it.
function launchOptions(name) {
  return name === 'chromium' ? { chromiumSandbox: false } : {};
}

// Firefox keeps its trust anchors in its own profile NSS database and, on
// Linux, does not pick up the system store (microsoft/playwright#35815): the
// enterprise-roots pref Playwright sets needs a p11-kit module that the image
// no longer ships, and the policies.json workaround broke in Firefox 137.
// The reliable route is a persistent context whose profile we seed ourselves
// with certutil before launch. Chromium reads the NSS shared database
// (~/.local/share/pki/nssdb) instead, which the image seeds at build time.
function ensureFirefoxProfile(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const db = path.join(dir, 'cert9.db');
  if (!fs.existsSync(db)) {
    execFileSync('certutil', ['-N', '-d', `sql:${dir}`, '--empty-password']);
  }
  // certutil -A fails if the nickname already exists; drop it first so the
  // seed is idempotent.
  try {
    execFileSync('certutil', ['-D', '-u', '-d', `sql:${dir}`, '-n', 'harvester-ca'],
      { stdio: 'ignore' });
  } catch {
    // not present yet — fine
  }
  execFileSync('certutil', ['-A', '-d', `sql:${dir}`, '-t', 'C,,', '-n', 'harvester-ca', '-i', CA_PATH]);
}

// Firefox launched via launchPersistentContext doesn't expose browser.version();
// ask the binary directly.
function firefoxVersion() {
  try {
    const base = '/ms-playwright';
    for (const d of fs.readdirSync(base)) {
      if (!d.startsWith('firefox-')) continue;
      const bin = path.join(base, d, 'firefox', 'firefox');
      if (fs.existsSync(bin)) {
        const out = execFileSync(bin, ['--version'], { encoding: 'utf8' }).trim();
        const m = out.match(/(\d+\.\d[\d.]*)/);
        return m ? m[1] : out;
      }
    }
  } catch {
    // fall through
  }
  return 'unknown';
}

// openBrowser launches a browser ready to make requests, returning a context,
// the client version, and a close function. Firefox uses a persistent context
// with a freshly seeded profile; the others use an ordinary launch.
async function openBrowser(name) {
  if (name === 'firefox') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ffprofile-'));
    ensureFirefoxProfile(dir);
    const context = await firefox.launchPersistentContext(dir, {});
    return { context, version: firefoxVersion(), close: () => context.close() };
  }
  const browser = await LAUNCHERS[name].launch(launchOptions(name));
  const context = await browser.newContext();
  return { context, version: browser.version(), close: () => browser.close() };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForServer(timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const res = await fetch(`${SERVER_URL}/healthz`);
      if (res.ok) return;
    } catch {
      // server not up yet
    }
    if (Date.now() > deadline) {
      throw new Error(`server at ${SERVER_URL} never became healthy`);
    }
    await sleep(500);
  }
}

// harvestQuery builds the common query parameters the server records.
function harvestQuery(seq, mechanism, name, version) {
  return new URLSearchParams({
    run: RUN_ID,
    seq: String(seq),
    client: name,
    cver: version,
    mode: MODE,
    mechanism,
  }).toString();
}

// freshSample launches a fresh browser and makes one navigation request.
async function freshSample(name, seq) {
  const { context, version, close } = await openBrowser(name);
  try {
    const page = await context.newPage();
    const url = `${SERVER_URL}/harvest?${harvestQuery(seq, 'navigation', name, version)}`;
    const res = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30_000 });
    if (!res?.ok()) throw new Error(`HTTP ${res?.status()}`);
    console.log(`ok   fresh    ${name} ${version} seq=${seq}`);
  } finally {
    await close();
  }
}

// sessionRound launches one browser and drives several request mechanisms over
// its lifetime, so repeated connections from the same browser are observed.
async function sessionRound(name, round) {
  const { context, version, close } = await openBrowser(name);
  try {
    const page = await context.newPage();

    // 1. navigation: the baseline request.
    const navUrl = `${SERVER_URL}/harvest?${harvestQuery(round, 'navigation', name, version)}`;
    const res = await page.goto(navUrl, { waitUntil: 'domcontentloaded', timeout: 30_000 });
    if (!res?.ok()) throw new Error(`navigation: HTTP ${res?.status()}`);

    // 2. fetch: a JavaScript GET (likely over the same connection).
    const fetchUrl = `${SERVER_URL}/harvest?${harvestQuery(round, 'fetch', name, version)}`;
    const fetchStatus = await page.evaluate(async (u) => {
      const r = await fetch(u);
      return r.status;
    }, fetchUrl);
    if (fetchStatus !== 200) throw new Error(`fetch: HTTP ${fetchStatus}`);

    // 3. WebSocket: a separate connection attempt, logged by the server.
    const wsUrl = `${SERVER_URL.replace(/^http/, 'ws')}/ws?${harvestQuery(round, 'websocket', name, version)}`;
    const wsResult = await page.evaluate((u) => new Promise((resolve) => {
      try {
        const ws = new WebSocket(u);
        ws.onopen = () => { ws.close(); resolve('open'); };
        ws.onerror = () => resolve('error');
        ws.onclose = () => resolve('closed');
        setTimeout(() => resolve('timeout'), 5_000);
      } catch (e) {
        resolve(`threw: ${e}`);
      }
    }), wsUrl);

    // 4. reopen navigation: observe connection reuse / session resumption.
    const reopenUrl = `${SERVER_URL}/harvest?${harvestQuery(round, 'reopen', name, version)}`;
    const res2 = await page.goto(reopenUrl, { waitUntil: 'domcontentloaded', timeout: 30_000 });
    if (!res2?.ok()) throw new Error(`reopen: HTTP ${res2?.status()}`);

    console.log(`ok   session  ${name} ${version} round=${round} ws=${wsResult}`);
  } finally {
    await close();
  }
}

async function main() {
  if (MODE !== 'fresh' && MODE !== 'session') {
    console.error(`unknown MODE ${MODE} (want fresh or session)`);
    process.exit(2);
  }
  for (const name of CLIENTS) {
    if (!LAUNCHERS[name]) {
      console.error(`unknown client ${name}; known: ${Object.keys(LAUNCHERS).join(', ')}`);
      process.exit(2);
    }
  }

  await waitForServer();
  console.log(`harvesting: mode=${MODE} clients=${CLIENTS.join(',')} run=${RUN_ID}`);

  let total = 0;
  let failures = 0;

  if (MODE === 'session') {
    for (let round = 1; round <= ROUNDS; round++) {
      for (const name of CLIENTS) {
        total++;
        try {
          await sessionRound(name, round);
        } catch (err) {
          failures++;
          console.error(`FAIL session  ${name} round=${round}: ${err.message}`);
        }
      }
    }
  } else {
    for (let seq = 1; seq <= SAMPLES; seq++) {
      for (const name of CLIENTS) {
        total++;
        try {
          await freshSample(name, seq);
        } catch (err) {
          failures++;
          console.error(`FAIL fresh    ${name} seq=${seq}: ${err.message}`);
        }
      }
    }
  }

  console.log(`done: ${total} units, ${failures} failures`);
  if (failures > 0) process.exitCode = 1;
}

main();