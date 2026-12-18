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
//   SERVER_URL  base URL of the harvester server (default https://harvester.local:8443)
//   CLIENTS     comma-separated browser list (default chromium,firefox,webkit)
//   MODE        fresh | session (default fresh)
//   SAMPLES     samples per browser in fresh mode (default 3)
//   ROUNDS      rounds in session mode (default 2)
//   RUN_ID      run identifier (default run-<epoch>)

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

const LAUNCHERS = { chromium, firefox, webkit };

// Chromium runs as root inside the container and user namespaces aren't
// available, so its sandbox is disabled; the other browsers don't need it.
function launchOptions(name) {
  return name === 'chromium' ? { chromiumSandbox: false } : {};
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
  const browser = await LAUNCHERS[name].launch(launchOptions(name));
  try {
    const version = browser.version();
    const page = await browser.newPage();
    const url = `${SERVER_URL}/harvest?${harvestQuery(seq, 'navigation', name, version)}`;
    const res = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30_000 });
    if (!res?.ok()) throw new Error(`HTTP ${res?.status()}`);
    console.log(`ok   fresh    ${name} ${version} seq=${seq}`);
  } finally {
    await browser.close();
  }
}

// sessionRound launches one browser and drives several request mechanisms over
// its lifetime, so repeated connections from the same browser are observed.
async function sessionRound(name, round) {
  const browser = await LAUNCHERS[name].launch(launchOptions(name));
  try {
    const version = browser.version();
    const context = await browser.newContext();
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
    await browser.close();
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