# Fingerprint Harvester

A Docker-based rig for building a TLS client fingerprint database with
[dactyloscopy](..). A TLS-terminating server fingerprints every client that
connects; headless browsers are driven from a second container to connect, and
each connection is recorded with its fingerprint, user-agent, and headers.

The server does the recording. The client containers only generate traffic, so
**any** client that can make an HTTPS request can be harvested by pointing it at
the server — no server changes needed.

## Quickstart

```sh
./gen-certs.sh                 # CA + server certificate (idempotent)
docker compose build
docker compose up -d harvester-server
docker compose run --rm clients  # fresh-mode harvest, all three browsers
python3 load_sqlite.py        # build harvested/fingerprints.db from the JSONL log
```

`harvester-server` appends to `harvested/harvested.jsonl` (a volume mounted
into the container); `load_sqlite.py` then runs on the host and rebuilds
`harvested/fingerprints.db` from that log.

## How it fits together

- **`server/`** — an [interceptls](../interceptls)-wrapped TLS server. Every
  connection's ClientHello is fingerprinted with dactyloscopy and appended to a
  JSONL log along with the request headers and user-agent.
- **`clients/`** — a Playwright driver that launches headless Chromium,
  Firefox, and WebKit and points them at the server.
- **`gen-certs.sh`** — generates a self-signed CA and a server leaf signed by
  it. The CA is baked into the client image's trust stores so the browsers
  connect with **no certificate-error flags**.
- **`load_sqlite.py`** — rebuilds a queryable SQLite database from the JSONL
  log. The JSONL is the source of truth; the DB is a derived view and is
  rebuilt from scratch on every run.

## Endpoints

| Path        | Purpose                                                        |
|-------------|----------------------------------------------------------------|
| `/harvest`  | Records the connecting client's fingerprint + headers + UA.    |
| `/ws`       | WebSocket-upgrade endpoint (RFC 6455), also recorded.          |
| `/healthz`  | Liveness probe used by the client driver to wait for the server. |

## The generic client protocol

Every request to `/harvest` or `/ws` carries the harvest metadata as query
parameters, so the server can attribute each record without any client-specific
code:

| Param       | Meaning                                              |
|-------------|------------------------------------------------------|
| `run`       | Run identifier (groups a batch of samples).          |
| `client`    | Client name, e.g. `chromium`, `firefox`, `curl`.     |
| `cver`      | Client version, e.g. `161.0.8219.4`.                 |
| `mode`      | `fresh` or `session` (see below).                    |
| `mechanism` | How the request was made (see below).                |
| `seq`       | Sample/round index within the run.                   |

This is what makes the rig extensible: a future CLI tool, language runtime, or
attack tool is harvested by sending the same query parameters — the server
records whatever ClientHello arrives.

### Modes

- **`fresh`** — a fresh browser process per sample, so every sample is a full
  TLS handshake with no connection or session reuse.
- **`session`** — one browser per round issuing several requests over its
  lifetime, so repeated connections from the same browser are observed.

### Mechanisms (session mode)

- `navigation` — the baseline page load.
- `fetch` — a JavaScript `fetch()` GET.
- `websocket` — a WebSocket connection to `/ws`.
- `reopen` — a second navigation, to observe connection reuse / resumption.

## Configuration

Environment variables (also settable via `docker compose run -e`):

| Var             | Default                              | Meaning                          |
|-----------------|--------------------------------------|----------------------------------|
| `SERVER_URL`    | `https://harvester.local:8443`       | Base URL of the harvester server. |
| `CLIENTS`       | `chromium,firefox,webkit`             | Comma-separated browser list.    |
| `MODE`          | `fresh`                              | `fresh` or `session`.            |
| `SAMPLES`       | `3`                                  | Samples per browser (fresh mode). |
| `ROUNDS`        | `2`                                  | Rounds per browser (session mode). |
| `RUN_ID`        | `run-<epoch>`                        | Run identifier.                  |
| `PLAYWRIGHT_TAG`| `v1.66.1-noble` (build arg)          | Browser vintage to build.        |

Server-side (set in `docker-compose.yml`): `HARVEST_ADDR`, `HARVEST_OUT`,
`HARVEST_CERT`, `HARVEST_KEY`.

## Version matrix

`PLAYWRIGHT_TAG` selects the browser vintage. Override it to build a different
one and capture how a fingerprint drifts across versions:

```sh
docker compose build --build-arg PLAYWRIGHT_TAG=v1.65.2-noble clients
```

The tag must match the `playwright-core` version in `clients/package.json`,
because the image ships the browsers but not the Playwright package.

## Browser trust quirks (why the Dockerfile does what it does)

Getting all three browsers to trust the CA **without** `ignoreHTTPSErrors`
required per-browser work, because each reads trust from a different place:

- **Chromium** does not read the system CA bundle. It uses the NSS shared
  database, which since Chromium 146 lives at `$HOME/.local/share/pki/nssdb`
  ([microsoft/playwright#28967](https://github.com/microsoft/playwright/issues/28967)).
  The image seeds the CA there with `certutil` at build time.
- **Firefox** keeps trust anchors in its own profile and, on Linux, does not
  pick up the system store ([microsoft/playwright#35815](https://github.com/microsoft/playwright/issues/35815));
  the `enterprise_roots` pref Playwright sets needs a p11-kit module the image
  no longer ships. The driver launches Firefox via `launchPersistentContext`
  with a per-run profile seeded by `certutil`.
- **WebKit** reads the system store via GnuTLS, so `update-ca-certificates`
  alone is enough.

The system bundle is still updated (for `curl`/`openssl` and WebKit), and
`NODE_EXTRA_CA_CERTS` is set so the driver's own `/healthz` probe (Node's
`fetch`) trusts the CA too.

## Honest caveats

- **The browser TLS stack is per-process.** All mechanisms from one browser
  share the same ClientHello, so the fingerprint does not vary by mechanism —
  the value of session mode is in the **headers** and connection-reuse
  behaviour, not fingerprint variation.
- **Go's `crypto/tls` server does not issue TLS session tickets.** Verified
  empirically: three connections from a client with a session cache were all
  full handshakes (`DidResume=false`). So session-ticket resumption is not
  observable against this server; a non-Go server would be needed for that.
- **Single-record ClientHello.** The parser assumes the ClientHello fits in one
  TLS record (true for all browsers here); fragmented hellos are out of scope.
- **Headless user-agents.** Chromium reports `HeadlessChrome` and a Linux UA;
  these are the headless fingerprints, not desktop-browser ones.
- **TCP only.** QUIC/DTLS clients are not harvested by this rig (the server is
  a TCP TLS listener), though dactyloscopy can parse those ClientHellos.

## Querying the database

```sh
sqlite3 harvested/fingerprints.db \
  "SELECT client, cver, mechanism, ja3 FROM fingerprints;"
```

The `full` column holds the complete record as JSON, including fields that do
not get their own column.