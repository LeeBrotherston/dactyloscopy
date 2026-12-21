#!/usr/bin/env python3
"""Build a SQLite database from the harvester's JSONL log.

The harvester server appends one JSON line per harvested request to
harvested/harvested.jsonl. This script flattens the fields worth querying into
a table and keeps the full record as JSON. It rebuilds the database from
scratch on every run, so it is safe to re-run as the log grows.

(A script rather than a jq one-liner because SQLite is I/O that jq can't
express.)
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Column order here must match row() and the SCHEMA below.
COLUMNS = [
    "ts", "run_id", "client", "cver", "mode", "mechanism", "seq", "remote",
    "method", "proto", "path", "user_agent", "parse_error", "ja3", "ja4",
    "sni", "tls_version", "record_version", "grease", "ech", "session_id",
    "ciphersuites", "extensions", "supported_groups", "sig_alg", "alpn",
    "headers", "full",
]

SCHEMA = """\
CREATE TABLE fingerprints (
    id               INTEGER PRIMARY KEY,
    ts               TEXT,
    run_id           TEXT,
    client           TEXT,
    cver             TEXT,
    mode             TEXT,
    mechanism        TEXT,
    seq              INTEGER,
    remote           TEXT,
    method           TEXT,
    proto            TEXT,
    path             TEXT,
    user_agent       TEXT,
    parse_error      TEXT,
    ja3              TEXT,
    ja4              TEXT,
    sni              TEXT,
    tls_version      INTEGER,
    record_version   INTEGER,
    grease           INTEGER,
    ech              INTEGER,
    session_id       INTEGER,
    ciphersuites     TEXT,
    extensions       TEXT,
    supported_groups TEXT,
    sig_alg          TEXT,
    alpn             TEXT,
    headers          TEXT,
    full             TEXT
);
CREATE INDEX idx_fingerprints_client ON fingerprints (client, cver);
CREATE INDEX idx_fingerprints_run ON fingerprints (run_id);
"""


def csv(values) -> str | None:
    if not values:
        return None
    return ",".join(str(v) for v in values)


def row(rec: dict) -> tuple:
    fp = rec.get("fingerprint") or {}
    return (
        rec.get("ts"),
        rec.get("run_id"),
        rec.get("client"),
        rec.get("cver"),
        rec.get("mode"),
        rec.get("mechanism"),
        rec.get("seq"),
        rec.get("remote"),
        rec.get("method"),
        rec.get("proto"),
        rec.get("path"),
        rec.get("user_agent"),
        rec.get("parse_error"),
        fp.get("ja3"),
        fp.get("ja4"),
        fp.get("sni"),
        fp.get("tls_version"),
        fp.get("record_tls_version"),
        bool(fp.get("grease")),
        bool(fp.get("ech")),
        bool(fp.get("session_id")),
        csv(fp.get("ciphersuite")),
        csv(fp.get("extensions")),
        csv(fp.get("supported_groups")),
        csv(fp.get("sig_alg")),
        csv(fp.get("alpn_protocols")),
        json.dumps(rec.get("headers")) if rec.get("headers") else None,
        json.dumps(rec),
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Load harvester JSONL into SQLite.")
    ap.add_argument("logs", nargs="*", help="JSONL harvest logs (default: harvested/*.jsonl)")
    ap.add_argument(
        "--db",
        default=os.path.join(HERE, "harvested", "fingerprints.db"),
        help="SQLite database to write (default: harvested/fingerprints.db)",
    )
    args = ap.parse_args()

    logs = args.logs or sorted(glob.glob(os.path.join(HERE, "harvested", "*.jsonl")))
    if not logs:
        print("no harvest logs found; run the harvester first", file=sys.stderr)
        return 1

    placeholders = ",".join("?" for _ in COLUMNS)
    n = 0
    clients: dict[str, int] = {}
    with sqlite3.connect(args.db) as db:
        db.executescript("DROP TABLE IF EXISTS fingerprints;")
        db.executescript(SCHEMA)
        for path in logs:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    db.execute(
                        f"INSERT INTO fingerprints ({','.join(COLUMNS)}) VALUES ({placeholders})",
                        row(rec),
                    )
                    n += 1
                    key = f"{rec.get('client') or '?'} {rec.get('cver') or '?'}".strip()
                    clients[key] = clients.get(key, 0) + 1

    print(f"loaded {n} record(s) from {len(logs)} log file(s) into {args.db}")
    for key, count in sorted(clients.items()):
        print(f"  {key}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())