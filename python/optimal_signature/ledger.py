# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
"""Local SQLite history and single-use verifier challenges."""
from __future__ import annotations
import json, os, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from .keys import ensure_private_dir
from .intent import PURPOSES, sha256_hex


class Ledger:
    def __init__(self, directory):
        self.directory = Path(directory)
        ensure_private_dir(self.directory)
        self.path = self.directory / "history.sqlite3"
        if not self.path.exists():
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        with self.connect() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS records (
                id TEXT PRIMARY KEY, created INTEGER NOT NULL, name TEXT NOT NULL, record TEXT NOT NULL)""")
            c.execute("""CREATE TABLE IF NOT EXISTS challenges (
                challenge TEXT PRIMARY KEY, document_sha256 TEXT NOT NULL, purpose TEXT NOT NULL,
                created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)""")

    @contextmanager
    def connect(self):
        c = sqlite3.connect(str(self.path), timeout=10)
        try:
            with c:
                yield c
        finally:
            c.close()

    def add_record(self, name: str, record: dict) -> None:
        with self.connect() as c:
            c.execute("INSERT INTO records(id, created, name, record) VALUES (?,?,?,?)",
                      (record["nonce"], int(record["timestamp"]), name[:255], json.dumps(record, ensure_ascii=False)))

    def list_records(self, public_key: str, limit: int = 50) -> list:
        with self.connect() as c:
            rows = c.execute("SELECT name, record FROM records ORDER BY rowid DESC").fetchall()
        out = []
        for name, raw in rows:
            r = json.loads(raw)
            if r.get("public_key") == public_key:
                out.append({"name": name, "record": r})
                if len(out) >= limit:
                    break
        return out

    def issue(self, document: bytes, purpose: str = "contract", ttl: int = 600) -> dict:
        if purpose not in PURPOSES:
            raise ValueError("unknown purpose")
        if not isinstance(ttl, int) or ttl < 1 or ttl > 86400:
            raise ValueError("challenge lifetime must be between 1 and 86400 seconds")
        now = int(time.time())
        challenge = secrets.token_urlsafe(24)
        with self.connect() as c:
            c.execute("DELETE FROM challenges WHERE expires < ?", (now - 86400,))
            c.execute("INSERT INTO challenges(challenge,document_sha256,purpose,created,expires) VALUES (?,?,?,?,?)",
                      (challenge, sha256_hex(document), purpose, now, now + ttl))
        return {"challenge": challenge, "expires": now + ttl, "purpose": purpose}

    def consume(self, record: dict) -> None:
        challenge = record.get("challenge", "")
        if not challenge:
            raise ValueError("record contains no verifier challenge")
        now = int(time.time())
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT document_sha256,purpose,expires,used FROM challenges WHERE challenge=?",
                            (challenge,)).fetchone()
            if row is None:
                raise ValueError("challenge was not issued by this verifier")
            digest, purpose, expires, used = row
            if used:
                raise ValueError("challenge has already been used")
            if now > expires:
                raise ValueError("challenge has expired")
            if digest != record["document_sha256"] or purpose != record["purpose"]:
                raise ValueError("challenge belongs to a different document or purpose")
            if int(record["timestamp"]) < 0:
                raise ValueError("invalid timestamp")
            c.execute("UPDATE challenges SET used=1 WHERE challenge=? AND used=0", (challenge,))
