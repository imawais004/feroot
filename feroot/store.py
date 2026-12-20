"""SQLite persistence and filesystem layout helpers for feroot."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from feroot.errors import StoreError

_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('root', 'intermediate')),
    parent_ca TEXT REFERENCES cas(name),
    algorithm TEXT NOT NULL,
    oid TEXT NOT NULL,
    nist_level INTEGER NOT NULL,
    subject TEXT NOT NULL,
    serial_hex TEXT NOT NULL UNIQUE,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    pathlen INTEGER NOT NULL,
    cert_path TEXT NOT NULL,
    key_path TEXT NOT NULL,
    chain_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at TEXT,
    revocation_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    issuer_ca TEXT NOT NULL REFERENCES cas(name),
    algorithm TEXT NOT NULL,
    oid TEXT NOT NULL,
    nist_level INTEGER NOT NULL,
    subject TEXT NOT NULL,
    serial_hex TEXT NOT NULL UNIQUE,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    san_json TEXT NOT NULL,
    eku_json TEXT NOT NULL,
    cert_path TEXT NOT NULL,
    key_path TEXT NOT NULL,
    fullchain_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at TEXT,
    revocation_reason TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cas_serial ON cas(serial_hex);
CREATE INDEX IF NOT EXISTS idx_certs_serial ON certificates(serial_hex);
CREATE INDEX IF NOT EXISTS idx_certs_issuer ON certificates(issuer_ca);
"""


def validate_name(name: str) -> str:
    """Validate a CA or certificate name against allowed safe identifier rules."""
    if not isinstance(name, str) or not name or name in (".", "..") or not _NAME_RE.fullmatch(name):
        raise StoreError(
            f"Invalid name {name!r}: must match ^[A-Za-z0-9._-]+$ and not be '.' or '..'"
        )
    return name


def normalize_serial(serial: str) -> str:
    """Normalize a hex serial string to canonical lowercase hex without 0x or leading zeros."""
    if not isinstance(serial, str):
        raise StoreError(f"Invalid serial: {serial!r}")
    cleaned = serial.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    cleaned = cleaned.replace(":", "").strip()
    if not cleaned or not _HEX_RE.fullmatch(cleaned):
        raise StoreError(f"Invalid hexadecimal serial: {serial!r}")
    value = int(cleaned, 16)
    if value <= 0:
        raise StoreError(f"Serial number must be positive: {serial!r}")
    return f"{value:x}"


def set_private_key_permissions(key_path: Path) -> None:
    """Restrict private key permissions where supported by the OS."""
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_to_ca_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "name": row["name"],
        "role": row["role"],
        "parent_ca": row["parent_ca"],
        "algorithm": row["algorithm"],
        "oid": row["oid"],
        "nist_level": row["nist_level"],
        "subject": row["subject"],
        "serial_hex": row["serial_hex"],
        "not_before": row["not_before"],
        "not_after": row["not_after"],
        "pathlen": row["pathlen"],
        "cert_path": row["cert_path"],
        "key_path": row["key_path"],
        "chain_path": row["chain_path"],
        "status": row["status"],
        "revoked_at": row["revoked_at"],
        "revocation_reason": row["revocation_reason"],
        "created_at": row["created_at"],
    }


def _row_to_cert_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "name": row["name"],
        "issuer_ca": row["issuer_ca"],
        "algorithm": row["algorithm"],
        "oid": row["oid"],
        "nist_level": row["nist_level"],
        "subject": row["subject"],
        "serial_hex": row["serial_hex"],
        "not_before": row["not_before"],
        "not_after": row["not_after"],
        "san": json.loads(row["san_json"]),
        "eku": json.loads(row["eku_json"]),
        "cert_path": row["cert_path"],
        "key_path": row["key_path"],
        "fullchain_path": row["fullchain_path"],
        "status": row["status"],
        "revoked_at": row["revoked_at"],
        "revocation_reason": row["revocation_reason"],
        "created_at": row["created_at"],
    }


class PkiStore:
    """SQLite + local PEM/key storage manager under a PKI root directory."""

    def __init__(self, pki_dir: Path | str) -> None:
        self.pki_dir = Path(pki_dir)
        self.db_path = self.pki_dir / "pki.db"
        self.ca_dir = self.pki_dir / "ca"
        self.certs_dir = self.pki_dir / "certs"

    def is_initialized(self) -> bool:
        return self.db_path.is_file()

    def require_initialized(self) -> None:
        if not self.is_initialized():
            raise StoreError(f"PKI store is not initialized at {self.pki_dir}")

    def _connect(self) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            return conn
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to open PKI database {self.db_path}: {exc}") from exc

    def reset_store(self) -> None:
        """Remove existing PKI database and CA/cert directories cleanly."""
        for suffix in ("", "-journal", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                try:
                    p.unlink()
                except OSError as exc:
                    raise StoreError(f"Failed to remove {p}: {exc}") from exc

        for subdir in (self.ca_dir, self.certs_dir):
            if subdir.exists():
                try:
                    shutil.rmtree(subdir)
                except OSError as exc:
                    raise StoreError(f"Failed to remove {subdir}: {exc}") from exc

    def ensure_schema(self) -> None:
        self.pki_dir.mkdir(parents=True, exist_ok=True)
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        self.certs_dir.mkdir(parents=True, exist_ok=True)
        try:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.executescript(_SCHEMA_SQL)
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to initialize SQLite schema: {exc}") from exc

    def name_exists(self, name: str) -> bool:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT 1 FROM cas WHERE name = ? UNION ALL SELECT 1 FROM certificates WHERE name = ? LIMIT 1",
                    (name, name),
                ).fetchone()
                return row is not None
        except sqlite3.Error as exc:
            raise StoreError(f"Database query failed: {exc}") from exc

    def insert_ca(
        self,
        *,
        name: str,
        role: str,
        parent_ca: str | None,
        algorithm: str,
        oid: str,
        nist_level: int,
        subject: str,
        serial_hex: str,
        not_before: str,
        not_after: str,
        pathlen: int,
        cert_path: Path,
        key_path: Path,
        chain_path: Path,
    ) -> dict[str, Any]:
        self.require_initialized()
        created_at = _utc_now_iso()
        try:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO cas (
                            name, role, parent_ca, algorithm, oid, nist_level,
                            subject, serial_hex, not_before, not_after, pathlen,
                            cert_path, key_path, chain_path, status,
                            revoked_at, revocation_reason, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?)
                        """,
                        (
                            name,
                            role,
                            parent_ca,
                            algorithm,
                            oid,
                            nist_level,
                            subject,
                            serial_hex,
                            not_before,
                            not_after,
                            pathlen,
                            str(cert_path),
                            str(key_path),
                            str(chain_path),
                            created_at,
                        ),
                    )
                row = conn.execute("SELECT * FROM cas WHERE name = ?", (name,)).fetchone()
                assert row is not None
                return _row_to_ca_dict(row)
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to store CA {name!r}: {exc}") from exc

    def insert_certificate(
        self,
        *,
        name: str,
        issuer_ca: str,
        algorithm: str,
        oid: str,
        nist_level: int,
        subject: str,
        serial_hex: str,
        not_before: str,
        not_after: str,
        san: list[str],
        eku: list[str],
        cert_path: Path,
        key_path: Path,
        fullchain_path: Path,
    ) -> dict[str, Any]:
        self.require_initialized()
        created_at = _utc_now_iso()
        try:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO certificates (
                            name, issuer_ca, algorithm, oid, nist_level,
                            subject, serial_hex, not_before, not_after,
                            san_json, eku_json, cert_path, key_path, fullchain_path,
                            status, revoked_at, revocation_reason, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?)
                        """,
                        (
                            name,
                            issuer_ca,
                            algorithm,
                            oid,
                            nist_level,
                            subject,
                            serial_hex,
                            not_before,
                            not_after,
                            json.dumps(san),
                            json.dumps(eku),
                            str(cert_path),
                            str(key_path),
                            str(fullchain_path),
                            created_at,
                        ),
                    )
                row = conn.execute("SELECT * FROM certificates WHERE name = ?", (name,)).fetchone()
                assert row is not None
                return _row_to_cert_dict(row)
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to store certificate {name!r}: {exc}") from exc

    def get_ca(self, name: str) -> dict[str, Any] | None:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                row = conn.execute("SELECT * FROM cas WHERE name = ?", (name,)).fetchone()
                return _row_to_ca_dict(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to query CA {name!r}: {exc}") from exc

    def get_certificate(self, name: str) -> dict[str, Any] | None:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                row = conn.execute("SELECT * FROM certificates WHERE name = ?", (name,)).fetchone()
                return _row_to_cert_dict(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to query certificate {name!r}: {exc}") from exc

    def find_by_name(self, name: str) -> tuple[str, dict[str, Any]] | None:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                cert_row = conn.execute("SELECT * FROM certificates WHERE name = ?", (name,)).fetchone()
                if cert_row is not None:
                    return ("certificate", _row_to_cert_dict(cert_row))
                ca_row = conn.execute("SELECT * FROM cas WHERE name = ?", (name,)).fetchone()
                if ca_row is not None:
                    return ("ca", _row_to_ca_dict(ca_row))
                return None
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to find record {name!r}: {exc}") from exc

    def find_by_serial(self, serial_hex: str) -> tuple[str, dict[str, Any]] | None:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                cert_row = conn.execute(
                    "SELECT * FROM certificates WHERE serial_hex = ?", (serial_hex,)
                ).fetchone()
                if cert_row is not None:
                    return ("certificate", _row_to_cert_dict(cert_row))
                ca_row = conn.execute(
                    "SELECT * FROM cas WHERE serial_hex = ?", (serial_hex,)
                ).fetchone()
                if ca_row is not None:
                    return ("ca", _row_to_ca_dict(ca_row))
                return None
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to look up serial {serial_hex!r}: {exc}") from exc

    def list_cas(self) -> list[dict[str, Any]]:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                rows = conn.execute("SELECT * FROM cas ORDER BY id ASC").fetchall()
                return [_row_to_ca_dict(r) for r in rows]
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to list CAs: {exc}") from exc

    def list_certificates(self) -> list[dict[str, Any]]:
        self.require_initialized()
        try:
            with contextlib.closing(self._connect()) as conn:
                rows = conn.execute("SELECT * FROM certificates ORDER BY id ASC").fetchall()
                return [_row_to_cert_dict(r) for r in rows]
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to list certificates: {exc}") from exc

    def revoke(
        self,
        name: str | None = None,
        *,
        serial: str | None = None,
        reason: str = "unspecified",
    ) -> dict[str, Any]:
        self.require_initialized()
        name_clean = name.strip() if isinstance(name, str) and name.strip() else None
        serial_clean = serial.strip() if isinstance(serial, str) and serial.strip() else None

        if name_clean is None and serial_clean is None:
            raise StoreError("Must specify either certificate/CA name or --serial to revoke")

        if not isinstance(reason, str) or not reason.strip():
            raise StoreError("Revocation reason must be a non-empty string")
        reason_clean = reason.strip()

        by_name: tuple[str, dict[str, Any]] | None = None
        by_serial: tuple[str, dict[str, Any]] | None = None

        if name_clean is not None:
            by_name = self.find_by_name(name_clean)
            if by_name is None:
                raise StoreError(f"No CA or certificate found with name {name_clean!r}")

        if serial_clean is not None:
            norm_serial = normalize_serial(serial_clean)
            by_serial = self.find_by_serial(norm_serial)
            if by_serial is None:
                raise StoreError(f"No CA or certificate found with serial {norm_serial!r}")

        if by_name is not None and by_serial is not None:
            if by_name[0] != by_serial[0] or by_name[1]["serial_hex"] != by_serial[1]["serial_hex"]:
                raise StoreError(
                    f"Name {name_clean!r} and serial {serial_clean!r} do not match the same record"
                )

        kind, record = by_name if by_name is not None else by_serial  # type: ignore[misc]
        if record["status"] == "revoked":
            raise StoreError(
                f"{kind.capitalize()} {record['name']!r} (serial {record['serial_hex']}) is already revoked"
            )

        revoked_at = _utc_now_iso()
        table = "cas" if kind == "ca" else "certificates"
        try:
            with contextlib.closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        f"UPDATE {table} SET status = 'revoked', revoked_at = ?, revocation_reason = ? WHERE serial_hex = ?",
                        (revoked_at, reason_clean, record["serial_hex"]),
                    )
        except sqlite3.Error as exc:
            raise StoreError(f"Failed to revoke {record['name']!r}: {exc}") from exc

        return {
            "kind": kind,
            "name": record["name"],
            "serial_hex": record["serial_hex"],
            "status": "revoked",
            "revoked_at": revoked_at,
            "revocation_reason": reason_clean,
        }
