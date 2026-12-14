"""SQLite persistence for CloudGuard AI scans, findings, and remediations."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from app.schemas.contracts import (
    Finding,
    ParsedResource,
    RemediationProposal,
    ScanSummary,
    SeverityCounts,
    ValidateRemediationResponse,
)

DEFAULT_DB_PATH = Path("cloudguard.db")


def get_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    return Path(os.environ.get("DATABASE_PATH", str(DEFAULT_DB_PATH)))


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> Path:
    path = get_db_path(db_path)
    with _connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                iac_type TEXT NOT NULL DEFAULT 'cloudformation',
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                raw_template TEXT NOT NULL,
                resources_json TEXT NOT NULL,
                finding_count INTEGER NOT NULL DEFAULT 0,
                severity_counts_json TEXT NOT NULL,
                notices_json TEXT NOT NULL DEFAULT '[]',
                error TEXT
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                data_json TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS remediations (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                finding_ids_json TEXT NOT NULL,
                proposed_template TEXT NOT NULL,
                diff TEXT NOT NULL,
                summary TEXT NOT NULL,
                validation_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );
            """
        )
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "notices_json" not in columns:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN notices_json TEXT NOT NULL DEFAULT '[]'"
            )
    return path


def save_scan(
    scan: ScanSummary,
    raw_template: str,
    db_path: str | Path | None = None,
) -> ScanSummary:
    path = init_db(db_path)
    resources_payload = json.dumps([r.model_dump() for r in scan.resources])
    severity_payload = scan.severity_counts.model_dump_json()
    notices_payload = json.dumps(scan.notices)

    with _connect(path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scans (
                id, filename, iac_type, status, created_at, raw_template,
                resources_json, finding_count, severity_counts_json, notices_json, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan.id,
                scan.filename,
                scan.iac_type,
                scan.status,
                scan.created_at.isoformat(),
                raw_template,
                resources_payload,
                scan.finding_count,
                severity_payload,
                notices_payload,
                scan.error,
            ),
        )
    return scan


def get_scan(scan_id: str, db_path: str | Path | None = None) -> ScanSummary | None:
    path = init_db(db_path)
    with _connect(path) as conn:
        row = conn.execute(
            """
            SELECT id, filename, iac_type, status, created_at, resources_json,
                   finding_count, severity_counts_json, notices_json, error
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()

    if row is None:
        return None

    resources = [ParsedResource.model_validate(item) for item in json.loads(row["resources_json"])]
    severity_counts = SeverityCounts.model_validate_json(row["severity_counts_json"])
    notices = json.loads(row["notices_json"]) if row["notices_json"] else []

    return ScanSummary(
        id=row["id"],
        filename=row["filename"],
        iac_type=row["iac_type"],
        status=row["status"],
        created_at=datetime.fromisoformat(row["created_at"]),
        resource_count=len(resources),
        resources=resources,
        finding_count=row["finding_count"],
        severity_counts=severity_counts,
        notices=notices,
        error=row["error"],
    )


def save_findings(
    scan_id: str,
    findings: list[Finding],
    db_path: str | Path | None = None,
) -> list[Finding]:
    path = init_db(db_path)
    with _connect(path) as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.executemany(
            "INSERT INTO findings (id, scan_id, data_json) VALUES (?, ?, ?)",
            [(f.id, scan_id, f.model_dump_json()) for f in findings],
        )
    return findings


def get_findings(scan_id: str, db_path: str | Path | None = None) -> list[Finding]:
    path = init_db(db_path)
    with _connect(path) as conn:
        rows = conn.execute(
            "SELECT data_json FROM findings WHERE scan_id = ? ORDER BY rowid ASC",
            (scan_id,),
        ).fetchall()
    return [Finding.model_validate_json(row["data_json"]) for row in rows]


def get_raw_template(scan_id: str, db_path: str | Path | None = None) -> str | None:
    path = init_db(db_path)
    with _connect(path) as conn:
        row = conn.execute(
            "SELECT raw_template FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
    return str(row["raw_template"]) if row is not None else None


def save_remediation(
    proposal: RemediationProposal,
    db_path: str | Path | None = None,
) -> RemediationProposal:
    path = init_db(db_path)
    with _connect(path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO remediations (
                id, scan_id, finding_ids_json, proposed_template, diff, summary,
                validation_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            (
                proposal.id,
                proposal.scan_id,
                json.dumps(proposal.finding_ids),
                proposal.proposed_template,
                proposal.diff,
                proposal.summary,
                proposal.created_at.isoformat(),
            ),
        )
    return proposal


def update_remediation_validation(
    remediation_id: str,
    validation: ValidateRemediationResponse,
    db_path: str | Path | None = None,
) -> None:
    path = init_db(db_path)
    with _connect(path) as conn:
        conn.execute(
            "UPDATE remediations SET validation_json = ? WHERE id = ?",
            (validation.model_dump_json(), remediation_id),
        )


def get_latest_remediation(
    scan_id: str,
    db_path: str | Path | None = None,
) -> tuple[RemediationProposal | None, ValidateRemediationResponse | None]:
    path = init_db(db_path)
    with _connect(path) as conn:
        row = conn.execute(
            """
            SELECT id, scan_id, finding_ids_json, proposed_template, diff,
                   summary, validation_json, created_at
            FROM remediations
            WHERE scan_id = ?
            ORDER BY rowid DESC
            LIMIT 1
            """,
            (scan_id,),
        ).fetchone()

    if row is None:
        return None, None

    proposal = RemediationProposal(
        id=row["id"],
        scan_id=row["scan_id"],
        finding_ids=json.loads(row["finding_ids_json"]),
        proposed_template=row["proposed_template"],
        diff=row["diff"],
        summary=row["summary"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )
    validation = (
        ValidateRemediationResponse.model_validate_json(row["validation_json"])
        if row["validation_json"]
        else None
    )
    return proposal, validation
