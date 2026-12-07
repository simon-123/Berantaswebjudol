from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.auth import get_initial_team_accounts, hash_password, verify_password
from app.config import DB_PATH

VALID_CLAIM_STATUSES = (
    "unclaimed",
    "pending_review",
    "valid",
    "duplicate",
    "rejected",
    "ignored",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScannerStore:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    canonical_url TEXT UNIQUE,
                    raw_input TEXT NOT NULL,
                    submit_url TEXT,
                    host TEXT,
                    source TEXT NOT NULL DEFAULT 'seed',
                    is_valid_rule INTEGER NOT NULL DEFAULT 0,
                    rule_reasons_json TEXT NOT NULL DEFAULT '[]',
                    status_code INTEGER,
                    final_url TEXT,
                    elapsed_ms INTEGER NOT NULL DEFAULT 0,
                    score INTEGER NOT NULL DEFAULT 0,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    title TEXT NOT NULL DEFAULT '',
                    meta_description TEXT NOT NULL DEFAULT '',
                    matched_signals_json TEXT NOT NULL DEFAULT '[]',
                    redirect_chain_json TEXT NOT NULL DEFAULT '[]',
                    cloaking_detected INTEGER NOT NULL DEFAULT 0,
                    is_public_compromise INTEGER NOT NULL DEFAULT 0,
                    discovered_links_json TEXT NOT NULL DEFAULT '[]',
                    evidence_snippet TEXT NOT NULL DEFAULT '',
                    claim_status TEXT NOT NULL DEFAULT 'unclaimed',
                    team_notes TEXT NOT NULL DEFAULT '',
                    reported_by TEXT NOT NULL DEFAULT '',
                    claimed_by TEXT NOT NULL DEFAULT '',
                    claimed_at TEXT,
                    is_manual INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            # Safe migration for pre-existing databases
            existing_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(findings)").fetchall()
            }
            migrations = {
                "reported_by": "TEXT NOT NULL DEFAULT ''",
                "claimed_by": "TEXT NOT NULL DEFAULT ''",
                "claimed_at": "TEXT",
                "is_manual": "INTEGER NOT NULL DEFAULT 0",
            }
            for col_name, col_def in migrations.items():
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_claim ON findings(claim_status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_score ON findings(score DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_reported_by ON findings(reported_by)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    completed INTEGER NOT NULL DEFAULT 0,
                    total INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL DEFAULT '',
                    error TEXT,
                    recent_items_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    blocked_until REAL NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    path TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dossiers (
                    finding_id INTEGER PRIMARY KEY,
                    submission_id TEXT NOT NULL DEFAULT '',
                    team_name TEXT NOT NULL DEFAULT 'Tim Simon',
                    contact_email TEXT NOT NULL DEFAULT 'ketua@example.com',
                    category_claim TEXT NOT NULL DEFAULT 'judol',
                    extra_domains_json TEXT NOT NULL DEFAULT '[]',
                    abuse_tickets_json TEXT NOT NULL DEFAULT '[]',
                    closing_notes TEXT NOT NULL DEFAULT '',
                    forensics_json TEXT NOT NULL DEFAULT '{}',
                    cluster_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            # Seed initial team accounts if users table is empty
            cnt = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
            if cnt == 0:
                now = _utc_now()
                for username, display_name, role, raw_pw in get_initial_team_accounts():
                    conn.execute(
                        """
                        INSERT INTO users (username, display_name, role, password_hash, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (username, display_name, role, hash_password(raw_pw), now, now),
                    )

    # ---- User / Auth operations ----
    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        uname = (username or "").strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (uname,)
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return {
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
        }

    def get_user(self, username: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, display_name, role, created_at, updated_at FROM users WHERE username = ?",
                (username.strip().lower(),),
            ).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT username, display_name, role, created_at, updated_at FROM users ORDER BY CASE role WHEN 'leader' THEN 0 ELSE 1 END, id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def update_password(self, username: str, new_password: str) -> bool:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE username = ?",
                (hash_password(new_password), now, username.strip().lower()),
            )
            return cur.rowcount > 0

    # ---- Scan job persistence ----
    def create_job(self, job_id: str, total: int, created_by: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_jobs (job_id, status, completed, total, created_by, error, recent_items_json, created_at, updated_at)
                VALUES (?, 'running', 0, ?, ?, NULL, '[]', ?, ?)
                """,
                (job_id, total, created_by, now, now),
            )

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        completed: int | None = None,
        total: int | None = None,
        error: str | None = None,
        recent_items: list[dict[str, Any]] | None = None,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if not row:
                return
            conn.execute(
                """
                UPDATE scan_jobs SET
                    status = ?,
                    completed = ?,
                    total = ?,
                    error = ?,
                    recent_items_json = ?,
                    updated_at = ?
                WHERE job_id = ?
                """,
                (
                    status if status is not None else row["status"],
                    completed if completed is not None else row["completed"],
                    total if total is not None else row["total"],
                    error if error is not None else row["error"],
                    json.dumps(recent_items[-25:])
                    if recent_items is not None
                    else row["recent_items_json"],
                    now,
                    job_id,
                ),
            )

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scan_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        if not row:
            return None
        return {
            "job_id": row["job_id"],
            "status": row["status"],
            "completed": row["completed"],
            "total": row["total"],
            "created_by": row["created_by"],
            "error": row["error"],
            "items": json.loads(row["recent_items_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # ---- Findings operations ----
    def upsert_finding(
        self,
        item: dict[str, Any],
        *,
        reported_by: str = "",
        initial_claim_status: str = "unclaimed",
        claimed_by: str = "",
        team_notes: str | None = None,
        is_manual: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Insert or update a finding by canonical_url. Returns (row_dict, already_existed)."""
        now = _utc_now()
        canonical_url = item.get("canonical_url")
        with self._connect() as conn:
            existing = None
            if canonical_url:
                existing = conn.execute(
                    "SELECT * FROM findings WHERE canonical_url = ?",
                    (canonical_url,),
                ).fetchone()

            if existing:
                keep_reported_by = existing["reported_by"] or reported_by
                new_notes = team_notes if team_notes is not None else existing["team_notes"]
                conn.execute(
                    """
                    UPDATE findings SET
                        raw_input = ?,
                        submit_url = ?,
                        host = ?,
                        is_valid_rule = ?,
                        rule_reasons_json = ?,
                        status_code = ?,
                        final_url = ?,
                        elapsed_ms = ?,
                        score = ?,
                        severity = ?,
                        category = ?,
                        description = ?,
                        title = ?,
                        meta_description = ?,
                        matched_signals_json = ?,
                        redirect_chain_json = ?,
                        cloaking_detected = ?,
                        is_public_compromise = ?,
                        discovered_links_json = ?,
                        evidence_snippet = ?,
                        reported_by = ?,
                        team_notes = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        item["raw_input"],
                        item.get("submit_url"),
                        item.get("host"),
                        1 if item.get("is_valid_rule") else 0,
                        json.dumps(item.get("rule_reasons", [])),
                        item.get("status_code"),
                        item.get("final_url"),
                        int(item.get("elapsed_ms") or 0),
                        int(item.get("score") or 0),
                        item["severity"],
                        item["category"],
                        item["description"],
                        item.get("title", ""),
                        item.get("meta_description", ""),
                        json.dumps(item.get("matched_signals", [])),
                        json.dumps(item.get("redirect_chain", [])),
                        1 if item.get("cloaking_detected") else 0,
                        1 if item.get("is_public_institution_compromise") else 0,
                        json.dumps(item.get("discovered_links", [])),
                        item.get("evidence_snippet", ""),
                        keep_reported_by,
                        new_notes,
                        now,
                        existing["id"],
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM findings WHERE id = ?", (existing["id"],)
                ).fetchone()
                return self._row_to_dict(row), True

            if initial_claim_status not in VALID_CLAIM_STATUSES:
                initial_claim_status = "unclaimed"
            eff_claimed_by = claimed_by if initial_claim_status != "unclaimed" else ""
            eff_claimed_at = now if initial_claim_status in ("pending_review", "valid") else None

            cur = conn.execute(
                """
                INSERT INTO findings (
                    canonical_url, raw_input, submit_url, host, source,
                    is_valid_rule, rule_reasons_json, status_code, final_url, elapsed_ms,
                    score, severity, category, description, title, meta_description,
                    matched_signals_json, redirect_chain_json, cloaking_detected,
                    is_public_compromise, discovered_links_json, evidence_snippet,
                    claim_status, team_notes, reported_by, claimed_by, claimed_at,
                    is_manual, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    canonical_url,
                    item["raw_input"],
                    item.get("submit_url"),
                    item.get("host"),
                    item.get("source", "seed"),
                    1 if item.get("is_valid_rule") else 0,
                    json.dumps(item.get("rule_reasons", [])),
                    item.get("status_code"),
                    item.get("final_url"),
                    int(item.get("elapsed_ms") or 0),
                    int(item.get("score") or 0),
                    item["severity"],
                    item["category"],
                    item["description"],
                    item.get("title", ""),
                    item.get("meta_description", ""),
                    json.dumps(item.get("matched_signals", [])),
                    json.dumps(item.get("redirect_chain", [])),
                    1 if item.get("cloaking_detected") else 0,
                    1 if item.get("is_public_institution_compromise") else 0,
                    json.dumps(item.get("discovered_links", [])),
                    item.get("evidence_snippet", ""),
                    initial_claim_status,
                    team_notes or "",
                    reported_by,
                    eff_claimed_by,
                    eff_claimed_at,
                    1 if is_manual else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            return self._row_to_dict(row), False

    def list_findings(
        self,
        severity: str | None = None,
        claim_status: str | None = None,
        valid_only: bool = False,
        search: str | None = None,
        member: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity and severity != "ALL":
            clauses.append("severity = ?")
            params.append(severity)
        if claim_status and claim_status != "ALL":
            clauses.append("claim_status = ?")
            params.append(claim_status)
        if valid_only:
            clauses.append("is_valid_rule = 1")
        if member and member != "ALL":
            clauses.append("(reported_by = ? OR claimed_by = ?)")
            params.extend([member, member])
        if search:
            clauses.append(
                "(canonical_url LIKE ? OR raw_input LIKE ? OR title LIKE ? OR description LIKE ? OR team_notes LIKE ?)"
            )
            like = f"%{search.strip()}%"
            params.extend([like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM findings
            {where}
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 0
                    WHEN 'HIGH' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 3
                    WHEN 'CLEAN' THEN 4
                    WHEN 'ERROR' THEN 5
                    ELSE 6
                END ASC,
                score DESC,
                updated_at DESC
            LIMIT ?
        """
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_canonical(self, canonical_url: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE canonical_url = ?", (canonical_url,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_by_id(self, finding_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def atomic_claim_finding(
        self, finding_id: int, actor_name: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Atomically claim a finding as pending_review for actor_name.

        Returns (updated_item, conflict_reason).
        """
        now = _utc_now()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            if not row:
                conn.rollback()
                return None, "NOT_FOUND"
            if row["claim_status"] in ("pending_review", "valid") and row["claimed_by"] and row["claimed_by"] != actor_name:
                holder = row["claimed_by"]
                conn.rollback()
                return self._row_to_dict(row), f"Sudah diklaim lebih dulu oleh {holder} (status: {row['claim_status']})."

            conn.execute(
                """
                UPDATE findings SET
                    claim_status = 'pending_review',
                    claimed_by = ?,
                    claimed_at = COALESCE(claimed_at, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                (actor_name, now, now, finding_id),
            )
            updated = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            conn.commit()
            return self._row_to_dict(updated), None

    def update_claim_status(
        self,
        finding_id: int,
        claim_status: str,
        team_notes: str | None = None,
        actor_name: str = "",
    ) -> dict[str, Any] | None:
        if claim_status not in VALID_CLAIM_STATUSES:
            raise ValueError(f"Invalid claim_status: {claim_status}")
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            if not existing:
                return None

            if claim_status == "unclaimed":
                new_claimed_by = ""
                new_claimed_at = None
            else:
                new_claimed_by = existing["claimed_by"] or actor_name
                new_claimed_at = existing["claimed_at"] or (
                    now if claim_status in ("pending_review", "valid") else None
                )

            new_notes = team_notes if team_notes is not None else existing["team_notes"]
            conn.execute(
                """
                UPDATE findings SET
                    claim_status = ?,
                    team_notes = ?,
                    claimed_by = ?,
                    claimed_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (claim_status, new_notes, new_claimed_by, new_claimed_at, now, finding_id),
            )
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def bulk_update_status(
        self, finding_ids: list[int], claim_status: str, actor_name: str
    ) -> int:
        if claim_status not in VALID_CLAIM_STATUSES:
            raise ValueError(f"Invalid claim_status: {claim_status}")
        updated = 0
        for fid in finding_ids:
            if self.update_claim_status(fid, claim_status, actor_name=actor_name):
                updated += 1
        return updated

    def delete_finding(self, finding_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
            return cur.rowcount > 0

    def clear_all(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM findings")
            return cur.rowcount

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT severity, claim_status, is_valid_rule, COUNT(*) AS cnt FROM findings GROUP BY severity, claim_status, is_valid_rule"
            ).fetchall()

        total = 0
        by_severity: dict[str, int] = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "CLEAN": 0,
            "ERROR": 0,
            "INVALID_RULE": 0,
        }
        by_claim: dict[str, int] = {s: 0 for s in VALID_CLAIM_STATUSES}
        ready_to_submit = 0

        for r in rows:
            cnt = int(r["cnt"])
            total += cnt
            sev = r["severity"]
            cs = r["claim_status"]
            by_severity[sev] = by_severity.get(sev, 0) + cnt
            by_claim[cs] = by_claim.get(cs, 0) + cnt
            if (
                r["is_valid_rule"] == 1
                and sev in ("CRITICAL", "HIGH")
                and cs in ("unclaimed", "rejected")
            ):
                ready_to_submit += cnt

        return {
            "total": total,
            "ready_to_submit": ready_to_submit,
            "points_valid": by_claim.get("valid", 0),
            "pending_review": by_claim.get("pending_review", 0),
            "by_severity": by_severity,
            "by_claim": by_claim,
        }

    def get_team_report(self) -> dict[str, Any]:
        users = self.list_users()
        with self._connect() as conn:
            all_rows = conn.execute(
                "SELECT reported_by, claimed_by, claim_status, severity FROM findings"
            ).fetchall()

        per_member: dict[str, dict[str, Any]] = {
            u["display_name"]: {
                "username": u["username"],
                "display_name": u["display_name"],
                "role": u["role"],
                "reported_total": 0,
                "reported_high_critical": 0,
                "claimed_total": 0,
                "valid": 0,
                "pending_review": 0,
                "duplicate": 0,
                "rejected": 0,
            }
            for u in users
        }

        for r in all_rows:
            rep = r["reported_by"] or ""
            clm = r["claimed_by"] or ""
            cs = r["claim_status"]
            sev = r["severity"]

            if rep in per_member:
                per_member[rep]["reported_total"] += 1
                if sev in ("CRITICAL", "HIGH"):
                    per_member[rep]["reported_high_critical"] += 1

            if clm in per_member and cs != "unclaimed":
                per_member[clm]["claimed_total"] += 1
                if cs in ("valid", "pending_review", "duplicate", "rejected"):
                    per_member[clm][cs] += 1

        leaderboard = sorted(
            per_member.values(),
            key=lambda m: (-m["valid"], -m["pending_review"], -m["reported_high_critical"], m["display_name"]),
        )
        return {
            "stats": self.get_stats(),
            "members": leaderboard,
        }

    # ---- Security / IP Ban operations ----
    def ban_ip(
        self, ip: str, reason: str, duration_seconds: int = 1800, path: str = ""
    ) -> None:
        if not ip or ip == "unknown":
            return
        now_ts = time.time()
        until_ts = now_ts + duration_seconds
        now_iso = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (ip, reason, blocked_until, hits, created_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    reason = excluded.reason,
                    blocked_until = MAX(blocked_ips.blocked_until, excluded.blocked_until),
                    hits = blocked_ips.hits + 1,
                    updated_at = excluded.updated_at
                """,
                (ip, reason, until_ts, now_iso, now_iso),
            )
            conn.execute(
                "INSERT INTO security_events (ip, reason, path, created_at) VALUES (?, ?, ?, ?)",
                (ip, reason, path[:150], now_iso),
            )

    def get_active_ban(self, ip: str) -> dict[str, Any] | None:
        if not ip or ip == "unknown":
            return None
        now_ts = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM blocked_ips WHERE ip = ? AND blocked_until > ?",
                (ip, now_ts),
            ).fetchone()
        return dict(row) if row else None

    def unban_ip(self, ip: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
            return cur.rowcount > 0

    def list_security_status(self) -> dict[str, Any]:
        now_ts = time.time()
        with self._connect() as conn:
            bans = conn.execute(
                "SELECT * FROM blocked_ips WHERE blocked_until > ? ORDER BY updated_at DESC",
                (now_ts,),
            ).fetchall()
            events = conn.execute(
                "SELECT * FROM security_events ORDER BY id DESC LIMIT 50"
            ).fetchall()
        return {
            "blocked_ips": [dict(b) for b in bans],
            "recent_events": [dict(e) for e in events],
        }

    # ---- Dossier operations ----
    def upsert_dossier(
        self,
        finding_id: int,
        *,
        submission_id: str | None = None,
        team_name: str | None = None,
        contact_email: str | None = None,
        category_claim: str | None = None,
        extra_domains: list[str] | None = None,
        abuse_tickets: list[dict[str, Any]] | None = None,
        closing_notes: str | None = None,
        forensics: dict[str, Any] | None = None,
        cluster: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM dossiers WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE dossiers SET
                        submission_id = ?,
                        team_name = ?,
                        contact_email = ?,
                        category_claim = ?,
                        extra_domains_json = ?,
                        abuse_tickets_json = ?,
                        closing_notes = ?,
                        forensics_json = ?,
                        cluster_json = ?,
                        updated_at = ?
                    WHERE finding_id = ?
                    """,
                    (
                        submission_id if submission_id is not None else existing["submission_id"],
                        team_name if team_name is not None else existing["team_name"],
                        contact_email if contact_email is not None else existing["contact_email"],
                        category_claim if category_claim is not None else existing["category_claim"],
                        json.dumps(extra_domains) if extra_domains is not None else existing["extra_domains_json"],
                        json.dumps(abuse_tickets) if abuse_tickets is not None else existing["abuse_tickets_json"],
                        closing_notes if closing_notes is not None else existing["closing_notes"],
                        json.dumps(forensics) if forensics is not None else existing["forensics_json"],
                        json.dumps(cluster) if cluster is not None else existing["cluster_json"],
                        now,
                        finding_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO dossiers (
                        finding_id, submission_id, team_name, contact_email, category_claim,
                        extra_domains_json, abuse_tickets_json, closing_notes,
                        forensics_json, cluster_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding_id,
                        submission_id or f"SUB-{finding_id:06d}",
                        team_name or "Tim Simon",
                        contact_email or "ketua@example.com",
                        category_claim or "judol",
                        json.dumps(extra_domains or []),
                        json.dumps(abuse_tickets or []),
                        closing_notes or "",
                        json.dumps(forensics or {}),
                        json.dumps(cluster or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM dossiers WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return self._dossier_to_dict(row)

    def get_dossier(self, finding_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM dossiers WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return self._dossier_to_dict(row) if row else None

    def list_other_dossiers(self, exclude_finding_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM dossiers WHERE finding_id != ?", (exclude_finding_id,)
            ).fetchall()
        return [self._dossier_to_dict(r) for r in rows]

    @staticmethod
    def _dossier_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "finding_id": row["finding_id"],
            "submission_id": row["submission_id"],
            "team_name": row["team_name"],
            "contact_email": row["contact_email"],
            "category_claim": row["category_claim"],
            "extra_domains": json.loads(row["extra_domains_json"]),
            "abuse_tickets": json.loads(row["abuse_tickets_json"]),
            "closing_notes": row["closing_notes"],
            "forensics": json.loads(row["forensics_json"]),
            "cluster": json.loads(row["cluster_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "canonical_url": row["canonical_url"],
            "raw_input": row["raw_input"],
            "submit_url": row["submit_url"],
            "host": row["host"],
            "source": row["source"],
            "is_valid_rule": bool(row["is_valid_rule"]),
            "rule_reasons": json.loads(row["rule_reasons_json"]),
            "status_code": row["status_code"],
            "final_url": row["final_url"],
            "elapsed_ms": row["elapsed_ms"],
            "score": row["score"],
            "severity": row["severity"],
            "category": row["category"],
            "description": row["description"],
            "title": row["title"],
            "meta_description": row["meta_description"],
            "matched_signals": json.loads(row["matched_signals_json"]),
            "redirect_chain": json.loads(row["redirect_chain_json"]),
            "cloaking_detected": bool(row["cloaking_detected"]),
            "is_public_institution_compromise": bool(row["is_public_compromise"]),
            "discovered_links": json.loads(row["discovered_links_json"]),
            "evidence_snippet": row["evidence_snippet"],
            "claim_status": row["claim_status"],
            "team_notes": row["team_notes"],
            "reported_by": row["reported_by"],
            "claimed_by": row["claimed_by"],
            "claimed_at": row["claimed_at"],
            "is_manual": bool(row["is_manual"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
