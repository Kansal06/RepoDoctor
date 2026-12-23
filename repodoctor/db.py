"""All SQL. One connection per thread; findings come in only as redact.SafeFinding."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path

from . import fix, limits
from .checks import osv
from .models import SEVERITIES, ScanError, Target
from .redact import SafeFinding

MIGRATIONS = [
    """
    CREATE TABLE repository (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner TEXT NOT NULL, name TEXT NOT NULL,
        key TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
    );
    CREATE TABLE scan (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
        requested_ref TEXT, branch TEXT, commit_sha TEXT,
        state TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','cancelled')),
        stage TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0,
        error_code TEXT, error_message TEXT,
        created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
        app_version TEXT NOT NULL, ruleset_version TEXT NOT NULL,
        comparable INTEGER, source_deleted INTEGER NOT NULL DEFAULT 0,
        metadata TEXT, inventory TEXT, severities TEXT
    );
    CREATE INDEX scan_repository ON scan(repository_id, id);
    CREATE UNIQUE INDEX scan_active ON scan(repository_id, IFNULL(requested_ref, ''))
        WHERE state IN ('queued', 'running');
    CREATE TABLE check_run (
        scan_id INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
        position INTEGER NOT NULL, key TEXT NOT NULL, category TEXT NOT NULL, label TEXT NOT NULL,
        tool TEXT NOT NULL, tool_version TEXT, status TEXT NOT NULL, reason_code TEXT, reason TEXT,
        eligible INTEGER, analysed INTEGER, finding_count INTEGER, suppressed_count INTEGER,
        exit_code INTEGER, duration_ms INTEGER, notes TEXT,
        PRIMARY KEY (scan_id, key)
    );
    CREATE TABLE finding (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
        check_key TEXT NOT NULL, category TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
        severity TEXT NOT NULL, severity_rank INTEGER NOT NULL, confidence TEXT NOT NULL,
        path TEXT, link_ok INTEGER NOT NULL, start_line INTEGER, end_line INTEGER,
        message TEXT NOT NULL, remediation TEXT NOT NULL, help_url TEXT,
        excerpt TEXT, excerpt_reason TEXT, details TEXT NOT NULL, detections TEXT NOT NULL,
        validation TEXT NOT NULL DEFAULT 'detected', group_key TEXT NOT NULL, fingerprint TEXT
    );
    CREATE INDEX finding_order ON finding(scan_id, severity_rank);
    CREATE INDEX finding_group ON finding(scan_id, group_key);
    CREATE INDEX finding_fingerprint ON finding(fingerprint);
    """,
    "ALTER TABLE scan ADD COLUMN safety TEXT;",
    "ALTER TABLE scan ADD COLUMN score TEXT;",
]
ACTIVE = "('queued','running')"
GAPS = (
    "((SELECT count(*) FROM check_run c WHERE c.scan_id=s.id AND c.status IN"
    " ('partial','unavailable','failed','timed_out'))"
    # a safety check that is incomplete, or that did not exist yet, is one more
    " + CASE WHEN s.safety IS NULL THEN s.state='completed' ELSE"
    " EXISTS (SELECT 1 FROM json_each(s.safety, '$.controls') WHERE json_extract(value, '$.status') IN"
    " ('limit','unverified') OR json_extract(value, '$.reason') IS NOT NULL) END)"
)
# Whether any check gave a result
CHECKED = "EXISTS (SELECT 1 FROM check_run c WHERE c.scan_id=s.id AND c.status IN ('passed','findings','partial'))"
# One thing to do: update a package, or solve one group.
STEP = "CASE check_key WHEN 'osv' THEN package_key(details) ELSE group_key END"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.commit_lock = threading.Lock()
        self.log_dirty = False  # deleted text may still be in the write-ahead log
        self._local = threading.local()
        db = self.connection
        version = db.execute("PRAGMA user_version").fetchone()[0]
        for number, script in enumerate(MIGRATIONS[version:], version + 1):
            db.executescript(f"BEGIN; {script} PRAGMA user_version = {number}; COMMIT;")

    @property
    def connection(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = self._local.db = sqlite3.connect(self.path, isolation_level=None)
            db.row_factory = sqlite3.Row
            for pragma in ("journal_mode=WAL", "foreign_keys=ON", "busy_timeout=5000", "secure_delete=ON"):
                db.execute(f"PRAGMA {pragma}")
            db.create_function("package_key", 1, osv.package_key, deterministic=True)
            db.create_function("can_fix", 3, fix.can_try, deterministic=True)
        return db

    @contextmanager
    def write(self, before_commit=None) -> Iterator[sqlite3.Connection]:
        """One write transaction. IMMEDIATE, so a read inside it cannot go stale. `before_commit` may raise to
        roll everything back; holding commit_lock keeps a cancel from slipping in between it and the commit."""
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
            with self.commit_lock if before_commit else nullcontext():
                if before_commit:
                    before_commit()
                db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def close(self) -> None:
        if db := getattr(self._local, "db", None):
            db.close()
            self._local.db = None

    # Scans

    def create_scan(self, target: Target, checks: list, app: str, ruleset: str) -> tuple[int, bool]:
        """(scan id, created). An active scan of the same repository and branch is returned instead."""
        with self.write() as db:
            db.execute(
                "INSERT INTO repository (owner, name, key, created_at) VALUES (?,?,?,?) ON CONFLICT(key) DO NOTHING",
                (target.owner, target.repo, target.key, now()),
            )
            repo = db.execute("SELECT id FROM repository WHERE key=?", (target.key,)).fetchone()["id"]
            active = db.execute(
                f"SELECT id FROM scan WHERE repository_id=? AND requested_ref IS ? AND state IN {ACTIVE}",
                (repo, target.requested_ref),
            ).fetchone()
            if active:
                return active["id"], False
            if db.execute("SELECT count(*) FROM scan WHERE state='queued'").fetchone()[0] >= limits.MAX_QUEUED:
                raise ScanError("queue_full", "Ten scans are already waiting. Try again when one has finished.")
            scan = db.execute(
                "INSERT INTO scan (repository_id, requested_ref, state, created_at, app_version, ruleset_version)"
                " VALUES (?,?,'queued',?,?,?)", (repo, target.requested_ref, now(), app, ruleset),
            ).lastrowid
            db.executemany(
                "INSERT INTO check_run (scan_id, position, key, category, label, tool, status)"
                " VALUES (?,?,?,?,?,?,'pending')",
                [(scan, i, c.key, c.category, c.label, c.tool) for i, c in enumerate(checks)],
            )
            return scan, True

    def take_next(self) -> sqlite3.Row | None:
        """Move the oldest queued scan to running and return it."""
        with self.write() as db:
            row = db.execute(
                "SELECT s.id, s.requested_ref, r.owner, r.name FROM scan s JOIN repository r ON r.id=s.repository_id"
                " WHERE s.state='queued' ORDER BY s.id LIMIT 1"
            ).fetchone()
            if row:
                db.execute("UPDATE scan SET state='running', stage='resolving', started_at=? WHERE id=?",
                           (now(), row["id"]))
            return row

    def set_stage(self, scan: int, stage: str) -> None:
        self.connection.execute("UPDATE scan SET stage=? WHERE id=? AND state='running'", (stage, scan))

    def set_commit(self, scan: int, sha: str) -> None:
        self.connection.execute("UPDATE scan SET commit_sha=? WHERE id=? AND state='running'", (sha, scan))

    def set_check(self, scan: int, key: str, **values) -> None:
        """Live progress of one check. Column names come from our own code, never from input."""
        columns = ", ".join(f"{c}=?" for c in values)
        self.connection.execute(f"UPDATE check_run SET {columns} WHERE scan_id=? AND key=?"
                                " AND EXISTS (SELECT 1 FROM scan WHERE id=check_run.scan_id"
                                " AND state='running' AND stage='checking')",
                                (*values.values(), scan, key))

    def request_cancel(self, scan: int) -> None:
        with self.write() as db:
            done = db.execute("UPDATE scan SET state='cancelled', stage=NULL, cancel_requested=1, finished_at=?,"
                              " source_deleted=1 WHERE id=? AND state='queued'", (now(), scan)).rowcount
            if done:
                self._close_checks(db, scan)
            else:
                db.execute("UPDATE scan SET cancel_requested=1 WHERE id=? AND state='running'", (scan,))

    def complete(self, scan: int, report, tick) -> bool:
        """Store the whole report at once. False when a cancel arrived first: nothing is stored.
        `tick` is called often and once right before the commit. It raises to stop."""
        try:
            with self.write(tick) as db:
                done = db.execute(
                    "UPDATE scan SET state='completed', stage=NULL, finished_at=?, comparable=?, metadata=?,"
                    " inventory=?, severities=?, safety=?, score=?, branch=? WHERE id=? AND state='running' AND cancel_requested=0",
                    (now(), report.comparable, json.dumps(report.metadata), json.dumps(report.inventory),
                     json.dumps(report.severities), json.dumps(report.safety), json.dumps(report.score), report.branch, scan),
                ).rowcount
                if not done:
                    raise _Cancelled
                for row in report.checks:
                    db.execute(
                        "UPDATE check_run SET status=:status, tool_version=:tool_version, reason_code=:reason_code,"
                        " reason=:reason, eligible=:eligible, analysed=:analysed, finding_count=:finding_count,"
                        " suppressed_count=:suppressed_count, exit_code=:exit_code, duration_ms=:duration_ms,"
                        " notes=:notes WHERE scan_id=:scan AND key=:key",
                        {**row, "notes": json.dumps(row["notes"]), "scan": scan},
                    )
                for start in range(0, len(report.findings), 500):
                    tick()
                    db.executemany(_INSERT_FINDING, [_row(scan, f) for f in report.findings[start:start + 500]])
            return True
        except _Cancelled:
            return False

    def end(self, scan: int, state: str, code: str | None = None, message: str | None = None) -> None:
        """Finish a scan that has no report. A requested cancel wins over any error."""
        with self.write() as db:
            if db.execute("SELECT 1 FROM scan WHERE id=? AND cancel_requested=1", (scan,)).fetchone():
                state, code, message = "cancelled", None, None
            done = db.execute(
                "UPDATE scan SET state=?, stage=NULL, finished_at=?, error_code=?, error_message=?"
                f" WHERE id=? AND state IN {ACTIVE}", (state, now(), code, message, scan),
            ).rowcount
            if done:
                self._close_checks(db, scan)

    @staticmethod
    def _close_checks(db: sqlite3.Connection, scan: int) -> None:
        db.execute(
            "UPDATE check_run SET status='cancelled', reason_code='scan_ended', reason='The scan ended early.',"
            " eligible=NULL, analysed=NULL, finding_count=NULL WHERE scan_id=?", (scan,),
        )

    def set_source_deleted(self, scan: int) -> None:
        self.connection.execute("UPDATE scan SET source_deleted=1 WHERE id=?", (scan,))

    def recover(self) -> None:
        """At startup: nothing can be running, because we hold the only lock."""
        for row in self.connection.execute("SELECT id FROM scan WHERE state='running'").fetchall():
            self.end(row["id"], "failed", "interrupted",
                     "RepoDoctor was closed while this scan was running. Scan the repository again.")
        self.truncate_log()

    def undeleted_sources(self) -> list[int]:
        rows = self.connection.execute(
            "SELECT id FROM scan WHERE source_deleted=0 AND state NOT IN ('queued','running')").fetchall()
        return [r["id"] for r in rows]

    # Reading

    def scan(self, scan: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT s.*, r.owner, r.name FROM scan s JOIN repository r ON r.id=s.repository_id WHERE s.id=?", (scan,)
        ).fetchone()

    def checks(self, scan: int) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT * FROM check_run WHERE scan_id=? ORDER BY position", (scan,)).fetchall()

    def stored(self, scan: int) -> int:
        return self.connection.execute("SELECT count(*) FROM finding WHERE scan_id=?", (scan,)).fetchone()[0]

    @staticmethod
    def _filter(scan: int, check=None, category=None, severity=None, q=None, group=None, id=None,
                step=None) -> tuple[str, list]:
        where, values = ["scan_id=?"], [scan]
        for column, value in (("check_key", check), ("category", category), ("severity", severity),
                              ("group_key", group), ("id", id), (STEP, step)):
            if value:
                where.append(f"{column}=?")
                values.append(value)
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(" + " OR ".join(
                f"{c} LIKE ? ESCAPE '\\'" for c in ("title", "path", "message", "rule_id", "json_extract(details, '$.package')")) + ")")
            values += [like] * 5
        return " AND ".join(where), values

    def groups(self, scan: int, limit: int, offset: int, **filters) -> tuple[list[sqlite3.Row], int, int]:
        """(one page of groups, number of groups, number of findings) for these filters."""
        where, values = self._filter(scan, **filters)
        rows = self.connection.execute(
            "SELECT group_key AS key, title, severity, check_key AS 'check', rule_id, category, count(*) AS count,"
            " count(DISTINCT path) AS files, min(message) AS message, min(remediation) AS remediation,"
            " min(help_url) AS help_url, min(details) AS details FROM finding"
            f" WHERE {where} GROUP BY group_key ORDER BY severity_rank, count(*) DESC, title, group_key"
            " LIMIT ? OFFSET ?", (*values, limit, offset),
        ).fetchall()
        total, findings = self.connection.execute(
            f"SELECT count(DISTINCT group_key), count(*) FROM finding WHERE {where}", values).fetchone()
        return rows, total, findings

    def steps(self, scan: int, limit: int, offset: int, key: str | None) -> tuple[list[dict], int, int]:
        """(one page of steps, number of steps, number of findings). `osv` holds the (details, remediation) of a package's findings."""
        where, values = self._filter(scan, step=key)
        where += " AND severity<>'info'"
        ranks = range(len(SEVERITIES))
        rows = self.connection.execute(
            # With a single min() SQLite takes the bare columns from that row: the worst one, if possible with a path.
            f"SELECT *, best/2 AS worst FROM (SELECT {STEP} AS step, check_key, rule_id, title, remediation, path,"
            " min(severity_rank*2 + (path IS NULL)) AS best, count(*) AS count, count(DISTINCT path) AS files,"
            " sum(can_fix(check_key, rule_id, details)) AS fixable, "
            + ", ".join(f"sum(severity_rank={i}) AS n{i}" for i in ranks)
            + f" FROM finding WHERE {where} GROUP BY step) ORDER BY worst, CASE worst "
            + " ".join(f"WHEN {i} THEN n{i}" for i in ranks)
            + " END DESC, count DESC, step LIMIT ? OFFSET ?", (*values, limit, offset),
        ).fetchall()
        steps = {r["step"]: {**dict(r), "osv": []} for r in rows}
        packages = [r["step"] for r in rows if r["check_key"] == "osv"]
        for r in self.connection.execute(
            f"SELECT {STEP} AS step, details, remediation FROM finding WHERE {where} AND check_key='osv'"
            f" AND {STEP} IN ({','.join('?' * len(packages))}) ORDER BY severity_rank, id", (*values, *packages),
        ) if packages else ():
            steps[r["step"]]["osv"].append((json.loads(r["details"]), r["remediation"]))
        total, findings = self.connection.execute(
            f"SELECT count(DISTINCT {STEP}), count(*) FROM finding WHERE {where}", values).fetchone()
        return list(steps.values()), total, findings

    def fixable(self, scan: int) -> bool:
        """Whether the Fix button has a repair for at least one finding."""
        return bool(self.connection.execute(
            "SELECT EXISTS(SELECT 1 FROM finding WHERE scan_id=? AND severity<>'info'"
            " AND can_fix(check_key, rule_id, details))", (scan,)).fetchone()[0])

    def findings(self, scan: int, limit: int, offset: int, **filters) -> tuple[list[sqlite3.Row], int]:
        where, values = self._filter(scan, **filters)
        rows = self.connection.execute(
            f"SELECT * FROM finding WHERE {where} ORDER BY severity_rank, path, start_line, id LIMIT ? OFFSET ?",
            (*values, limit, offset),
        ).fetchall()
        total = self.connection.execute(f"SELECT count(*) FROM finding WHERE {where}", values).fetchone()[0]
        return rows, total

    def repositories(self) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT r.id, r.owner, r.name, s.id AS scan_id, s.state, s.branch, s.created_at, s.finished_at,"
            f" s.severities, json_extract(s.score, '$.total') AS score, {GAPS} AS gaps, {CHECKED} AS checked FROM repository r"
            " JOIN scan s ON s.id=(SELECT max(id) FROM scan WHERE repository_id=r.id) ORDER BY s.id DESC"
        ).fetchall()

    def history(self, scan: int) -> list[sqlite3.Row]:
        """The newest completed scans of the same repository and branch up to this one, oldest first."""
        return self.connection.execute(
            f"SELECT s.id, s.finished_at, s.severities, {GAPS} AS gaps,"
            # Points that were counted with other rules cannot be compared.
            " CASE WHEN json_extract(s.score, '$.version')=json_extract(this.score, '$.version')"
            " THEN json_extract(s.score, '$.total') END AS score FROM scan s JOIN scan this ON this.id=?"
            " WHERE s.repository_id=this.repository_id AND s.id<=this.id AND s.state='completed'"
            # The branch is stored when a scan completes. Before that, no requested branch means the default one.
            " AND s.branch=COALESCE(this.branch, this.requested_ref, (SELECT branch FROM scan d WHERE"
            " d.repository_id=this.repository_id AND d.id<this.id AND d.state='completed' AND d.requested_ref IS NULL"
            " ORDER BY d.id DESC LIMIT 1)) ORDER BY s.id DESC LIMIT 12", (scan,)
        ).fetchall()[::-1]

    def delete_repository(self, repository: int) -> str:
        """deleted | missing | active"""
        with self.write() as db:
            if db.execute(f"SELECT 1 FROM scan WHERE repository_id=? AND state IN {ACTIVE}", (repository,)).fetchone():
                return "active"
            found = db.execute("DELETE FROM repository WHERE id=?", (repository,)).rowcount
        if not found:
            return "missing"
        self.truncate_log()
        return "deleted"

    def truncate_log(self) -> None:
        """secure_delete cleans the database file; the write-ahead log still holds old pages until truncated.
        Another reader can prevent that, so the worker tries again while `log_dirty` is set."""
        self.log_dirty = True
        self.log_dirty = bool(self.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0])


class _Cancelled(Exception):
    pass


_COLUMNS = (
    "scan_id", "check_key", "category", "rule_id", "title", "severity", "severity_rank", "confidence", "path",
    "link_ok", "start_line", "end_line", "message", "remediation", "help_url", "excerpt", "excerpt_reason",
    "details", "detections", "group_key", "fingerprint",
)
_INSERT_FINDING = f"INSERT INTO finding ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))})"


def _row(scan: int, f: SafeFinding) -> tuple:
    if type(f) is not SafeFinding:
        raise TypeError("only redacted findings may be stored")
    return (
        scan, f.check, f.category, f.rule_id, f.title, f.severity, SEVERITIES.index(f.severity), f.confidence,
        f.path, f.link_ok, f.start_line, f.end_line, f.message, f.remediation, f.help_url,
        None if f.excerpt is None else json.dumps(f.excerpt), f.excerpt_reason,
        json.dumps(f.details), json.dumps(f.detections), f.group_key, f.fingerprint,
    )
