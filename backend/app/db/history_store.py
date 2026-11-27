from pathlib import Path
import sqlite3
import threading
from typing import Callable, TypeVar
from app.schemas.scan import RiskLevel, ScanResult


T = TypeVar("T")
HEALTH_SQLITE_TIMEOUT_SECONDS = 1.0


class HistoryStorageError(RuntimeError):
    """Controlled exception raised when ephemeral SQLite storage is unavailable."""


class HistoryStore:
    """Thread-safe lightweight SQLite repository for SCAM KAVACH scan records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._schema_initialized = False
        # Missing or unwritable SQLite paths must not prevent FastAPI startup.
        try:
            self.ensure_ready()
        except HistoryStorageError:
            pass

    def _needs_schema_init(self) -> bool:
        if not self._schema_initialized:
            return True
        try:
            if not self.db_path.exists():
                return True
            if self.db_path.is_file() and self.db_path.stat().st_size == 0:
                return True
        except OSError:
            return True
        return False

    def _connect(self, timeout: float) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=timeout, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        busy_ms = max(250, int(timeout * 1000))
        conn.execute(f"PRAGMA busy_timeout={busy_ms}")
        return conn

    def _apply_pragmas_and_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                input_type TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                scam_category_key TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_ts ON scan_history (timestamp DESC)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rdap_cache (
                domain TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rdap_bootstrap_cache (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )

    def _ensure_initialized_locked(self, timeout: float = 5.0, force: bool = False) -> None:
        if not force and not self._needs_schema_init():
            return
        conn: sqlite3.Connection | None = None
        try:
            # Never overwrite or delete an existing non-empty file; invalid SQLite bytes fail safely.
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = self._connect(timeout=timeout)
            self._apply_pragmas_and_schema(conn)
            conn.commit()
            self._schema_initialized = True
        except (sqlite3.Error, OSError) as exc:
            self._schema_initialized = False
            if conn is not None:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise HistoryStorageError("SQLite history storage is temporarily unavailable.") from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _ensure_initialized(self, timeout: float = 5.0, lock_timeout: float | None = None) -> None:
        if not self._needs_schema_init():
            return
        if lock_timeout is None:
            with self._lock:
                self._ensure_initialized_locked(timeout=timeout)
            return
        if not self._lock.acquire(timeout=lock_timeout):
            raise HistoryStorageError("SQLite history storage is temporarily busy.")
        try:
            self._ensure_initialized_locked(timeout=timeout)
        finally:
            self._lock.release()

    def _run_read(
        self,
        operation: Callable[[sqlite3.Connection], T],
        timeout: float = 5.0,
        lock_timeout: float | None = None,
    ) -> T:
        for attempt in range(2):
            self._ensure_initialized(timeout=timeout, lock_timeout=lock_timeout)
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect(timeout=timeout)
                return operation(conn)
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if attempt == 0 and ("no such table" in msg or "no such index" in msg):
                    if lock_timeout is None:
                        with self._lock:
                            self._ensure_initialized_locked(timeout=timeout, force=True)
                        continue
                    if self._lock.acquire(timeout=lock_timeout):
                        try:
                            self._ensure_initialized_locked(timeout=timeout, force=True)
                        finally:
                            self._lock.release()
                        continue
                raise HistoryStorageError("SQLite history storage is temporarily unavailable.") from exc
            except (sqlite3.Error, OSError) as exc:
                if isinstance(exc, sqlite3.DatabaseError):
                    self._schema_initialized = False
                raise HistoryStorageError("SQLite history storage is temporarily unavailable.") from exc
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
        raise HistoryStorageError("SQLite history storage is temporarily unavailable.")

    def _run_write(self, operation: Callable[[sqlite3.Connection], T], timeout: float = 5.0) -> T:
        with self._lock:
            for attempt in range(2):
                self._ensure_initialized_locked(timeout=timeout, force=(attempt > 0))
                conn: sqlite3.Connection | None = None
                try:
                    conn = self._connect(timeout=timeout)
                    result = operation(conn)
                    conn.commit()
                    return result
                except sqlite3.OperationalError as exc:
                    if conn is not None:
                        try:
                            conn.rollback()
                        except sqlite3.Error:
                            pass
                    msg = str(exc).lower()
                    if attempt == 0 and ("no such table" in msg or "no such index" in msg):
                        self._schema_initialized = False
                        continue
                    raise HistoryStorageError("SQLite history storage is temporarily unavailable.") from exc
                except (sqlite3.Error, OSError) as exc:
                    if isinstance(exc, sqlite3.DatabaseError):
                        self._schema_initialized = False
                    if conn is not None:
                        try:
                            conn.rollback()
                        except sqlite3.Error:
                            pass
                    raise HistoryStorageError("SQLite history storage is temporarily unavailable.") from exc
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except sqlite3.Error:
                            pass
        raise HistoryStorageError("SQLite history storage is temporarily unavailable.")

    def ensure_ready(self) -> None:
        """Create/recreate ephemeral SQLite file and schema cleanly if missing."""
        with self._lock:
            self._ensure_initialized_locked(timeout=5.0)

    def check_health(self) -> tuple[bool, int]:
        """Return (sqlite_ready, stored_history_count) quickly without stalling Render probes."""
        try:
            count = self._run_read(
                lambda conn: self._read_count(conn),
                timeout=HEALTH_SQLITE_TIMEOUT_SECONDS,
                lock_timeout=HEALTH_SQLITE_TIMEOUT_SECONDS,
            )
            return True, count
        except HistoryStorageError:
            return False, 0

    @staticmethod
    def _read_count(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_history").fetchone()
        return int(row["cnt"]) if row else 0

    def save_scan(self, result: ScanResult) -> None:
        payload_json = result.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_history (
                    id, timestamp, input_type, verdict, risk_score, scam_category_key, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.timestamp,
                    result.inputType,
                    result.verdict,
                    result.riskScore,
                    result.scamCategoryKey,
                    payload_json,
                ),
            )

        self._run_write(_op)

    def list_scans(self, verdict: RiskLevel | None = None, limit: int = 25) -> list[ScanResult]:
        bounded_limit = max(1, min(100, limit))

        def _op(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            if verdict:
                return conn.execute(
                    """
                    SELECT payload_json FROM scan_history
                    WHERE verdict = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (verdict, bounded_limit),
                ).fetchall()
            return conn.execute(
                """
                SELECT payload_json FROM scan_history
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()

        rows = self._run_read(_op)
        try:
            return [ScanResult.model_validate_json(row["payload_json"]) for row in rows]
        except Exception as exc:
            raise HistoryStorageError("Stored SQLite history record is unreadable.") from exc

    def count_scans(self) -> int:
        return self._run_read(self._read_count)

    def clear_scans(self) -> int:
        return self._run_write(lambda conn: int(conn.execute("DELETE FROM scan_history").rowcount))

    def get_rdap_cache(self, domain: str, now_iso: str) -> tuple[str, str] | None:
        """Return (payload_json, fetched_at) if cached entry has not expired."""

        def _op(conn: sqlite3.Connection) -> tuple[str, str] | None:
            row = conn.execute(
                """
                SELECT payload_json, fetched_at, expires_at FROM rdap_cache
                WHERE domain = ?
                """,
                (domain,),
            ).fetchone()
            if not row or str(row["expires_at"]) <= now_iso:
                return None
            return str(row["payload_json"]), str(row["fetched_at"])

        return self._run_read(_op)

    def set_rdap_cache(
        self, domain: str, status: str, payload_json: str, fetched_at: str, expires_at: str
    ) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO rdap_cache (domain, status, payload_json, fetched_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (domain, status, payload_json, fetched_at, expires_at),
            )

        self._run_write(_op)

    def get_bootstrap_cache(self, cache_key: str, now_iso: str) -> str | None:
        def _op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                """
                SELECT payload_json, expires_at FROM rdap_bootstrap_cache
                WHERE cache_key = ?
                """,
                (cache_key,),
            ).fetchone()
            if not row or str(row["expires_at"]) <= now_iso:
                return None
            return str(row["payload_json"])

        return self._run_read(_op)

    def set_bootstrap_cache(
        self, cache_key: str, payload_json: str, fetched_at: str, expires_at: str
    ) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO rdap_bootstrap_cache (cache_key, payload_json, fetched_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (cache_key, payload_json, fetched_at, expires_at),
            )

        self._run_write(_op)
