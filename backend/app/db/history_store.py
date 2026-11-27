import sqlite3
from pathlib import Path
from app.schemas.scan import RiskLevel, ScanResult


class HistoryStore:
    """Thread-safe lightweight SQLite repository for SCAM KAVACH scan records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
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
            conn.commit()

    def save_scan(self, result: ScanResult) -> None:
        payload_json = result.model_dump_json()
        with self._connect() as conn:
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
            conn.commit()

    def list_scans(self, verdict: RiskLevel | None = None, limit: int = 25) -> list[ScanResult]:
        bounded_limit = max(1, min(100, limit))
        with self._connect() as conn:
            if verdict:
                rows = conn.execute(
                    """
                    SELECT payload_json FROM scan_history
                    WHERE verdict = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (verdict, bounded_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT payload_json FROM scan_history
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (bounded_limit,),
                ).fetchall()
        return [ScanResult.model_validate_json(row["payload_json"]) for row in rows]

    def count_scans(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_history").fetchone()
            return int(row["cnt"]) if row else 0

    def clear_scans(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scan_history")
            conn.commit()
            return int(cur.rowcount)

    def get_rdap_cache(self, domain: str, now_iso: str) -> tuple[str, str] | None:
        """Return (payload_json, fetched_at) if cached entry has not expired."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT payload_json, fetched_at, expires_at FROM rdap_cache
                WHERE domain = ?
                """,
                (domain,),
            ).fetchone()
            if not row:
                return None
            if str(row["expires_at"]) <= now_iso:
                return None
            return str(row["payload_json"]), str(row["fetched_at"])

    def set_rdap_cache(
        self, domain: str, status: str, payload_json: str, fetched_at: str, expires_at: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rdap_cache (domain, status, payload_json, fetched_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (domain, status, payload_json, fetched_at, expires_at),
            )
            conn.commit()

    def get_bootstrap_cache(self, cache_key: str, now_iso: str) -> str | None:
        with self._connect() as conn:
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

    def set_bootstrap_cache(
        self, cache_key: str, payload_json: str, fetched_at: str, expires_at: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rdap_bootstrap_cache (cache_key, payload_json, fetched_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (cache_key, payload_json, fetched_at, expires_at),
            )
            conn.commit()
