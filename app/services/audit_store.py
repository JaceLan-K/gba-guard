"""SQLite SHA-256 防篡改审计哈希链与人工审批单（HITL）持久化存储层。

纯 Python 标准库实现（`sqlite3`、`hashlib`、`json`、`datetime`、`threading`、`uuid`），核心职责：
1. `audit_events` 防篡改哈希链：
   - 首条事件 `prev_hash` 固定为 `"GENESIS"`，后续每条事件以前一条的 `event_hash` 作为 `prev_hash`。
   - 确定性哈希公式：`SHA-256(f"{seq}|{timestamp}|{session_id}|{event_type}|{summary}|{metadata_json}|{prev_hash}")`，
     其中 `metadata_json` 强制使用 `sort_keys=True` 序列化。
   - `verify_chain()` 支持全链逐行重算哈希、核对序号连续性与 `prev_hash` 指纹衔接，精准定位被篡改或缺失的 `broken_seq`。
2. `approval_tickets` 人工复核熔断工单（Human-in-the-Loop）：
   - 支持创建 `pending` 工单、按状态筛选、查询详情及 `approved` / `rejected` 终态裁决。
   - 防重放与事务一致性：拒绝未知工单、非法决策或对已结案工单二次审批；每次有效裁决在同一数据库事务内自动追加一条 `hitl_decided` 审计链事件。

安全约束：所有运行日志仅输出链序号、事件类型、工单号与状态枚举，严禁打印摘要、元数据、审批意见等业务文本。
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator
import uuid

logger = logging.getLogger(__name__)

GENESIS_HASH: str = "GENESIS"
VALID_RISK_LEVELS: frozenset[str] = frozenset({"low", "medium", "high"})
VALID_TICKET_STATUSES: frozenset[str] = frozenset({"pending", "approved", "rejected"})
VALID_DECISIONS: frozenset[str] = frozenset({"approved", "rejected"})


class AuditStoreError(ValueError):
    """审计链写入、验链参数或 HITL 审批单状态流转异常，继承自 ValueError。"""


def _utc_now_iso() -> str:
    """生成带微秒精度的 UTC ISO-8601 时间戳字符串。"""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _serialize_metadata(metadata: dict[str, Any] | None) -> str:
    """将脱敏元数据字典确定性序列化为紧凑 JSON 字符串（`sort_keys=True`）。"""
    if metadata is None:
        target: dict[str, Any] = {}
    elif isinstance(metadata, dict):
        target = metadata
    else:
        raise AuditStoreError("参数 'metadata' 必须为字典或 None")

    try:
        return json.dumps(
            target,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise AuditStoreError("参数 'metadata' 包含无法 JSON 序列化的对象") from exc


def compute_event_hash(
    *,
    seq: int,
    timestamp: str,
    session_id: str,
    event_type: str,
    summary: str,
    metadata_json: str,
    prev_hash: str,
) -> str:
    """按固定规范计算审计事件 SHA-256 十六进制摘要。

    公式：`SHA-256(f"{seq}|{timestamp}|{session_id}|{event_type}|{summary}|{metadata_json}|{prev_hash}")`
    """
    payload = f"{seq}|{timestamp}|{session_id}|{event_type}|{summary}|{metadata_json}|{prev_hash}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """校验并返回去除首尾空白后的非空字符串。"""
    if value is None or not isinstance(value, str) or not value.strip():
        raise AuditStoreError(f"参数 '{field_name}' 不能为空且必须为有效字符串")
    return value.strip()


def _require_positive_int(value: Any, field_name: str) -> int:
    """校验正整数参数（显式拒绝布尔值）。"""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise AuditStoreError(f"参数 '{field_name}' 必须为大于 0 的正整数")
    return value


class AuditStore:
    """基于 SQLite 的防篡改 SHA-256 审计哈希链与 HITL 人工审批单存储引擎。"""

    def __init__(self, db_path: str | Path = "data/gba_guard_audit.db") -> None:
        if db_path is None or (isinstance(db_path, str) and not db_path.strip()):
            raise AuditStoreError("数据库路径 db_path 不能为空")

        raw_path_str = str(db_path).strip()
        self._is_memory = raw_path_str == ":memory:"
        self._db_path = Path(raw_path_str) if not self._is_memory else Path(":memory:")
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if self._is_memory:
            conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
            conn.row_factory = sqlite3.Row
            self._memory_conn = conn
        else:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        self._init_schema()
        logger.info(
            "审计与审批持久化存储初始化完成 backend=%s",
            ":memory:" if self._is_memory else self._db_path.name,
        )

    def close(self) -> None:
        """显式关闭内存态持久连接（文件态连接每次事务结束后已自动释放句柄）。"""
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """获取 SQLite 连接上下文：内存库复用长连接，文件库按需短连接（避免 Windows 文件句柄锁死）。"""
        if self._is_memory:
            if self._memory_conn is None:
                raise AuditStoreError("内存审计数据库连接已关闭")
            yield self._memory_conn
        else:
            conn = sqlite3.connect(str(self._db_path), timeout=10.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
            finally:
                conn.close()

    @contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        """在线程锁保护下开启 SQLite `BEGIN IMMEDIATE` 排他写事务，确保链序号与哈希衔接严格串行。"""
        with self._lock:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise

    def _init_schema(self) -> None:
        """创建 `audit_events` 哈希链表与 `approval_tickets` 人工审批工单表及索引。"""
        with self._write_transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    seq INTEGER NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_events_session_seq ON audit_events(session_id, seq)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    reviewer TEXT,
                    decision_comment TEXT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_tickets_status ON approval_tickets(status, created_at)"
            )

    # ==================== 表 1：SHA-256 哈希审计链 ====================

    def _append_event_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        session_id: str,
        event_type: str,
        summary: str,
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """在当前写事务内计算前序哈希、新链序号与 SHA-256 指纹并写入 `audit_events`。"""
        clean_session = _require_non_empty_str(session_id, "session_id")
        clean_type = _require_non_empty_str(event_type, "event_type")
        clean_summary = _require_non_empty_str(summary, "summary")
        metadata_json = _serialize_metadata(metadata)

        last_row = conn.execute(
            "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()

        if last_row is None:
            next_seq = 1
            prev_hash = GENESIS_HASH
        else:
            next_seq = int(last_row["seq"]) + 1
            prev_hash = str(last_row["event_hash"])

        ts = timestamp or _utc_now_iso()
        event_hash = compute_event_hash(
            seq=next_seq,
            timestamp=ts,
            session_id=clean_session,
            event_type=clean_type,
            summary=clean_summary,
            metadata_json=metadata_json,
            prev_hash=prev_hash,
        )

        cursor = conn.execute(
            """
            INSERT INTO audit_events (
                seq, timestamp, session_id, event_type, summary, metadata_json, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                ts,
                clean_session,
                clean_type,
                clean_summary,
                metadata_json,
                prev_hash,
                event_hash,
            ),
        )
        row_id = int(cursor.lastrowid or next_seq)

        return {
            "id": row_id,
            "seq": next_seq,
            "timestamp": ts,
            "session_id": clean_session,
            "event_type": clean_type,
            "summary": clean_summary,
            "metadata": json.loads(metadata_json),
            "metadata_json": metadata_json,
            "prev_hash": prev_hash,
            "event_hash": event_hash,
        }

    def append_event(
        self,
        session_id: str,
        event_type: str,
        summary: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """向审计哈希链末尾追加一条防篡改审计事件并返回完整事件记录字典。"""
        with self._write_transaction() as conn:
            record = self._append_event_in_tx(
                conn,
                session_id=session_id,
                event_type=event_type,
                summary=summary,
                metadata=metadata,
            )

        logger.info(
            "审计事件写入成功 seq=%d event_type=%s hash_prefix=%s",
            record["seq"],
            record["event_type"],
            record["event_hash"][:12],
        )
        return record

    def list_events(
        self,
        session_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """按链序号升序查询审计事件列表（可选按 `session_id` 过滤）。"""
        valid_limit = _require_positive_int(limit, "limit")
        clean_session: str | None = None
        if session_id is not None:
            clean_session = _require_non_empty_str(session_id, "session_id")

        with self._lock:
            with self._connection() as conn:
                if clean_session is not None:
                    rows = conn.execute(
                        """
                        SELECT id, seq, timestamp, session_id, event_type, summary,
                               metadata_json, prev_hash, event_hash
                        FROM audit_events
                        WHERE session_id = ?
                        ORDER BY seq ASC
                        LIMIT ?
                        """,
                        (clean_session, valid_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, seq, timestamp, session_id, event_type, summary,
                               metadata_json, prev_hash, event_hash
                        FROM audit_events
                        ORDER BY seq ASC
                        LIMIT ?
                        """,
                        (valid_limit,),
                    ).fetchall()

        return [self._row_to_event_dict(r) for r in rows]

    def verify_chain(self) -> dict[str, Any]:
        """全量逐行校验 SHA-256 审计哈希链的序号连续性、`prev_hash` 衔接与内容完整性。

        返回结构：
        - `valid`: `bool`，全链无篡改且无断链时为 `True`
        - `total_events`: `int`，当前库内总事件条数
        - `broken_seq`: `int | None`，首次检测到篡改、断链或缺失的链序号（正常时为 `None`）
        - `broken_index`: `int | None`，与 `broken_seq` 同步的受损位置标识（兼容上下游字段读取）
        - `reason`: `str`，中文核验结论或具体篡改原因说明
        """
        with self._lock:
            with self._connection() as conn:
                rows = conn.execute(
                    """
                    SELECT id, seq, timestamp, session_id, event_type, summary,
                           metadata_json, prev_hash, event_hash
                    FROM audit_events
                    ORDER BY seq ASC, id ASC
                    """
                ).fetchall()

        total_events = len(rows)
        if total_events == 0:
            logger.info("审计链完整性核验通过 total_events=0")
            return {
                "valid": True,
                "total_events": 0,
                "broken_seq": None,
                "broken_index": None,
                "head_hash": GENESIS_HASH,
                "reason": "审计链为空（尚无事件记录），链完整性正常。",
            }

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH

        for row in rows:
            actual_seq = int(row["seq"])
            actual_prev_hash = str(row["prev_hash"])
            stored_hash = str(row["event_hash"])
            metadata_json = str(row["metadata_json"])

            # 1. 校验链序号是否从 1 开始严格递增无跳号/删行
            if actual_seq != expected_seq:
                reason = f"审计链序号断裂：期望 seq={expected_seq}，实际读取到 seq={actual_seq}（疑似中间记录被恶意删除或序号被篡改）。"
                logger.error("审计链验链失败 broken_seq=%d total_events=%d", expected_seq, total_events)
                return {
                    "valid": False,
                    "total_events": total_events,
                    "broken_seq": expected_seq,
                    "broken_index": expected_seq,
                    "head_hash": None,
                    "reason": reason,
                }

            # 2. 校验前序哈希衔接（首条必须为 GENESIS，后续必须等于上一条 event_hash）
            if actual_prev_hash != expected_prev_hash:
                reason = f"第 {actual_seq} 条事件 prev_hash 衔接断裂：与前序事件哈希不匹配。"
                logger.error("审计链验链失败 broken_seq=%d total_events=%d", actual_seq, total_events)
                return {
                    "valid": False,
                    "total_events": total_events,
                    "broken_seq": actual_seq,
                    "broken_index": actual_seq,
                    "head_hash": None,
                    "reason": reason,
                }

            # 3. 校验 metadata_json 是否仍为合法 JSON 对象，并按原始字段重算 SHA-256 指纹
            try:
                parsed_meta = json.loads(metadata_json)
                if not isinstance(parsed_meta, dict):
                    raise ValueError("metadata_json is not a JSON object")
            except (TypeError, ValueError):
                reason = f"第 {actual_seq} 条事件 metadata_json 格式已损坏或被非法篡改。"
                logger.error("审计链验链失败 broken_seq=%d total_events=%d", actual_seq, total_events)
                return {
                    "valid": False,
                    "total_events": total_events,
                    "broken_seq": actual_seq,
                    "broken_index": actual_seq,
                    "head_hash": None,
                    "reason": reason,
                }

            recomputed_hash = compute_event_hash(
                seq=actual_seq,
                timestamp=str(row["timestamp"]),
                session_id=str(row["session_id"]),
                event_type=str(row["event_type"]),
                summary=str(row["summary"]),
                metadata_json=metadata_json,
                prev_hash=actual_prev_hash,
            )

            if recomputed_hash != stored_hash:
                reason = (
                    f"第 {actual_seq} 条事件 SHA-256 哈希校验失败：重算指纹与存储指纹不一致，记录内容已被篡改。"
                )
                logger.error("审计链验链失败 broken_seq=%d total_events=%d", actual_seq, total_events)
                return {
                    "valid": False,
                    "total_events": total_events,
                    "broken_seq": actual_seq,
                    "broken_index": actual_seq,
                    "head_hash": None,
                    "reason": reason,
                }

            expected_seq += 1
            expected_prev_hash = stored_hash

        logger.info("审计链完整性核验通过 total_events=%d", total_events)
        return {
            "valid": True,
            "total_events": total_events,
            "broken_seq": None,
            "broken_index": None,
            "head_hash": expected_prev_hash,
            "reason": f"全部 {total_events} 条审计事件哈希链连续且指纹一致，未发现篡改。",
        }

    # ==================== 表 2：HITL 人工审批熔断工单 ====================

    def create_ticket(
        self,
        session_id: str,
        risk_score: float | int,
        risk_level: str,
        reason: str,
    ) -> dict[str, Any]:
        """创建处于 `pending` 待审状态的 HITL 人工复核工单。"""
        clean_session = _require_non_empty_str(session_id, "session_id")
        clean_reason = _require_non_empty_str(reason, "reason")

        if isinstance(risk_score, bool) or not isinstance(risk_score, (int, float)):
            raise AuditStoreError("参数 'risk_score' 必须为 0 到 100 之间的数值")
        score_val = float(risk_score)
        if not math.isfinite(score_val) or score_val < 0.0 or score_val > 100.0:
            raise AuditStoreError("参数 'risk_score' 必须处于 0 到 100 范围内")

        clean_level = _require_non_empty_str(risk_level, "risk_level").lower()
        if clean_level not in VALID_RISK_LEVELS:
            raise AuditStoreError(
                f"参数 'risk_level' 非法（'{risk_level}'），仅支持 low/medium/high"
            )

        ticket_id = f"HITL-{uuid.uuid4().hex[:12].upper()}"
        created_at = _utc_now_iso()

        with self._write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO approval_tickets (
                    ticket_id, session_id, risk_score, risk_level, status,
                    reason, reviewer, decision_comment, created_at, decided_at
                ) VALUES (?, ?, ?, ?, 'pending', ?, NULL, '', ?, NULL)
                """,
                (ticket_id, clean_session, round(score_val, 2), clean_level, clean_reason, created_at),
            )

        logger.info(
            "HITL 审批工单已创建 ticket_id=%s risk_level=%s status=pending",
            ticket_id,
            clean_level,
        )
        return {
            "ticket_id": ticket_id,
            "session_id": clean_session,
            "risk_score": round(score_val, 2),
            "risk_level": clean_level,
            "status": "pending",
            "reason": clean_reason,
            "reviewer": None,
            "decision_comment": "",
            "created_at": created_at,
            "decided_at": None,
        }

    def get_ticket(self, ticket_id: str) -> dict[str, Any]:
        """按 `ticket_id` 查询单张人工审批工单详情，不存在时抛出 `AuditStoreError`。"""
        clean_id = _require_non_empty_str(ticket_id, "ticket_id")
        with self._lock:
            with self._connection() as conn:
                row = conn.execute(
                    """
                    SELECT ticket_id, session_id, risk_score, risk_level, status,
                           reason, reviewer, decision_comment, created_at, decided_at
                    FROM approval_tickets
                    WHERE ticket_id = ?
                    """,
                    (clean_id,),
                ).fetchone()

        if row is None:
            logger.warning("查询 HITL 审批工单失败：工单不存在 ticket_id=%s", clean_id)
            raise AuditStoreError(f"未找到审批工单: '{clean_id}'")

        return self._row_to_ticket_dict(row)

    def list_tickets(
        self,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """查询 HITL 人工审批工单列表（支持按 `pending` / `approved` / `rejected` 状态过滤）。"""
        valid_limit = _require_positive_int(limit, "limit")
        clean_status: str | None = None
        if status is not None:
            clean_status = _require_non_empty_str(status, "status").lower()
            if clean_status not in VALID_TICKET_STATUSES:
                raise AuditStoreError(
                    f"非法的工单筛选状态 '{status}'，仅支持 pending/approved/rejected"
                )

        with self._lock:
            with self._connection() as conn:
                if clean_status is not None:
                    rows = conn.execute(
                        """
                        SELECT ticket_id, session_id, risk_score, risk_level, status,
                               reason, reviewer, decision_comment, created_at, decided_at
                        FROM approval_tickets
                        WHERE status = ?
                        ORDER BY created_at DESC, rowid DESC
                        LIMIT ?
                        """,
                        (clean_status, valid_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT ticket_id, session_id, risk_score, risk_level, status,
                               reason, reviewer, decision_comment, created_at, decided_at
                        FROM approval_tickets
                        ORDER BY created_at DESC, rowid DESC
                        LIMIT ?
                        """,
                        (valid_limit,),
                    ).fetchall()

        return [self._row_to_ticket_dict(r) for r in rows]

    def decide_ticket(
        self,
        ticket_id: str,
        decision: str,
        reviewer: str,
        comment: str = "",
    ) -> dict[str, Any]:
        """对 `pending` 审批工单做出 `approved` 或 `rejected` 终态裁决，并在同事务内写入 `hitl_decided` 审计事件。"""
        clean_id = _require_non_empty_str(ticket_id, "ticket_id")
        clean_decision = _require_non_empty_str(decision, "decision").lower()
        if clean_decision not in VALID_DECISIONS:
            logger.warning("HITL 审批被拒绝：非法决策枚举 ticket_id=%s", clean_id)
            raise AuditStoreError(
                f"非法审批决策 '{decision}'，仅支持 'approved' 或 'rejected'"
            )

        clean_reviewer = _require_non_empty_str(reviewer, "reviewer")
        if comment is None:
            clean_comment = ""
        elif isinstance(comment, str):
            clean_comment = comment.strip()
        else:
            raise AuditStoreError("参数 'comment' 必须为字符串")

        with self._write_transaction() as conn:
            existing = conn.execute(
                """
                SELECT ticket_id, session_id, risk_score, risk_level, status,
                       reason, reviewer, decision_comment, created_at, decided_at
                FROM approval_tickets
                WHERE ticket_id = ?
                """,
                (clean_id,),
            ).fetchone()

            if existing is None:
                logger.warning("HITL 审批被拒绝：未知工单号 ticket_id=%s", clean_id)
                raise AuditStoreError(f"未找到审批工单: '{clean_id}'")

            current_status = str(existing["status"])
            if current_status != "pending":
                logger.warning(
                    "HITL 审批被拒绝：禁止重复审批已结案工单 ticket_id=%s current_status=%s",
                    clean_id,
                    current_status,
                )
                raise AuditStoreError(
                    f"审批工单 '{clean_id}' 已结案（当前状态: {current_status}），禁止重复审批"
                )

            decided_at = _utc_now_iso()
            conn.execute(
                """
                UPDATE approval_tickets
                SET status = ?, reviewer = ?, decision_comment = ?, decided_at = ?
                WHERE ticket_id = ?
                """,
                (clean_decision, clean_reviewer, clean_comment, decided_at, clean_id),
            )

            # 在同一原子事务内向 SHA-256 审计哈希链同步追加 hitl_decided 事件
            action_label = "批准放行" if clean_decision == "approved" else "驳回拦截"
            audit_record = self._append_event_in_tx(
                conn,
                session_id=str(existing["session_id"]),
                event_type="hitl_decided",
                summary=f"人工审批工单 {clean_id} 已完成裁决：{action_label}（{clean_decision}）",
                metadata={
                    "decision": clean_decision,
                    "has_comment": bool(clean_comment),
                    "reviewer": clean_reviewer,
                    "risk_level": str(existing["risk_level"]),
                    "risk_score": float(existing["risk_score"]),
                    "ticket_id": clean_id,
                },
                timestamp=decided_at,
            )

            updated_row = conn.execute(
                """
                SELECT ticket_id, session_id, risk_score, risk_level, status,
                       reason, reviewer, decision_comment, created_at, decided_at
                FROM approval_tickets
                WHERE ticket_id = ?
                """,
                (clean_id,),
            ).fetchone()

        assert updated_row is not None
        result = self._row_to_ticket_dict(updated_row)
        logger.info(
            "HITL 审批工单已完成裁决并上链 ticket_id=%s status=%s audit_seq=%d",
            clean_id,
            clean_decision,
            audit_record["seq"],
        )
        return result

    # ==================== 行转换辅助方法 ====================

    @staticmethod
    def _row_to_event_dict(row: sqlite3.Row) -> dict[str, Any]:
        """将 `audit_events` 数据库行转换为结构化字典。"""
        raw_meta = str(row["metadata_json"])
        try:
            parsed_meta = json.loads(raw_meta)
        except ValueError:
            parsed_meta = {}
        return {
            "id": int(row["id"]),
            "seq": int(row["seq"]),
            "timestamp": str(row["timestamp"]),
            "session_id": str(row["session_id"]),
            "event_type": str(row["event_type"]),
            "summary": str(row["summary"]),
            "metadata": parsed_meta,
            "metadata_json": raw_meta,
            "prev_hash": str(row["prev_hash"]),
            "event_hash": str(row["event_hash"]),
        }

    @staticmethod
    def _row_to_ticket_dict(row: sqlite3.Row) -> dict[str, Any]:
        """将 `approval_tickets` 数据库行转换为结构化字典。"""
        return {
            "ticket_id": str(row["ticket_id"]),
            "session_id": str(row["session_id"]),
            "risk_score": float(row["risk_score"]),
            "risk_level": str(row["risk_level"]),
            "status": str(row["status"]),
            "reason": str(row["reason"]),
            "reviewer": str(row["reviewer"]) if row["reviewer"] is not None else None,
            "decision_comment": str(row["decision_comment"] or ""),
            "created_at": str(row["created_at"]),
            "decided_at": str(row["decided_at"]) if row["decided_at"] is not None else None,
        }
