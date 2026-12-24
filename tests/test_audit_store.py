"""SQLite SHA-256 防篡改审计链与 HITL 人工审批单存储模块（app/services/audit_store.py）单元测试。

覆盖五大核心验收场景：
1. 连续写入多条审计事件后 verify_chain() 返回 valid=True、链首 prev_hash 为 GENESIS、哈希确定性计算与日志零敏感明文；
2. 原生 sqlite3 直接篡改测试（篡改中间行 summary、篡改 metadata_json、篡改单行并伪造当行哈希、恶意删除中间行），verify_chain() 均返回 valid=False 并精准定位 broken_seq；
3. HITL 人工审批工单完整生命周期（创建 pending -> 查询/状态过滤 -> 批准 approved 与驳回 rejected -> 同事务自动追加 hitl_decided 审计链事件）；
4. 异常输入与重复审批拦截（空事件类型、非法审批决策、未知 ticket_id、对已结案工单二次审批均抛出 AuditStoreError）；
5. 空库验链、按 session_id 筛选查询与多线程并发写链一致性测试。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import logging
from pathlib import Path
import sqlite3

import pytest

from app.services.audit_store import (
    GENESIS_HASH,
    AuditStore,
    AuditStoreError,
    compute_event_hash,
)


# ==================== 第一组：正常哈希链连续写入、GENESIS 校验与日志零明文 ====================


def test_append_events_and_verify_valid_genesis_chain(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证自动创建父目录、多事件连续哈希衔接、首条为 GENESIS、哈希公式确定性及日志零明文。"""
    caplog.set_level(logging.DEBUG)
    db_file = tmp_path / "nested_dir" / "gba_guard_audit.db"
    store = AuditStore(db_path=db_file)

    assert db_file.exists()

    secret_summary_note = "机密审查摘要_严禁出现在日志_8899"
    e1 = store.append_event(
        session_id="sess_001",
        event_type="pii_redacted",
        summary=secret_summary_note,
        metadata={"HKID": 2, "HK_BR": 1},
    )
    e2 = store.append_event(
        session_id="sess_001",
        event_type="rag_retrieved",
        summary="命中 3 条香港合规规则",
        metadata={"top_rules": ["HK-COMM-01", "HK-EO-468"], "count": 3},
    )
    e3 = store.append_event(
        session_id="sess_001",
        event_type="mcp_checked",
        summary="完成确定性币种与违约金核对",
        metadata={"passed": False, "risk_level": "high"},
    )
    e4 = store.append_event(
        session_id="sess_001",
        event_type="pii_purged",
        summary="内存脱敏会话映射表已销毁",
    )

    # 1. 验证链序号递增及 prev_hash 首尾咬合
    assert e1["seq"] == 1
    assert e1["prev_hash"] == GENESIS_HASH
    assert e2["seq"] == 2 and e2["prev_hash"] == e1["event_hash"]
    assert e3["seq"] == 3 and e3["prev_hash"] == e2["event_hash"]
    assert e4["seq"] == 4 and e4["prev_hash"] == e3["event_hash"]

    # 2. 验证 SHA-256 计算公式与 sort_keys=True 确定性一致
    expected_e2_hash = compute_event_hash(
        seq=e2["seq"],
        timestamp=e2["timestamp"],
        session_id=e2["session_id"],
        event_type=e2["event_type"],
        summary=e2["summary"],
        metadata_json='{"count":3,"top_rules":["HK-COMM-01","HK-EO-468"]}',
        prev_hash=e1["event_hash"],
    )
    assert e2["event_hash"] == expected_e2_hash

    # 3. 验证全链核验通过
    report = store.verify_chain()
    assert report["valid"] is True
    assert report["total_events"] == 4
    assert report["broken_seq"] is None
    assert report["broken_index"] is None
    assert report["head_hash"] == e4["event_hash"]

    # 4. 验证日志绝不打印摘要或业务敏感正文
    assert secret_summary_note not in caplog.text


# ==================== 第二组：原生 sqlite3 直接篡改单行后的验链定位实测 ====================


def test_tamper_detection_on_direct_sqlite_update_and_delete(tmp_path: Path) -> None:
    """用原生 sqlite3 直接修改中间行 summary / metadata_json、伪造单行哈希或删行，验证精准定位 broken_seq。"""
    db_file = tmp_path / "tamper_test.db"
    store = AuditStore(db_path=db_file)

    store.append_event("sess_a", "pii_redacted", "完成本地脱敏", {"entities": 3})
    e2 = store.append_event("sess_a", "mcp_checked", "检出违约金 35% 高风险", {"penalty_pct": 35.0})
    store.append_event("sess_a", "review_completed", "触发高风险人工复核熔断", {"risk_score": 88})
    store.append_event("sess_a", "pii_purged", "清理内存映射表", {"purged": True})

    assert store.verify_chain()["valid"] is True

    # 场景 A：直接用原生 sqlite3 篡改第 2 行（seq=2）的 summary
    with sqlite3.connect(db_file) as raw_conn:
        raw_conn.execute(
            "UPDATE audit_events SET summary = '检出违约金 5% 低风险通过' WHERE seq = 2"
        )
        raw_conn.commit()

    tampered_report_a = store.verify_chain()
    assert tampered_report_a["valid"] is False
    assert tampered_report_a["total_events"] == 4
    assert tampered_report_a["broken_seq"] == 2
    assert tampered_report_a["broken_index"] == 2
    assert "篡改" in tampered_report_a["reason"]

    # 恢复第 2 行 summary 后，改为篡改第 3 行（seq=3）的 metadata_json
    with sqlite3.connect(db_file) as raw_conn:
        raw_conn.execute(
            "UPDATE audit_events SET summary = ? WHERE seq = 2",
            (e2["summary"],),
        )
        raw_conn.execute(
            "UPDATE audit_events SET metadata_json = '{\"risk_score\":5}' WHERE seq = 3"
        )
        raw_conn.commit()

    tampered_report_b = store.verify_chain()
    assert tampered_report_b["valid"] is False
    assert tampered_report_b["broken_seq"] == 3

    # 场景 C：进阶攻击——攻击者篡改 seq=2 内容并重算更新了 seq=2 的 event_hash，但未重算下游链，必须在 seq=3 检出断链
    fake_summary = "伪造无风险摘要并重算当行哈希"
    forged_e2_hash = compute_event_hash(
        seq=e2["seq"],
        timestamp=e2["timestamp"],
        session_id=e2["session_id"],
        event_type=e2["event_type"],
        summary=fake_summary,
        metadata_json=e2["metadata_json"],
        prev_hash=e2["prev_hash"],
    )
    with sqlite3.connect(db_file) as raw_conn:
        raw_conn.execute(
            "UPDATE audit_events SET summary = ?, event_hash = ? WHERE seq = 2",
            (fake_summary, forged_e2_hash),
        )
        raw_conn.commit()

    tampered_report_c = store.verify_chain()
    assert tampered_report_c["valid"] is False
    assert tampered_report_c["broken_seq"] == 3
    assert "prev_hash" in tampered_report_c["reason"]

    # 场景 D：直接物理删除第 2 行（seq=2），验链必须精准指出缺失的 seq=2
    with sqlite3.connect(db_file) as raw_conn:
        raw_conn.execute("DELETE FROM audit_events WHERE seq = 2")
        raw_conn.commit()

    tampered_report_d = store.verify_chain()
    assert tampered_report_d["valid"] is False
    assert tampered_report_d["broken_seq"] == 2


# ==================== 第三组：HITL 人工审批工单完整生命周期与审计链联动 ====================


def test_hitl_ticket_lifecycle_and_auto_audit_event_sync() -> None:
    """验证创建 pending 工单、查询筛选、批准/驳回终态流转，以及自动同步写入 hitl_decided 审计链事件。"""
    store = AuditStore(db_path=":memory:")
    store.append_event("sess_hk_01", "review_completed", "高风险开户合同触发 HITL 熔断", {"score": 85})

    t_approve = store.create_ticket(
        session_id="sess_hk_01",
        risk_score=85.5,
        risk_level="high",
        reason="开户申请表公司名与商业登记证不一致，触发人工审批拦截",
    )
    t_reject = store.create_ticket(
        session_id="sess_hk_02",
        risk_score=92.0,
        risk_level="high",
        reason="检测到跨境违约金高达 35% 且缺强积金条款",
    )

    assert t_approve["ticket_id"].startswith("HITL-")
    assert t_approve["status"] == "pending"
    assert t_approve["reviewer"] is None
    assert t_approve["decided_at"] is None

    # 查询单张与按状态筛选待审工单
    fetched = store.get_ticket(t_approve["ticket_id"])
    assert fetched["ticket_id"] == t_approve["ticket_id"]
    pending_list = store.list_tickets(status="pending")
    assert len(pending_list) == 2

    # 1. 批准第一张工单
    decided_ok = store.decide_ticket(
        ticket_id=t_approve["ticket_id"],
        decision="approved",
        reviewer="hk_compliance_lead",
        comment="客户已补充董事会更正决议，核验无误准予放行",
    )
    assert decided_ok["status"] == "approved"
    assert decided_ok["reviewer"] == "hk_compliance_lead"
    assert "准予放行" in decided_ok["decision_comment"]
    assert decided_ok["decided_at"] is not None

    # 2. 驳回第二张工单
    decided_no = store.decide_ticket(
        ticket_id=t_reject["ticket_id"],
        decision="rejected",
        reviewer="gba_legal_reviewer",
        comment="违约金超出香港普通法上限，退回重拟",
    )
    assert decided_no["status"] == "rejected"
    assert decided_no["reviewer"] == "gba_legal_reviewer"

    # 验证各状态工单列表准确
    assert len(store.list_tickets(status="pending")) == 0
    assert len(store.list_tickets(status="approved")) == 1
    assert len(store.list_tickets(status="rejected")) == 1

    # 验证两次审批动作均自动写入了 hitl_decided 审计链事件，且哈希链整体有效
    all_events = store.list_events()
    assert len(all_events) == 3
    hitl_events = [e for e in all_events if e["event_type"] == "hitl_decided"]
    assert len(hitl_events) == 2
    assert hitl_events[0]["metadata"]["ticket_id"] == t_approve["ticket_id"]
    assert hitl_events[0]["metadata"]["decision"] == "approved"
    assert hitl_events[1]["metadata"]["ticket_id"] == t_reject["ticket_id"]
    assert hitl_events[1]["metadata"]["decision"] == "rejected"

    chain_status = store.verify_chain()
    assert chain_status["valid"] is True
    assert chain_status["total_events"] == 3
    store.close()


# ==================== 第四组：异常参数、未知工单与禁止重复审批保护 ====================


def test_audit_and_ticket_error_guards() -> None:
    """验证空事件类型、非法审批决策、不存在的 ticket_id 及重复审批已结案工单均抛出 AuditStoreError。"""
    assert issubclass(AuditStoreError, ValueError)
    store = AuditStore(db_path=":memory:")

    # 1. 审计事件异常参数拦截
    with pytest.raises(AuditStoreError, match="event_type"):
        store.append_event(session_id="s1", event_type="   ", summary="摘要")
    with pytest.raises(AuditStoreError, match="session_id"):
        store.append_event(session_id="", event_type="pii_redacted", summary="摘要")
    with pytest.raises(AuditStoreError, match="summary"):
        store.append_event(session_id="s1", event_type="pii_redacted", summary="")
    with pytest.raises(AuditStoreError, match="metadata"):
        store.append_event("s1", "pii_redacted", "摘要", metadata=["not_a_dict"])  # type: ignore[arg-type]

    # 2. 工单创建与查询异常拦截
    with pytest.raises(AuditStoreError, match="risk_score"):
        store.create_ticket("s1", -5, "high", "原因")
    with pytest.raises(AuditStoreError, match="risk_score"):
        store.create_ticket("s1", True, "high", "原因")  # type: ignore[arg-type]
    with pytest.raises(AuditStoreError, match="risk_level"):
        store.create_ticket("s1", 80, "critical_unknown", "原因")
    with pytest.raises(AuditStoreError, match="未找到审批工单"):
        store.get_ticket("HITL-DOES-NOT-EXIST")
    with pytest.raises(AuditStoreError, match="未找到审批工单"):
        store.decide_ticket("HITL-DOES-NOT-EXIST", "approved", "reviewer_1")

    # 3. 非法审批决策与已结案工单重复审批拦截
    ticket = store.create_ticket("s1", 78.0, "high", "触发高风险复核")
    tid = ticket["ticket_id"]

    with pytest.raises(AuditStoreError, match="非法审批决策"):
        store.decide_ticket(tid, "pending", "reviewer_1")
    with pytest.raises(AuditStoreError, match="非法审批决策"):
        store.decide_ticket(tid, "pass", "reviewer_1")
    with pytest.raises(AuditStoreError, match="reviewer"):
        store.decide_ticket(tid, "approved", "   ")

    # 首次审批成功结案
    store.decide_ticket(tid, "approved", "reviewer_1", "首次审批通过")
    events_count_after_first = len(store.list_events())
    assert events_count_after_first == 1

    # 二次重复审批（无论是再次批准还是改判驳回）必须抛出 AuditStoreError，且绝不污染审计链
    with pytest.raises(AuditStoreError, match="禁止重复审批"):
        store.decide_ticket(tid, "approved", "reviewer_2", "试图二次批准")
    with pytest.raises(AuditStoreError, match="禁止重复审批"):
        store.decide_ticket(tid, "rejected", "reviewer_2", "试图事后推翻")

    assert len(store.list_events()) == events_count_after_first
    assert store.get_ticket(tid)["status"] == "approved"
    store.close()


# ==================== 第五组：空库验链、按 session_id 过滤与并发写链测试 ====================


def test_empty_chain_verification_session_filtering_and_thread_safety(tmp_path: Path) -> None:
    """验证空数据库验链通过、按 session_id 精确筛选事件及多线程并发追加事件哈希链不断裂。"""
    db_file = tmp_path / "concurrent_audit.db"
    store = AuditStore(db_path=db_file)

    # 1. 空库验链与空列表查询
    empty_report = store.verify_chain()
    assert empty_report["valid"] is True
    assert empty_report["total_events"] == 0
    assert empty_report["broken_seq"] is None
    assert empty_report["head_hash"] == GENESIS_HASH
    assert store.list_events() == []

    # 2. 多会话交错写入并按 session_id 筛选
    store.append_event("session_alpha", "pii_redacted", "Alpha 脱敏完成")
    store.append_event("session_beta", "injection_blocked", "Beta 拦截注入攻击")
    store.append_event("session_alpha", "review_completed", "Alpha 审查完成")

    alpha_events = store.list_events(session_id="session_alpha")
    beta_events = store.list_events(session_id="session_beta")
    assert [e["event_type"] for e in alpha_events] == ["pii_redacted", "review_completed"]
    assert [e["event_type"] for e in beta_events] == ["injection_blocked"]
    assert len(store.list_events(limit=2)) == 2

    # 3. 多线程并发追加 12 条审计事件，验证排他事务与锁确保链序号无冲突、哈希全链有效
    def _worker(idx: int) -> int:
        rec = store.append_event(
            session_id=f"concurrent_sess_{idx % 3}",
            event_type="mcp_checked",
            summary=f"并发确定性校验完成 #{idx}",
            metadata={"worker": idx},
        )
        return rec["seq"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        seqs = list(pool.map(_worker, range(12)))

    assert sorted(seqs) == list(range(4, 16))
    final_report = store.verify_chain()
    assert final_report["valid"] is True
    assert final_report["total_events"] == 15
