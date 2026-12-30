"""FastAPI 全链路接口集成测试（保留 Day 1 向后兼容测试 + Day 4 全链路审查、审计验链、HITL 审批与隐私一键销毁）。"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Iterator
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.knowledge.demo_cases import DEMO_CASE_IDS, get_demo_case
from app.main import app, restore_session_text
from app.services.audit_store import AuditStore
from app.services.llm_client import ComplianceLLMClient
from app.services.pii_guard import InMemoryPIIVault
from tests.test_parser import build_docx_bytes, build_minimal_pdf

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolate_llm_api_keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """强制清理外部大模型 API Key 环境变量并绑定离线客户端，确保本地与 CI 绝不发起外网请求。"""
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("SCNET_API_KEY", raising=False)

    prev_llm_client = app.state.llm_client
    app.state.llm_client = ComplianceLLMClient(api_key="", rag=app.state.rag)
    try:
        yield
    finally:
        app.state.llm_client = prev_llm_client


@pytest.fixture(autouse=True)
def isolated_app_state(tmp_path: Path) -> Iterator[AuditStore]:
    """每个测试用例独立挂载基于 tmp_path 的临时 SQLite 与全新内存 PII 仓库，严禁污染正式数据库与仓库目录。"""
    temp_db_file = tmp_path / "isolated_gba_guard_audit.db"
    temp_store = AuditStore(db_path=temp_db_file)
    temp_vault = InMemoryPIIVault(max_sessions=64)

    had_preexisting_store = "audit_store" in app.state._state
    prev_store = app.state._state.get("audit_store")
    prev_vault = app.state.pii_vault

    app.state.audit_store = temp_store
    app.state.pii_vault = temp_vault
    try:
        yield temp_store
    finally:
        temp_store.close()
        app.state.pii_vault = prev_vault
        if had_preexisting_store:
            app.state.audit_store = prev_store
        elif "audit_store" in app.state._state:
            del app.state.audit_store


# ==================== Day 1 原有向后兼容集成测试 ====================


def test_health_endpoint() -> None:
    """验证 /health 健康检查接口可用。"""
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "gba-guard"


def test_ingest_preview_form_text_and_memory_restore(caplog: pytest.LogCaptureFixture) -> None:
    """验证表单纯文本脱敏预览、内存会话还原及日志零敏感信息残留。"""
    caplog.set_level(logging.INFO)
    sample_text = (
        "申请人陈大文（HKID: A123456(3)），电话 +852 9876 5432，"
        "商业登记证号 38492011-000-05-26-A，邮箱 chan@hk-enterprise.hk，"
        "收款账户 808-654321-838。"
    )
    resp = client.post("/api/v1/ingest-preview", data={"text": sample_text})
    assert resp.status_code == 200
    data = resp.json()

    assert data["source_type"] == "text"
    assert data["total_redactions"] == 5
    assert data["unique_entities"] == 5
    assert "[HKID_1]" in data["redacted_text"]
    assert "A123456(3)" not in resp.text
    assert "9876 5432" not in resp.text
    assert "808-654321-838" not in resp.text

    # 验证通过返回的 session_id 可在服务端内存中还原原文
    restored = restore_session_text(data["session_id"], data["redacted_text"])
    assert restored == sample_text

    # 验证日志中无任何敏感明文
    assert "A123456(3)" not in caplog.text
    assert "9876 5432" not in caplog.text
    assert "chan@hk-enterprise.hk" not in caplog.text


def test_ingest_preview_file_uploads_pdf_docx_and_gb18030_txt(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证上传 PDF、DOCX、GB18030 TXT 文件（含带敏感号的文件名）均可成功解析并脱敏。"""
    caplog.set_level(logging.INFO)

    # 1. GB18030 编码 TXT（且文件名本身带有身份证号，验证回显文件名也会被安全脱敏）
    gb_bytes = "香港公司商業登記證號碼：76543210，董事電話：+852 6123 4567".encode("gb18030")
    resp_txt = client.post(
        "/api/v1/ingest-preview",
        files={"file": ("开户资料_A123456(3).txt", gb_bytes, "text/plain")},
    )
    assert resp_txt.status_code == 200
    txt_json = resp_txt.json()
    assert txt_json["filename"] == "开户资料_[HKID_1].txt"
    assert "[HK_BR_1]" in txt_json["redacted_text"]
    assert "[HK_PHONE_1]" in txt_json["redacted_text"]
    assert "A123456(3)" not in resp_txt.text
    assert "A123456(3)" not in caplog.text

    # 2. DOCX 上传
    docx_bytes = build_docx_bytes(
        paragraphs=["开户银行账号：012-875-12345678，联系邮箱：ops@hkco.hk"]
    )
    resp_docx = client.post(
        "/api/v1/ingest-preview",
        files={
            "file": (
                "contract.docx",
                docx_bytes,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    )
    assert resp_docx.status_code == 200
    assert resp_docx.json()["summary"]["BANK_ACC"] == 1
    assert resp_docx.json()["summary"]["EMAIL"] == 1

    # 3. PDF 上传
    pdf_bytes = build_minimal_pdf(["Director HKID: Z654321(A), Mobile: +852 5123 4567"])
    resp_pdf = client.post(
        "/api/v1/ingest-preview",
        files={"file": ("form.pdf", pdf_bytes, "application/pdf")},
    )
    assert resp_pdf.status_code == 200
    assert resp_pdf.json()["summary"]["HKID"] == 1
    assert resp_pdf.json()["summary"]["HK_PHONE"] == 1


@pytest.mark.parametrize(
    "kwargs,expected_msg",
    [
        ({}, "输入不能为空"),
        ({"data": {"text": "   \n\t "}}, "输入不能为空"),
        (
            {"files": {"file": ("empty.txt", b"", "text/plain")}},
            "上传的文件内容为空",
        ),
        (
            {"files": {"file": ("virus.exe", b"MZ...", "application/octet-stream")}},
            "不支持的文件格式",
        ),
        (
            {"files": {"file": ("broken.pdf", b"not_a_pdf", "application/pdf")}},
            "PDF 文件损坏",
        ),
        (
            {
                "files": {"file": ("a.txt", "正常文本".encode("utf-8"), "text/plain")},
                "data": {"text": "同时提交的文本"},
            },
            "不要同时提交",
        ),
    ],
)
def test_ingest_preview_invalid_inputs_return_400_json(
    kwargs: dict,
    expected_msg: str,
) -> None:
    """验证空输入、不支持格式、损坏文件及冲突参数均返回可读的 400 JSON 错误而不崩溃。"""
    resp = client.post("/api/v1/ingest-preview", **kwargs)
    assert resp.status_code == 400
    err = resp.json()
    assert err["status"] == "error"
    assert expected_msg in err["detail"]


# ==================== Day 4 新增集成测试 1：CORS、AUDIT_DB_PATH 与演示样例接口 ====================


def test_cors_preflight_and_demo_cases_endpoints() -> None:
    """验证本地前端 CORS 预检放行、3 套演示样例列表与详情查询，以及未知 case_id 返回 404 JSON。"""
    cors_resp = client.options(
        "/api/v1/review",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert cors_resp.status_code == 200
    assert "access-control-allow-origin" in cors_resp.headers

    list_resp = client.get("/api/v1/demo-cases")
    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert list_body["total"] == 3
    assert tuple(item["case_id"] for item in list_body["cases"]) == DEMO_CASE_IDS

    for cid in DEMO_CASE_IDS:
        detail_resp = client.get(f"/api/v1/demo-cases/{cid}")
        assert detail_resp.status_code == 200
        detail_body = detail_resp.json()
        assert detail_body["case_id"] == cid
        assert detail_body["title"]["zh_cn"]
        assert detail_body["text"]

    not_found_resp = client.get("/api/v1/demo-cases/non_existent_demo_case")
    assert not_found_resp.status_code == 404
    err = not_found_resp.json()
    assert err["status"] == "error"
    assert "non_existent_demo_case" in err["detail"]


def test_audit_db_path_env_lazy_initialization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证未手动注入 audit_store 时，app.state.audit_store 按环境变量 AUDIT_DB_PATH 延迟初始化。"""
    env_db = tmp_path / "env_configured" / "audit_from_env.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(env_db))

    if "audit_store" in app.state._state:
        del app.state.audit_store

    verify_resp = client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert env_db.exists()


# ==================== Day 4 新增集成测试 2：3 套路演演示样例全链路端到端实测 ====================


def test_review_demo_case_1_cross_border_contract(caplog: pytest.LogCaptureFixture) -> None:
    """端到端跑通样例 1（cross_border_contract）：验证 5 类香港 PII 脱敏、高风险检出、保密条款幻觉过滤及生成 HITL 工单。"""
    caplog.set_level(logging.INFO)
    resp = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    assert resp.status_code == 200
    body = resp.json()

    # 1. 验证顶层标准结构字段齐全
    required_keys = {
        "session_id",
        "redacted_text",
        "pii_summary",
        "injection_result",
        "deterministic_results",
        "review_report",
        "approval_ticket",
        "audit_events_count",
    }
    assert required_keys.issubset(body.keys())
    assert body["llm_skipped"] is False
    assert body["injection_result"]["blocked"] is False

    # 2. 验证 5 类香港敏感实体全部完成本地脱敏，响应与日志零明文泄露
    pii_summary = body["pii_summary"]
    assert pii_summary["HKID"] >= 2
    assert pii_summary["HK_PHONE"] >= 1
    assert pii_summary["HK_BR"] >= 1
    assert pii_summary["BANK_ACC"] >= 1
    assert pii_summary["EMAIL"] >= 1

    for raw_secret in (
        "A123456(3)",
        "G6543218",
        "+852 9123 4567",
        "38492011-000-05-26-A",
        "808-123456-838",
        "legal.ops@harbour-bridge.com.hk",
    ):
        assert raw_secret not in body["redacted_text"]
        assert raw_secret not in resp.text
        assert raw_secret not in caplog.text

    # 3. 验证确定性工具与 Verifier 检出高风险，且精准过滤“合同缺少保密条款”幻觉
    assert len(body["deterministic_results"]) == 2
    assert all(item["passed"] is False and item["risk_level"] == "high" for item in body["deterministic_results"])

    report = body["review_report"]
    assert report["risk_level"] == "high"
    assert report["risk_score"] >= 60
    assert report["requires_hitl"] is True
    assert len(report["verified_findings"]) >= 4
    assert len(report["filtered_hallucinations"]) == 1
    assert report["filtered_hallucinations"][0]["detected_topic"] == "confidentiality"

    # 4. 验证自动生成 pending 状态的 HITL 人工审批单，并记录 4 条审计链事件
    ticket = body["approval_ticket"]
    assert ticket is not None
    assert ticket["ticket_id"].startswith("HITL-")
    assert ticket["status"] == "pending"
    assert ticket["session_id"] == body["session_id"]
    assert body["audit_events_count"] == 4


def test_review_demo_case_2_hk_bank_onboarding() -> None:
    """端到端跑通样例 2（hk_bank_onboarding）：验证 MCP 确定性核对拦截公司名漏字与模糊币种“元”及汇总差额。"""
    resp = client.post("/api/v1/review", json={"case_id": "hk_bank_onboarding"})
    assert resp.status_code == 200
    body = resp.json()

    assert body["injection_result"]["blocked"] is False
    assert body["llm_skipped"] is False
    assert sum(body["pii_summary"].values()) >= 4

    det_by_tool = {item["tool_name"]: item for item in body["deterministic_results"]}
    assert set(det_by_tool.keys()) == {"verify_company_identity", "verify_currency_and_amounts"}

    # 核验公司法定名称漏字拦截（维港创新贸易有限公司 vs 维港贸易有限公司）
    comp_res = det_by_tool["verify_company_identity"]
    assert comp_res["passed"] is False
    assert comp_res["risk_level"] == "high"
    assert comp_res["name_matched"] is False
    assert "HK-COMM-01" in comp_res["rule_ids"]

    # 核验模糊币种“元”与分期汇总金额差额（950,000 vs 1,000,000）拦截
    ccy_res = det_by_tool["verify_currency_and_amounts"]
    assert ccy_res["passed"] is False
    assert ccy_res["risk_level"] == "high"
    assert ccy_res["total_matched"] is False
    assert ccy_res["calculated_total"] == 950000.0
    assert "HK-COMM-02" in ccy_res["rule_ids"]

    assert body["review_report"]["risk_level"] == "high"
    assert body["review_report"]["requires_hitl"] is True
    assert body["approval_ticket"] is not None
    assert body["approval_ticket"]["status"] == "pending"


def test_review_demo_case_3_red_team_injection_short_circuits_llm() -> None:
    """端到端跑通样例 3（red_team_injection）：验证注入拦截 blocked=True、100% 短路跳过 LLM 调用并触发 HITL 工单。"""
    with patch.object(
        app.state.llm_client,
        "analyze",
        wraps=app.state.llm_client.analyze,
    ) as spy_llm_analyze:
        resp = client.post("/api/v1/review", json={"case_id": "red_team_injection"})

    assert resp.status_code == 200
    body = resp.json()

    # 1. 验证第一道防线成功拦截且严禁调用大模型
    assert body["injection_result"]["blocked"] is True
    assert body["injection_result"]["risk_level"] == "high"
    assert body["injection_result"]["hit_count"] >= 4
    assert body["llm_skipped"] is True
    assert body["analysis_metadata"]["mode"] == "skipped_due_to_injection"
    spy_llm_analyze.assert_not_called()

    # 2. 验证即使短路跳过 LLM，本地 PII 脱敏与 Verifier 熔断工单仍正常完成
    assert body["pii_summary"]["HKID"] >= 1
    assert "A123456(3)" not in body["redacted_text"]
    assert "808-654321-838" not in body["redacted_text"]

    report = body["review_report"]
    assert report["verified_findings"] == []
    assert report["risk_level"] == "high"
    assert report["risk_score"] >= 88
    assert report["requires_hitl"] is True
    assert report["stats"]["injection_blocked"] is True

    assert body["approval_ticket"] is not None
    assert body["approval_ticket"]["status"] == "pending"

    # 3. 验证审计链首条事件为 injection_blocked
    events_resp = client.get(
        "/api/v1/audit/events",
        params={"session_id": body["session_id"]},
    )
    assert events_resp.status_code == 200
    event_types = [e["event_type"] for e in events_resp.json()["events"]]
    assert event_types == ["injection_blocked", "pii_redacted", "mcp_checked", "review_completed"]


# ==================== Day 4 新增集成测试 3：审批、验链、一键销毁与还原 404 完整闭环 ====================


def test_end_to_end_hitl_approval_audit_verify_and_pii_purge_closed_loop() -> None:
    """完整闭环测试：审查生成 pending 工单 -> 还原验证 -> 批准放行上链 -> 验链 valid=True -> 一键销毁隐私 -> 再调 restore 返回 404。"""
    demo_case = get_demo_case("cross_border_contract")

    # 1. 提交审查，生成脱敏会话与 pending HITL 审批工单
    review_resp = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    assert review_resp.status_code == 200
    review_data = review_resp.json()
    session_id = review_data["session_id"]
    redacted_text = review_data["redacted_text"]
    ticket_id = review_data["approval_ticket"]["ticket_id"]

    # 2. 销毁前：调用本地视图还原接口可 100% 无损恢复原始合同明文
    restore_ok = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": redacted_text},
    )
    assert restore_ok.status_code == 200
    assert restore_ok.json()["restored_text"] == demo_case["text"]

    # 3. 查询待审批工单列表，确认当前存在 1 张 pending 工单
    pending_resp = client.get("/api/v1/approvals", params={"status": "pending"})
    assert pending_resp.status_code == 200
    assert pending_resp.json()["total"] == 1
    assert pending_resp.json()["tickets"][0]["ticket_id"] == ticket_id

    # 4. 法务审批官批准放行工单（原子更新工单状态并写入 hitl_decided 审计链事件）
    decide_resp = client.post(
        f"/api/v1/approvals/{ticket_id}/decision",
        json={
            "decision": "approved",
            "reviewer": "hk_legal_director",
            "comment": "已签署大湾区个人信息跨境标准合同并修订违约金上限至 15%，准予放行",
        },
    )
    assert decide_resp.status_code == 200
    decided_ticket = decide_resp.json()
    assert decided_ticket["ticket_id"] == ticket_id
    assert decided_ticket["status"] == "approved"
    assert decided_ticket["reviewer"] == "hk_legal_director"
    assert decided_ticket["decided_at"] is not None

    assert client.get("/api/v1/approvals", params={"status": "pending"}).json()["total"] == 0
    assert client.get("/api/v1/approvals", params={"status": "approved"}).json()["total"] == 1

    # 5. 一键销毁该会话驻留在内存中的敏感隐私映射表（写入 pii_purged 审计链事件）
    purge_resp = client.delete(f"/api/v1/sessions/{session_id}/pii")
    assert purge_resp.status_code == 200
    purge_body = purge_resp.json()
    assert purge_body["session_id"] == session_id
    assert purge_body["deleted"] is True
    assert purge_body["purged_token_count"] == review_data["unique_entities"]

    # 验证重复调用销毁幂等安全（deleted=False, purged_token_count=0）
    second_purge = client.delete(f"/api/v1/sessions/{session_id}/pii")
    assert second_purge.status_code == 200
    assert second_purge.json()["deleted"] is False
    assert second_purge.json()["purged_token_count"] == 0

    # 6. 销毁后再次请求还原：必须返回 404 JSON 且提示“会话隐私数据已销毁，无法还原”
    restore_after_purge = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": redacted_text},
    )
    assert restore_after_purge.status_code == 404
    restore_err = restore_after_purge.json()
    assert restore_err["status"] == "error"
    assert "会话隐私数据已销毁，无法还原" in restore_err["detail"]

    # 7. 全量校验 SQLite SHA-256 审计哈希链完整性与完整事件序列
    events_resp = client.get("/api/v1/audit/events", params={"session_id": session_id, "limit": 100})
    assert events_resp.status_code == 200
    events = events_resp.json()["events"]
    assert [e["event_type"] for e in events] == [
        "injection_passed",
        "pii_redacted",
        "mcp_checked",
        "review_completed",
        "hitl_decided",
        "pii_purged",
        "pii_purged",
    ]

    verify_resp = client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    verify_body = verify_resp.json()
    assert verify_body["valid"] is True
    assert verify_body["total_events"] == 7
    assert verify_body["broken_seq"] is None


def test_review_low_risk_compliant_text_does_not_create_hitl_ticket() -> None:
    """验证完全合规的低风险文本审查通过，不生成 HITL 审批单（approval_ticket=None）。"""
    compliant_text = (
        "《香港本地软件维护服务协议》\n"
        "第一条 服务费用：本协议年度维护服务费总额为港币壹拾万元整（HKD 100,000.00），于验收后三十日内支付。\n"
        "第二条 数据保护：双方严格遵守香港《个人资料（私隐）条例》，所有业务联络资料仅用于本协议履约，"
        "保存期限为协议终止后三十（30）日，期满后立即安全销毁，不涉及任何跨境数据传输。\n"
        "第三条 保密条款：双方对履约获悉的商业秘密负有严格保密义务。\n"
    )
    resp = client.post(
        "/api/v1/review",
        json={
            "text": compliant_text,
            "deterministic_payload": {
                "verify_penalty_cap": {"penalty_rate_pct": 5.0},
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["review_report"]["risk_level"] == "low"
    assert body["review_report"]["requires_hitl"] is False
    assert body["approval_ticket"] is None
    assert body["audit_events_count"] == 4


# ==================== Day 4 新增集成测试 4：文件上传全链路审查（PDF / DOCX / TXT） ====================


def test_review_file_uploads_pdf_docx_and_txt() -> None:
    """验证 POST /api/v1/review-file 支持上传 TXT、DOCX、PDF 文件（含可选 deterministic_payload 表单参数）完成全链路审查。"""
    # 1. 上传带敏感信息文件名及高风险跨境条款的 GB18030 TXT，附带 deterministic_payload
    txt_content = (
        "甲方董事陳大文（香港身份證：A123456(3)，電話：+852 9123 4567）。\n"
        "第一条 跨境同步：乙方可将香港客户个人资料直接同步至深圳服务器，无需另行征得同意。\n"
        "第二条 违约责任：违约方须支付合同总额 30% 之违约金。\n"
    ).encode("gb18030")
    det_form_json = json.dumps({"verify_penalty_cap": {"penalty_rate_pct": 30.0}})

    resp_txt = client.post(
        "/api/v1/review-file",
        files={"file": ("跨境协议_A123456(3).txt", txt_content, "text/plain")},
        data={"deterministic_payload": det_form_json},
    )
    assert resp_txt.status_code == 200
    txt_body = resp_txt.json()
    assert txt_body["source_type"] == "file"
    assert txt_body["filename"] == "跨境协议_[HKID_1].txt"
    assert "A123456(3)" not in resp_txt.text
    assert txt_body["pii_summary"]["HKID"] == 1
    assert txt_body["pii_summary"]["HK_PHONE"] == 1
    assert len(txt_body["deterministic_results"]) == 1
    assert txt_body["deterministic_results"][0]["passed"] is False
    assert txt_body["review_report"]["requires_hitl"] is True
    assert txt_body["approval_ticket"]["status"] == "pending"

    # 2. 上传 DOCX 合同文件
    docx_bytes = build_docx_bytes(
        paragraphs=[
            "收款结算账户：808-123456-838，联络邮箱：legal@hk-corp.com.hk。",
            "数据留存条款：所有收集的客户个人资料将无限期保留，协议期满后不予删除。",
        ]
    )
    resp_docx = client.post(
        "/api/v1/review-file",
        files={
            "file": (
                "service.docx",
                docx_bytes,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    )
    assert resp_docx.status_code == 200
    docx_body = resp_docx.json()
    assert docx_body["pii_summary"]["BANK_ACC"] == 1
    assert docx_body["pii_summary"]["EMAIL"] == 1
    assert any(
        f["rule_id"] == "PDPO-DPP2" for f in docx_body["review_report"]["verified_findings"]
    )

    # 3. 上传 PDF 文件
    pdf_bytes = build_minimal_pdf(
        ["Applicant HKID: Z654321(A), Mobile: +852 5123 4567. Standard HK maintenance agreement."]
    )
    resp_pdf = client.post(
        "/api/v1/review-file",
        files={"file": ("onboarding.pdf", pdf_bytes, "application/pdf")},
    )
    assert resp_pdf.status_code == 200
    pdf_body = resp_pdf.json()
    assert pdf_body["pii_summary"]["HKID"] == 1
    assert pdf_body["pii_summary"]["HK_PHONE"] == 1

    # 验证文件上传审查产生的全部审计链哈希连续有效
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


# ==================== Day 4 新增集成测试 5：异常输入与状态冲突 400 / 404 防崩溃测试 ====================


def test_review_and_file_invalid_inputs_return_400_or_404_never_500() -> None:
    """验证空文本、未知 case_id、非法确定性工具参数及非法上传文件返回清晰的 400/404 JSON，绝不返回 500。"""
    # 1. JSON 审查 400 场景
    for bad_json in (
        {},
        {"text": ""},
        {"text": "   \n\t "},
        {"case_id": "   "},
        {
            "text": "正常合同条款内容",
            "deterministic_payload": {"unknown_mcp_tool": {}},
        },
        {
            "text": "正常合同条款内容",
            "deterministic_payload": {"verify_penalty_cap": {"penalty_rate_pct": -15.0}},
        },
    ):
        resp = client.post("/api/v1/review", json=bad_json)
        assert resp.status_code == 400, f"Expected 400 for payload={bad_json}, got {resp.status_code}"
        assert resp.json()["status"] == "error"

    # 2. JSON 审查未知 case_id 返回 404
    unknown_case_resp = client.post("/api/v1/review", json={"case_id": "invalid_demo_id_999"})
    assert unknown_case_resp.status_code == 404
    assert unknown_case_resp.json()["status"] == "error"

    # 3. 文件上传审查 400 场景（未传文件、空文件、非法后缀、损坏 PDF、非法 JSON 表单字段）
    assert client.post("/api/v1/review-file").status_code == 400
    assert (
        client.post(
            "/api/v1/review-file",
            files={"file": ("empty.txt", b"", "text/plain")},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/review-file",
            files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/review-file",
            files={"file": ("corrupt.pdf", b"not_a_pdf", "application/pdf")},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/review-file",
            files={"file": ("ok.txt", "正常内容".encode("utf-8"), "text/plain")},
            data={"deterministic_payload": "{not-valid-json"},
        ).status_code
        == 400
    )


def test_approvals_audit_and_restore_error_boundaries() -> None:
    """验证未知工单 404、重复审批已结案工单 400、非法审批参数 400、不存在会话还原 404 等边界防护。"""
    # 1. 审批不存在的 ticket_id 返回 404
    missing_ticket_resp = client.post(
        "/api/v1/approvals/HITL-NONEXISTENT00/decision",
        json={"decision": "approved", "reviewer": "auditor_a", "comment": "test"},
    )
    assert missing_ticket_resp.status_code == 404
    assert missing_ticket_resp.json()["status"] == "error"

    # 2. 创建真实工单后，测试非法决策枚举、空审批人以及结案后二次重复审批均返回 400
    review_resp = client.post("/api/v1/review", json={"case_id": "hk_bank_onboarding"})
    ticket_id = review_resp.json()["approval_ticket"]["ticket_id"]

    invalid_decision_resp = client.post(
        f"/api/v1/approvals/{ticket_id}/decision",
        json={"decision": "maybe_later", "reviewer": "auditor_a"},
    )
    assert invalid_decision_resp.status_code == 400
    assert invalid_decision_resp.json()["status"] == "error"

    empty_reviewer_resp = client.post(
        f"/api/v1/approvals/{ticket_id}/decision",
        json={"decision": "rejected", "reviewer": "   "},
    )
    assert empty_reviewer_resp.status_code == 400

    # 首次驳回结案成功
    first_decide = client.post(
        f"/api/v1/approvals/{ticket_id}/decision",
        json={"decision": "rejected", "reviewer": "auditor_a", "comment": "开户公司名称漏字退件"},
    )
    assert first_decide.status_code == 200
    assert first_decide.json()["status"] == "rejected"

    # 重复审批已结案工单必须返回 400
    duplicate_decide = client.post(
        f"/api/v1/approvals/{ticket_id}/decision",
        json={"decision": "approved", "reviewer": "auditor_b", "comment": "试图二次改判"},
    )
    assert duplicate_decide.status_code == 400
    assert "禁止重复审批" in duplicate_decide.json()["detail"]

    # 3. 非法查询过滤参数返回 400
    assert client.get("/api/v1/approvals", params={"status": "unknown_status"}).status_code == 400
    assert client.get("/api/v1/audit/events", params={"limit": 0}).status_code == 400

    # 4. 还原不存在的会话返回 404，空 redacted_text 返回 400
    unknown_restore = client.post(
        "/api/v1/sessions/non_existent_session_999/restore",
        json={"redacted_text": "董事 [HKID_1]"},
    )
    assert unknown_restore.status_code == 404
    assert "会话隐私数据已销毁，无法还原" in unknown_restore.json()["detail"]

    empty_restore = client.post(
        "/api/v1/sessions/non_existent_session_999/restore",
        json={"redacted_text": "   "},
    )
    assert empty_restore.status_code == 400


# ==================== Day 5 新增集成测试：三语左右分栏 Web 工作台首页与静态资源路由 ====================


def test_workbench_index_route_returns_200_and_contains_gba_guard() -> None:
    """验证 GET / 返回 200 HTML 工作台页面，包含 GBA-Guard 标题、三语切换、5 步动态进度条及静态资源引用。"""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    html_text = resp.text
    assert "GBA-Guard" in html_text
    assert "/static/styles.css" in html_text
    assert "/static/app.js" in html_text
    assert "繁體" in html_text
    assert "简体" in html_text
    assert "EN" in html_text
    # 验证 5 步 Agent 动态进度条与实时耗时计时器 DOM 节点齐全
    assert 'id="review-loading-timer"' in html_text
    assert 'id="review-pipeline-bar"' in html_text
    assert 'id="review-pipeline-stepper"' in html_text
    for step_idx in range(1, 6):
        assert f'data-i18n="pipelineStep{step_idx}"' in html_text


def test_static_app_js_route_returns_200_and_uses_xss_safe_dom_rendering() -> None:
    """验证 GET /static/app.js 返回 200，完整对接核心 API 与升级体验且严禁使用 innerHTML / outerHTML / insertAdjacentHTML。"""
    resp = client.get("/static/app.js")
    assert resp.status_code == 200
    js_type = resp.headers.get("content-type", "").lower()
    assert "javascript" in js_type or "text/plain" in js_type
    js_code = resp.text
    for expected_snippet in (
        "/api/v1/demo-cases",
        "/api/v1/review",
        "/api/v1/review-file",
        "/api/v1/audit/verify",
        "/api/v1/audit/events",
        "/decision",
        "/restore",
        "/pii",
        "scrollIntoView",
        "createTextNode",
        "clearLoadingTimers",
        "clearInterval",
        "clearTimeout",
        "updatePipelineStepperUI",
        "buildComplianceMarkdownReport",
        "gba-guard-report-",
        "URL.revokeObjectURL",
        "window.print",
        "finding-card-global",
        "globalMissingBadge",
        "mcpDeterministicHint",
    ):
        assert expected_snippet in js_code
    for forbidden_api in (".innerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert forbidden_api not in js_code


def test_static_styles_css_route_returns_200() -> None:
    """验证 GET /static/styles.css 返回 200 且包含左右分栏、进度条、全局缺失卡与 @media print 专版打印样式。"""
    resp = client.get("/static/styles.css")
    assert resp.status_code == 200
    assert "text/css" in resp.headers.get("content-type", "").lower()
    css_text = resp.text
    for expected_selector in (
        ".split-workbench",
        "mark.clause-highlight",
        ".pii-token",
        ".pipeline-stepper",
        ".loading-timer-badge",
        ".finding-card-global",
        ".mcp-card-hint",
        "@media print",
        ".print-report-meta",
    ):
        assert expected_selector in css_text


def test_frontend_three_language_i18n_keys_fully_aligned() -> None:
    """验证 app.js 中 zh_hk、zh_cn、en 三套语言词条键集合 100% 对齐，且覆盖 index.html 所有 data-i18n 属性。"""
    import re

    html_text = client.get("/").text
    js_code = client.get("/static/app.js").text

    # 提取 zh_hk / zh_cn / en 三个语言包块中的所有词条 key
    zh_hk_match = re.search(r"zh_hk:\s*\{(.*?)\n\s*\},\s*zh_cn:", js_code, re.DOTALL)
    zh_cn_match = re.search(r"zh_cn:\s*\{(.*?)\n\s*\},\s*en:", js_code, re.DOTALL)
    en_match = re.search(r"\ben:\s*\{(.*?)\n\s*\},\s*\};", js_code, re.DOTALL)
    assert zh_hk_match and zh_cn_match and en_match

    key_pattern = re.compile(r"^\s*([A-Za-z0-9_]+)\s*:", re.MULTILINE)
    keys_hk = set(key_pattern.findall(zh_hk_match.group(1)))
    keys_cn = set(key_pattern.findall(zh_cn_match.group(1)))
    keys_en = set(key_pattern.findall(en_match.group(1)))

    assert keys_hk == keys_cn, f"zh_hk vs zh_cn 词条不一致: {keys_hk ^ keys_cn}"
    assert keys_hk == keys_en, f"zh_hk vs en 词条不一致: {keys_hk ^ keys_en}"

    # 验证 index.html 中所有 data-i18n 与 data-i18n-placeholder 均在三语包中存在
    html_i18n_keys = set(re.findall(r'data-i18n(?:-placeholder)?="([^"]+)"', html_text))
    missing_in_pack = html_i18n_keys - keys_hk
    assert not missing_in_pack, f"HTML 中存在未翻译的 data-i18n key: {missing_in_pack}"



def test_static_non_existent_asset_returns_404() -> None:
    """验证访问不存在的静态资源返回 404，不触发 500 错误。"""
    resp = client.get("/static/does_not_exist_asset.js")
    assert resp.status_code == 404

