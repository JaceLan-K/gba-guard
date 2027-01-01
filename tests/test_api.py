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
    vault_token = review_data["vault_token"]
    vault_headers = {"X-Vault-Token": vault_token}
    redacted_text = review_data["redacted_text"]
    ticket_id = review_data["approval_ticket"]["ticket_id"]

    # 2. 销毁前：携带合法 X-Vault-Token 调用本地视图还原接口可 100% 无损恢复原始合同明文
    restore_ok = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": redacted_text},
        headers=vault_headers,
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
    purge_resp = client.delete(f"/api/v1/sessions/{session_id}/pii", headers=vault_headers)
    assert purge_resp.status_code == 200
    purge_body = purge_resp.json()
    assert purge_body["session_id"] == session_id
    assert purge_body["deleted"] is True
    assert purge_body["purged_token_count"] == review_data["unique_entities"]

    # 验证重复调用销毁幂等安全（deleted=False, purged_token_count=0）
    second_purge = client.delete(f"/api/v1/sessions/{session_id}/pii", headers=vault_headers)
    assert second_purge.status_code == 200
    assert second_purge.json()["deleted"] is False
    assert second_purge.json()["purged_token_count"] == 0

    # 6. 销毁后再次请求还原：必须返回 404 JSON 且提示“会话隐私数据已销毁，无法还原”
    restore_after_purge = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": redacted_text},
        headers=vault_headers,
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
    review_body = review_resp.json()
    ticket_id = review_body["approval_ticket"]["ticket_id"]
    valid_sid = review_body["session_id"]
    valid_vault_headers = {"X-Vault-Token": review_body["vault_token"]}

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

    # 4. 未授权或未知会话还原返回 403，合法 token 下空 redacted_text 返回 400、已销毁会话返回 404
    unknown_restore = client.post(
        "/api/v1/sessions/non_existent_session_999/restore",
        json={"redacted_text": "董事 [HKID_1]"},
        headers=valid_vault_headers,
    )
    assert unknown_restore.status_code == 403

    empty_restore = client.post(
        f"/api/v1/sessions/{valid_sid}/restore",
        json={"redacted_text": "   "},
        headers=valid_vault_headers,
    )
    assert empty_restore.status_code == 400

    app.state.pii_vault.delete(valid_sid)
    purged_restore = client.post(
        f"/api/v1/sessions/{valid_sid}/restore",
        json={"redacted_text": "董事 [HKID_1]"},
        headers=valid_vault_headers,
    )
    assert purged_restore.status_code == 404
    assert "会话隐私数据已销毁，无法还原" in purged_restore.json()["detail"]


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


# ==================== T06 专项回归单测：跨案例切换与新上传文件状态清空隔离 ====================


def test_t06_frontend_det_payload_state_cleared_on_case_switch_and_new_file_upload(
    tmp_path: Path,
) -> None:
    """验证 T06 前端状态隔离：载入案例 A 后直接上传合同 B、切换演示卡片或清空文本时，绝不残留旧 deterministic_payload。"""
    import shutil
    import subprocess

    html_text = client.get("/").text
    js_code = client.get("/static/app.js").text

    # 1. 静态门禁：确保状态清空与来源隔离钩子齐全
    for required_guard in (
        "clearDeterministicPayloadEditor",
        "resetManualIntakeIsolation",
        "loadedEditorCaseId",
        "detPayloadOrigin",
        "detPayloadConsumed",
        "canAttachFreshManualDet",
    ):
        assert required_guard in js_code

    node_bin = shutil.which("node")
    if not node_bin:
        return

    # 2. 动态 DOM 执行验证（零网络纯内存桩驱动真实 index.html + app.js）
    demo_cases_payload = client.get("/api/v1/demo-cases").json()
    html_file = tmp_path / "index.html"
    js_file = tmp_path / "app.js"
    cases_file = tmp_path / "demo_cases.json"
    runner_file = tmp_path / "t06_dom_harness.mjs"

    html_file.write_text(html_text, encoding="utf-8")
    js_file.write_text(js_code, encoding="utf-8")
    cases_file.write_text(json.dumps(demo_cases_payload, ensure_ascii=False), encoding="utf-8")

    runner_file.write_text(
        """
import fs from "node:fs";
import vm from "node:vm";

const [htmlPath, jsPath, casesPath] = process.argv.slice(2);
const html = fs.readFileSync(htmlPath, "utf-8");
const jsCode = fs.readFileSync(jsPath, "utf-8");
const demoCasesData = JSON.parse(fs.readFileSync(casesPath, "utf-8"));

class FakeClassList {
  constructor(el) { this._el = el; }
  _set() { return new Set((this._el.className || "").split(/\\s+/).filter(Boolean)); }
  _sync(s) { this._el.className = Array.from(s).join(" "); }
  add(...t) { const s = this._set(); t.forEach((x) => x && s.add(x)); this._sync(s); }
  remove(...t) { const s = this._set(); t.forEach((x) => s.delete(x)); this._sync(s); }
  contains(t) { return this._set().has(t); }
  toggle(t, f) {
    const s = this._set();
    const on = f !== undefined ? Boolean(f) : !s.has(t);
    if (on) s.add(t); else s.delete(t);
    this._sync(s);
    return on;
  }
}

const idRegistry = new Map();
class FakeNode {
  constructor(tag) {
    this.tagName = tag ? tag.toUpperCase() : "#NODE";
    this.id = "";
    this.className = "";
    this.classList = new FakeClassList(this);
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.value = "";
    this.files = [];
    this._text = "";
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() {
    if (this.tagName === "#TEXT") return this._text;
    return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text;
  }
  set textContent(v) { this.children = []; this._text = String(v ?? ""); }
  setAttribute(k, v) {
    const sv = String(v);
    this.attributes.set(k, sv);
    if (k === "id") { this.id = sv; idRegistry.set(sv, this); }
    else if (k === "class") { this.className = sv; }
    else if (k.startsWith("data-")) {
      this.dataset[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = sv;
    }
  }
  getAttribute(k) {
    if (k === "id") return this.id || null;
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  appendChild(child) {
    if (!child) return child;
    if (child.tagName === "#FRAGMENT") {
      for (const c of [...child.children]) this.appendChild(c);
      child.children = [];
      return child;
    }
    child.parentNode = this;
    this.children.push(child);
    if (child.id) idRegistry.set(child.id, child);
    return child;
  }
  removeChild(child) {
    const i = this.children.indexOf(child);
    if (i >= 0) { this.children.splice(i, 1); child.parentNode = null; }
    return child;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatchEvent(ev) {
    for (const fn of (this.listeners.get(ev.type) || [])) fn.call(this, ev);
  }
  click() { this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} }); }
  focus() {}
  select() {}
  scrollIntoView() {}
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (!n || n.tagName.startsWith("#")) return false;
      if (sel.startsWith(".")) return n.classList.contains(sel.slice(1));
      if (sel === "[data-i18n]") return n.attributes.has("data-i18n");
      if (sel === "[data-i18n-placeholder]") return n.attributes.has("data-i18n-placeholder");
      return n.tagName === sel.toUpperCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
}

const rootEl = new FakeNode("html");
const bodyEl = new FakeNode("body");
rootEl.appendChild(bodyEl);
for (const m of html.matchAll(/<([a-zA-Z0-9]+)\\s+([^>]*?)>/g)) {
  const n = new FakeNode(m[1]);
  for (const am of m[2].matchAll(/([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g)) {
    if (am[1] === "hidden") n.hidden = true;
    else if (am[1] === "disabled") n.disabled = true;
    else n.setAttribute(am[1], am[2] ?? "");
  }
  bodyEl.appendChild(n);
}

const reviewFileForms = [];
async function mockFetch(path, options = {}) {
  const p = String(path);
  let bodyPayload = {};
  if (p === "/api/v1/demo-cases") {
    bodyPayload = demoCasesData;
  } else if (p.startsWith("/api/v1/audit/verify")) {
    bodyPayload = { valid: true, total_events: 3, head_hash: "abc", broken_seq: null };
  } else if (p.startsWith("/api/v1/audit/events")) {
    bodyPayload = { total: 0, events: [] };
  } else if (p === "/api/v1/review-file" || p === "/api/v1/review") {
    if (p === "/api/v1/review-file" && options.body instanceof FormData) {
      const fields = {};
      for (const [k, v] of options.body.entries()) {
        fields[k] = typeof v === "string" ? v : v.name;
      }
      reviewFileForms.push(fields);
    }
    bodyPayload = {
      session_id: "sess_test_001",
      source_type: p === "/api/v1/review-file" ? "file" : "demo_case",
      redacted_text: "Contract B HKD 500,000.00",
      pii_summary: {},
      total_redactions: 0,
      unique_entities: 0,
      injection_result: { blocked: false, risk_level: "none", hit_count: 0, findings: [] },
      deterministic_results: [],
      llm_skipped: false,
      analysis_metadata: { mode: "fallback" },
      review_report: {
        risk_score: 0,
        risk_level: "low",
        requires_hitl: false,
        hitl_reasons: [],
        verified_findings: [],
        filtered_hallucinations: [],
        summary: "ok",
      },
      approval_ticket: null,
      audit_events_count: 3,
    };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    json: async () => bodyPayload,
    text: async () => JSON.stringify(bodyPayload),
  };
}

const timers = new Set();
const fakeDoc = {
  readyState: "complete",
  title: "",
  documentElement: rootEl,
  body: bodyEl,
  createElement: (t) => new FakeNode(t),
  createTextNode: (txt) => { const n = new FakeNode("#TEXT"); n._text = String(txt ?? ""); return n; },
  createDocumentFragment: () => new FakeNode("#FRAGMENT"),
  getElementById: (id) => idRegistry.get(id) || new FakeNode("div"),
  querySelectorAll: (s) => rootEl.querySelectorAll(s),
  addEventListener() {},
  execCommand: () => true,
};
const store = new Map();
vm.runInContext(jsCode, vm.createContext({
  window: {
    isSecureContext: true,
    setInterval: (fn, ms) => { const id = setInterval(fn, ms); timers.add(id); return id; },
    clearInterval: (id) => { timers.delete(id); clearInterval(id); },
    setTimeout: (fn, ms) => { const id = setTimeout(fn, ms); timers.add(id); return id; },
    clearTimeout: (id) => { timers.delete(id); clearTimeout(id); },
    requestAnimationFrame: (fn) => fn(),
    print() {},
  },
  document: fakeDoc,
  localStorage: { getItem: (k) => store.get(k) || null, setItem: (k, v) => store.set(k, String(v)) },
  navigator: { clipboard: { writeText: async () => {} } },
  performance: { now: () => 0 },
  fetch: mockFetch,
  FormData,
  File,
  Blob,
  URL,
  URLSearchParams,
  console,
}));

const tick = () => new Promise((r) => setTimeout(r, 20));
await tick();

const grid = fakeDoc.getElementById("demo-cases-grid");
const cardA = grid.children.find((c) => c.getAttribute("data-case-id") === "hk_bank_onboarding");
const cardB = grid.children.find((c) => c.getAttribute("data-case-id") === "cross_border_contract");
const loadBtnA = cardA.querySelectorAll("button")[0];
const fileInput = fakeDoc.getElementById("file-input");

// (a) 核心 T06：载入案例 A -> 直接上传合同 B -> deterministic_payload 必须被清空且不随表单发送
loadBtnA.click();
const detBeforeUpload = fakeDoc.getElementById("manual-det-json").value;
fileInput.files = [new File(["%PDF-1.4 mock B"], "contract_b_500k.pdf", { type: "application/pdf" })];
fileInput.dispatchEvent({ type: "change" });
await tick();
const detAfterUpload = fakeDoc.getElementById("manual-det-json").value;
const textAfterUpload = fakeDoc.getElementById("manual-textarea").value;
const detailsOpenAfterUpload = fakeDoc.getElementById("det-payload-details").open;

// (b) 切换演示卡片：载入案例 A -> 点击另一演示卡片运行 -> 编辑器与附加 JSON 同步清空
loadBtnA.click();
cardB.click();
await tick();
const detAfterCardSwitch = fakeDoc.getElementById("manual-det-json").value;

// (c) 清空文本按钮：载入案例 A -> 点击清空文本 -> 案例 A 绑定的 JSON 同步清空
loadBtnA.click();
fakeDoc.getElementById("btn-clear-manual").click();
const detAfterClearManual = fakeDoc.getElementById("manual-det-json").value;

// (d) 空白编辑器主动填入示例 JSON：仅对紧随其后的第 1 次文件上传生效，第 2 次文件上传自动隔离不残留
fakeDoc.getElementById("btn-fill-det-sample").click();
fileInput.files = [new File(["%PDF-1.4 custom 1"], "custom_1.pdf", { type: "application/pdf" })];
fileInput.dispatchEvent({ type: "change" });
await tick();
fileInput.files = [new File(["%PDF-1.4 custom 2"], "custom_2.pdf", { type: "application/pdf" })];
fileInput.dispatchEvent({ type: "change" });
await tick();

for (const id of timers) { clearInterval(id); clearTimeout(id); }

process.stdout.write(JSON.stringify({
  detBeforeUploadNonEmpty: detBeforeUpload.includes("declared_total"),
  detAfterUpload,
  textAfterUpload,
  detailsOpenAfterUpload,
  detAfterCardSwitch,
  detAfterClearManual,
  reviewFileForms,
}));
""",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [node_bin, str(runner_file), str(html_file), str(js_file), str(cases_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    out = json.loads(proc.stdout)

    assert out["detBeforeUploadNonEmpty"] is True
    assert out["detAfterUpload"] == ""
    assert out["textAfterUpload"] == ""
    assert out["detailsOpenAfterUpload"] is False
    assert out["detAfterCardSwitch"] == ""
    assert out["detAfterClearManual"] == ""

    # 第 1 次上传（T06 合同 B）：严禁携带案例 A 的 deterministic_payload
    assert out["reviewFileForms"][0] == {"file": "contract_b_500k.pdf"}
    # 空白编辑器下用户主动点击填入示例 JSON 后紧接的第 1 次上传允许携带，紧接的第 2 次上传自动清空不串台
    assert "deterministic_payload" in out["reviewFileForms"][1]
    assert out["reviewFileForms"][2] == {"file": "custom_2.pdf"}


def test_t06_sequential_demo_review_then_file_upload_has_no_deterministic_leakage() -> None:
    """验证后端连续会话隔离：先执行含金额差额的案例 A，再上传金额不同的空白参数 PDF 合同 B，deterministic_results 为空且审计链独立完整。"""
    # 1. 先运行案例 A（hk_bank_onboarding：总额 1,000,000 vs 分项加总 950,000，触发 2 项确定性高危红线）
    resp_a = client.post("/api/v1/review", json={"case_id": "hk_bank_onboarding"})
    assert resp_a.status_code == 200
    body_a = resp_a.json()
    assert len(body_a["deterministic_results"]) == 2
    assert body_a["review_report"]["risk_level"] == "high"
    assert body_a["review_report"]["requires_hitl"] is True

    # 2. 紧接着上传金额完全不同的虚构合规 PDF 合同 B（HKD 500,000 = 200,000 + 300,000，无 deterministic_payload）
    contract_b_pdf = build_minimal_pdf(
        [
            "HK Local Cloud Maintenance Agreement (Fictional Test Sample B)",
            "Total Fee: HKD 500,000.00 (Installment 1: HKD 200,000.00; Installment 2: HKD 300,000.00).",
            "Penalty Cap: Liquidated damages capped at 5% of total fee (HKD 25,000.00).",
            "Data Retention & Confidentiality: Retained locally in HK for 30 days then destroyed; strict NDA.",
        ]
    )
    resp_b = client.post(
        "/api/v1/review-file",
        files={"file": ("contract_b_500k.pdf", contract_b_pdf, "application/pdf")},
    )
    assert resp_b.status_code == 200
    body_b = resp_b.json()

    assert body_b["session_id"] != body_a["session_id"]
    assert body_b["source_type"] == "file"
    assert body_b["deterministic_results"] == []
    assert body_b["review_report"]["risk_score"] == 0
    assert body_b["review_report"]["risk_level"] == "low"
    assert body_b["review_report"]["requires_hitl"] is False
    assert body_b["approval_ticket"] is None
    assert body_b["audit_events_count"] == 3

    events_b = client.get(
        "/api/v1/audit/events",
        params={"session_id": body_b["session_id"]},
    ).json()["events"]
    assert [e["event_type"] for e in events_b] == [
        "injection_passed",
        "pii_redacted",
        "review_completed",
    ]
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


# ==================== PII 还原越权漏洞修复专项回归单测（X-Vault-Token + 审计 session_id 掩码） ====================


def test_restore_without_vault_token_returns_403() -> None:
    """回归测试 1：未携带 X-Vault-Token 请求头调用 restore（及 DELETE /pii）统一返回 403，严禁泄露任何明文。"""
    review_resp = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    assert review_resp.status_code == 200
    body = review_resp.json()
    session_id = body["session_id"]
    redacted_text = body["redacted_text"]

    no_token_restore = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": redacted_text},
    )
    assert no_token_restore.status_code == 403
    assert no_token_restore.json()["status"] == "error"
    assert "A123456(3)" not in no_token_restore.text

    no_token_purge = client.delete(f"/api/v1/sessions/{session_id}/pii")
    assert no_token_purge.status_code == 403
    assert no_token_purge.json()["status"] == "error"
    assert app.state.pii_vault.has_session(session_id) is True


def test_restore_with_wrong_or_cross_session_vault_token_returns_403() -> None:
    """回归测试 2：携带错误 token、空白 token 或其他会话的 vault_token 越权调用 restore / pii 统一返回 403。"""
    resp_a = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    resp_b = client.post("/api/v1/review", json={"case_id": "hk_bank_onboarding"})
    assert resp_a.status_code == 200 and resp_b.status_code == 200

    body_a = resp_a.json()
    body_b = resp_b.json()
    sid_a = body_a["session_id"]
    redacted_a = body_a["redacted_text"]
    token_b = body_b["vault_token"]
    assert body_a["vault_token"] != token_b

    for bad_token in (
        "wrong-forged-vault-token-0000000000000000",
        "",
        "   ",
        token_b,  # 跨会话 IDOR 越权尝试：拿会话 B 的合法 token 还原会话 A
    ):
        bad_restore = client.post(
            f"/api/v1/sessions/{sid_a}/restore",
            json={"redacted_text": redacted_a},
            headers={"X-Vault-Token": bad_token},
        )
        assert bad_restore.status_code == 403
        assert bad_restore.json()["status"] == "error"
        assert "A123456(3)" not in bad_restore.text

        bad_purge = client.delete(
            f"/api/v1/sessions/{sid_a}/pii",
            headers={"X-Vault-Token": bad_token},
        )
        assert bad_purge.status_code == 403
        assert app.state.pii_vault.has_session(sid_a) is True


def test_restore_with_valid_vault_token_succeeds_and_token_stays_in_memory_only(
    isolated_app_state: AuditStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """回归测试 3：携带正确 X-Vault-Token 可正常无损还原，且 vault_token 仅驻留内存（不入 SQLite 审计表/工单表、不入日志）。"""
    import sqlite3

    caplog.set_level(logging.DEBUG)
    demo_case = get_demo_case("cross_border_contract")

    review_resp = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    assert review_resp.status_code == 200
    body = review_resp.json()
    session_id = body["session_id"]
    vault_token = body["vault_token"]
    assert isinstance(vault_token, str) and len(vault_token) >= 40

    restore_resp = client.post(
        f"/api/v1/sessions/{session_id}/restore",
        json={"redacted_text": body["redacted_text"]},
        headers={"X-Vault-Token": vault_token},
    )
    assert restore_resp.status_code == 200
    assert restore_resp.json()["restored_text"] == demo_case["text"]

    # 验证 vault_token 绝不写入运行日志与 SQLite 任何持久化表
    assert vault_token not in caplog.text
    with sqlite3.connect(isolated_app_state._db_path) as conn:
        audit_dump = "\n".join(
            str(col)
            for row in conn.execute("SELECT * FROM audit_events").fetchall()
            for col in row
        )
        ticket_dump = "\n".join(
            str(col)
            for row in conn.execute("SELECT * FROM approval_tickets").fetchall()
            for col in row
        )
    assert vault_token not in audit_dump
    assert vault_token not in ticket_dump


def test_audit_events_masks_session_id_and_preserves_chain_verification() -> None:
    """回归测试 4：/api/v1/audit/events 默认截断掩码 session_id（仅保留前 8 位如 dd4acaff...，不含完整 session_id），且验链 valid=True。"""
    review_resp = client.post("/api/v1/review", json={"case_id": "cross_border_contract"})
    assert review_resp.status_code == 200
    body = review_resp.json()
    full_session_id = body["session_id"]
    vault_token = body["vault_token"]
    assert len(full_session_id) == 32
    expected_masked_sid = f"{full_session_id[:8]}..."

    # 1. 全局审计事件列表：不得出现完整 session_id 或 vault_token
    all_events_resp = client.get("/api/v1/audit/events")
    assert all_events_resp.status_code == 200
    assert full_session_id not in all_events_resp.text
    assert vault_token not in all_events_resp.text
    all_events = all_events_resp.json()["events"]
    assert len(all_events) == 4
    assert all(ev["session_id"] == expected_masked_sid for ev in all_events)

    # 2. 按完整 session_id 过滤审计事件：查询仍精确命中，但响应体顶层与事件列表同样仅返回掩码后的前 8 位
    filtered_resp = client.get("/api/v1/audit/events", params={"session_id": full_session_id})
    assert filtered_resp.status_code == 200
    assert full_session_id not in filtered_resp.text
    filtered_json = filtered_resp.json()
    assert filtered_json["session_id"] == expected_masked_sid
    assert len(filtered_json["events"]) == 4
    assert all(ev["session_id"] == expected_masked_sid for ev in filtered_json["events"])

    # 3. 确认底层 SHA-256 哈希审计链完整性核验 valid=True 不受任何破坏
    verify_resp = client.get("/api/v1/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["total_events"] == 4


def test_frontend_app_js_sends_x_vault_token_on_restore_and_purge(tmp_path: Path) -> None:
    """回归测试 5：验证前端 app.js 在内存中保存 vault_token，调用还原与销毁接口时自动附带 X-Vault-Token，且兼容掩码审计链展示。"""
    import shutil
    import subprocess

    html_text = client.get("/").text
    js_code = client.get("/static/app.js").text
    assert "X-Vault-Token" in js_code
    assert "currentVaultToken" in js_code

    node_bin = shutil.which("node")
    if not node_bin:
        return

    html_file = tmp_path / "index.html"
    js_file = tmp_path / "app.js"
    runner_file = tmp_path / "vault_token_dom_harness.mjs"

    html_file.write_text(html_text, encoding="utf-8")
    js_file.write_text(js_code, encoding="utf-8")

    runner_file.write_text(
        """
import fs from "node:fs";
import vm from "node:vm";

const [htmlPath, jsPath] = process.argv.slice(2);
const html = fs.readFileSync(htmlPath, "utf-8");
const jsCode = fs.readFileSync(jsPath, "utf-8");

class FakeClassList {
  constructor(el) { this._el = el; }
  _set() { return new Set((this._el.className || "").split(/\\s+/).filter(Boolean)); }
  _sync(s) { this._el.className = Array.from(s).join(" "); }
  add(...t) { const s = this._set(); t.forEach((x) => x && s.add(x)); this._sync(s); }
  remove(...t) { const s = this._set(); t.forEach((x) => s.delete(x)); this._sync(s); }
  contains(t) { return this._set().has(t); }
  toggle(t, f) {
    const s = this._set();
    const on = f !== undefined ? Boolean(f) : !s.has(t);
    if (on) s.add(t); else s.delete(t);
    this._sync(s);
    return on;
  }
}

const idRegistry = new Map();
class FakeNode {
  constructor(tag) {
    this.tagName = tag ? tag.toUpperCase() : "#NODE";
    this.id = "";
    this.className = "";
    this.classList = new FakeClassList(this);
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.value = "";
    this.files = [];
    this._text = "";
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() {
    if (this.tagName === "#TEXT") return this._text;
    return this.children.length ? this.children.map((c) => c.textContent).join("") : this._text;
  }
  set textContent(v) { this.children = []; this._text = String(v ?? ""); }
  setAttribute(k, v) {
    const sv = String(v);
    this.attributes.set(k, sv);
    if (k === "id") { this.id = sv; idRegistry.set(sv, this); }
    else if (k === "class") { this.className = sv; }
    else if (k.startsWith("data-")) {
      this.dataset[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = sv;
    }
  }
  getAttribute(k) {
    if (k === "id") return this.id || null;
    return this.attributes.has(k) ? this.attributes.get(k) : null;
  }
  appendChild(child) {
    if (!child) return child;
    if (child.tagName === "#FRAGMENT") {
      for (const c of [...child.children]) this.appendChild(c);
      child.children = [];
      return child;
    }
    child.parentNode = this;
    this.children.push(child);
    if (child.id) idRegistry.set(child.id, child);
    return child;
  }
  removeChild(child) {
    const i = this.children.indexOf(child);
    if (i >= 0) { this.children.splice(i, 1); child.parentNode = null; }
    return child;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatchEvent(ev) {
    for (const fn of (this.listeners.get(ev.type) || [])) fn.call(this, ev);
  }
  click() { this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} }); }
  focus() {}
  select() {}
  scrollIntoView() {}
  querySelectorAll(sel) {
    const out = [];
    const match = (n) => {
      if (!n || n.tagName.startsWith("#")) return false;
      if (sel.startsWith(".")) return n.classList.contains(sel.slice(1));
      if (sel === "[data-i18n]") return n.attributes.has("data-i18n");
      if (sel === "[data-i18n-placeholder]") return n.attributes.has("data-i18n-placeholder");
      return n.tagName === sel.toUpperCase();
    };
    const walk = (n) => { for (const c of n.children) { if (match(c)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
}

const rootEl = new FakeNode("html");
const bodyEl = new FakeNode("body");
rootEl.appendChild(bodyEl);
for (const m of html.matchAll(/<([a-zA-Z0-9]+)\\s+([^>]*?)>/g)) {
  const n = new FakeNode(m[1]);
  for (const am of m[2].matchAll(/([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g)) {
    if (am[1] === "hidden") n.hidden = true;
    else if (am[1] === "disabled") n.disabled = true;
    else n.setAttribute(am[1], am[2] ?? "");
  }
  bodyEl.appendChild(n);
}

const fullSid = "dd4acaff112233445566778899aabbcc";
const maskedSid = "dd4acaff...";
const issuedToken = "tok_secret_urlsafe_32bytes_mock_value_998877";
const capturedHeaders = {};

async function mockFetch(path, options = {}) {
  const p = String(path);
  let bodyPayload = {};
  if (p === "/api/v1/demo-cases") {
    bodyPayload = { total: 0, cases: [] };
  } else if (p.startsWith("/api/v1/audit/verify")) {
    bodyPayload = { valid: true, total_events: 1, head_hash: "abcdef1234567890abcdef", broken_seq: null };
  } else if (p.startsWith("/api/v1/audit/events")) {
    bodyPayload = {
      total: 1,
      session_id: null,
      events: [{
        seq: 1,
        timestamp: "2027-01-01T14:00:00Z",
        session_id: maskedSid,
        event_type: "review_completed",
        summary: "ok",
        prev_hash: "GENESIS",
        event_hash: "abcdef1234567890abcdef",
      }],
    };
  } else if (p === "/api/v1/review") {
    bodyPayload = {
      session_id: fullSid,
      vault_token: issuedToken,
      source_type: "text",
      redacted_text: "Director [HKID_1]",
      pii_summary: { HKID: 1 },
      total_redactions: 1,
      unique_entities: 1,
      injection_result: { blocked: false, risk_level: "none", hit_count: 0, findings: [] },
      deterministic_results: [],
      llm_skipped: false,
      analysis_metadata: { mode: "fallback" },
      review_report: {
        risk_score: 0,
        risk_level: "low",
        requires_hitl: false,
        hitl_reasons: [],
        verified_findings: [],
        filtered_hallucinations: [],
        summary: "ok",
      },
      approval_ticket: null,
      audit_events_count: 1,
    };
  } else if (p === `/api/v1/sessions/${fullSid}/restore`) {
    capturedHeaders.restore = options.headers || {};
    bodyPayload = { session_id: fullSid, restored_text: "Director A123456(3)" };
  } else if (p === `/api/v1/sessions/${fullSid}/pii`) {
    capturedHeaders.purge = options.headers || {};
    bodyPayload = { session_id: fullSid, deleted: true, purged_token_count: 1, audit_seq: 2 };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    json: async () => bodyPayload,
    text: async () => JSON.stringify(bodyPayload),
  };
}

const timers = new Set();
const fakeDoc = {
  readyState: "complete",
  title: "",
  documentElement: rootEl,
  body: bodyEl,
  createElement: (t) => new FakeNode(t),
  createTextNode: (txt) => { const n = new FakeNode("#TEXT"); n._text = String(txt ?? ""); return n; },
  createDocumentFragment: () => new FakeNode("#FRAGMENT"),
  getElementById: (id) => idRegistry.get(id) || new FakeNode("div"),
  querySelectorAll: (s) => rootEl.querySelectorAll(s),
  addEventListener() {},
  execCommand: () => true,
};
const store = new Map();
vm.runInContext(jsCode, vm.createContext({
  window: {
    isSecureContext: true,
    setInterval: (fn, ms) => { const id = setInterval(fn, ms); timers.add(id); return id; },
    clearInterval: (id) => { timers.delete(id); clearInterval(id); },
    setTimeout: (fn, ms) => { const id = setTimeout(fn, ms); timers.add(id); return id; },
    clearTimeout: (id) => { timers.delete(id); clearTimeout(id); },
    requestAnimationFrame: (fn) => fn(),
    print() {},
  },
  document: fakeDoc,
  localStorage: { getItem: (k) => store.get(k) || null, setItem: (k, v) => store.set(k, String(v)) },
  navigator: { clipboard: { writeText: async () => {} } },
  performance: { now: () => 0 },
  fetch: mockFetch,
  FormData,
  File,
  Blob,
  URL: { createObjectURL: () => "blob:mock", revokeObjectURL: () => {} },
  URLSearchParams,
  console,
}));

const tick = () => new Promise((r) => setTimeout(r, 20));
await tick();

fakeDoc.getElementById("manual-textarea").value = "Director A123456(3)";
fakeDoc.getElementById("btn-submit-text").click();
await tick();

fakeDoc.getElementById("btn-view-restore").click();
await tick();
const restoredDisplay = fakeDoc.getElementById("contract-pre").textContent;

fakeDoc.getElementById("btn-purge-pii").click();
await tick();

const auditTimelineText = fakeDoc.getElementById("audit-timeline-list").textContent;
const localStorageDump = JSON.stringify(Array.from(store.entries()));

for (const id of timers) { clearInterval(id); clearTimeout(id); }

process.stdout.write(JSON.stringify({
  restoreTokenHeader: capturedHeaders.restore ? capturedHeaders.restore["X-Vault-Token"] : null,
  purgeTokenHeader: capturedHeaders.purge ? capturedHeaders.purge["X-Vault-Token"] : null,
  restoredDisplay,
  auditTimelineText,
  tokenInLocalStorage: localStorageDump.includes(issuedToken),
}));
""",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [node_bin, str(runner_file), str(html_file), str(js_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    out = json.loads(proc.stdout)

    assert out["restoreTokenHeader"] == "tok_secret_urlsafe_32bytes_mock_value_998877"
    assert out["purgeTokenHeader"] == "tok_secret_urlsafe_32bytes_mock_value_998877"
    assert out["restoredDisplay"] == "Director A123456(3)"
    assert "session=dd4acaff..." in out["auditTimelineText"]
    assert "dd4acaff112233445566778899aabbcc" not in out["auditTimelineText"]
    assert out["tokenInLocalStorage"] is False



