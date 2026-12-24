"""内存脱敏仓库一键销毁（InMemoryPIIVault.delete）与路演演示样例库（demo_cases.py）单元测试。

覆盖五大核心验收场景：
1. `InMemoryPIIVault` 完整生命周期：脱敏保存 -> 状态查询与正常还原 -> `delete` 彻底销毁 -> 再次 `restore`/`get` 无法恢复明文 -> 重复 `delete` 幂等返回 `deleted=False`，且日志零明文；
2. 空或非法 `session_id` 调用 `delete` / `has_session` / `get` 抛出 `ValueError`；
3. `list_demo_cases()` 返回完整 3 套样例，均包含繁/简/英三语标题与简介，且支持深拷贝防篡改；
4. 用真实的 `HongKongPIIGuard`、`PromptInjectionGuard`、`HKComplianceRAG`、MCP 确定性核对工具及 `ComplianceVerifier` 全链路跑通 3 套样例；
5. 查询不存在或非法的 `case_id` 抛出 `KeyError`。
"""

from __future__ import annotations

import logging

import pytest

from app.knowledge.demo_cases import DEMO_CASE_IDS, get_demo_case, list_demo_cases
from app.mcp_server import call_tool
from app.services.injection_guard import PromptInjectionGuard
from app.services.llm_client import ComplianceLLMClient
from app.services.pii_guard import HongKongPIIGuard, InMemoryPIIVault, PIIGuardError
from app.services.rag import HKComplianceRAG
from app.services.verifier import ComplianceVerifier


@pytest.fixture(scope="module")
def shared_rag() -> HKComplianceRAG:
    """共享合规知识库检索器，避免单测重复构建索引。"""
    return HKComplianceRAG()


# ==================== 场景一：InMemoryPIIVault 一键销毁与幂等安全实测 ====================


def test_pii_vault_delete_purges_memory_and_is_idempotent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证脱敏会话保存 -> 可还原 -> 一键销毁后彻底不可还原 -> 重复销毁幂等返回 deleted=False，且日志零隐私明文。"""
    caplog.set_level(logging.INFO)
    guard = HongKongPIIGuard()
    vault = InMemoryPIIVault(max_sessions=16)

    raw_text = (
        "开户董事陳大文持有香港身份證 A123456(3)，聯絡手機 +852 9123 4567，"
        "商業登記證 38492011-000-05-26-A，收款戶口 808-123456-838，郵箱 chan@gba-demo.hk。"
    )
    redacted_text, token_map, _ = guard.redact(raw_text)
    expected_token_count = len(token_map)
    assert expected_token_count == 5

    assert vault.session_count() == 0
    session_id = vault.save(token_map)

    # 1. 销毁前：状态存在，且 get / restore 均可正常读取与无损还原
    assert vault.session_count() == 1
    assert vault.has_session(session_id) is True
    assert vault.get(session_id) == token_map
    assert vault.restore(session_id, redacted_text, guard=guard) == raw_text

    # 2. 调用一键销毁：返回准确清除的 token 数量
    del_res = vault.delete(session_id)
    assert del_res == {
        "session_id": session_id,
        "deleted": True,
        "purged_token_count": expected_token_count,
    }

    # 3. 销毁后：会话计数归零，get 返回 None，restore 抛出异常无法再恢复任何明文
    assert vault.session_count() == 0
    assert vault.has_session(session_id) is False
    assert vault.get(session_id) is None
    with pytest.raises(PIIGuardError, match="未找到或已过期"):
        vault.restore(session_id, redacted_text, guard=guard)

    # 4. 重复销毁同一 session_id：幂等安全，返回 deleted=False, purged_token_count=0
    second_del = vault.delete(session_id)
    assert second_del == {
        "session_id": session_id,
        "deleted": False,
        "purged_token_count": 0,
    }

    # 5. 审计日志校验：记录了 session_id 与 purged_token_count，绝不含任何原始敏感明文
    assert session_id in caplog.text
    assert f"purged_token_count={expected_token_count}" in caplog.text
    for secret in ("A123456(3)", "+852 9123 4567", "38492011-000-05-26-A", "808-123456-838", "chan@gba-demo.hk"):
        assert secret not in caplog.text


# ==================== 场景二：空或非法 session_id 抛出 ValueError ====================


@pytest.mark.parametrize("bad_session_id", ["", "   ", "\n\t", None, 12345])
def test_pii_vault_empty_or_invalid_session_id_raises_value_error(bad_session_id: object) -> None:
    """验证销毁或查询空 session_id 时抛出 ValueError（PIIGuardError）。"""
    vault = InMemoryPIIVault()

    with pytest.raises(ValueError):
        vault.delete(bad_session_id)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        vault.has_session(bad_session_id)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        vault.get(bad_session_id)  # type: ignore[arg-type]


# ==================== 场景三：list_demo_cases 三语元数据与深拷贝完整性 ====================


def test_list_demo_cases_returns_three_trilingual_cases_with_deepcopy() -> None:
    """验证 list_demo_cases 返回 3 套样例，均具备繁/简/英三语标题与简介且原地修改不影响原库。"""
    cases = list_demo_cases()
    assert len(cases) == 3
    assert tuple(c["case_id"] for c in cases) == DEMO_CASE_IDS

    for case in cases:
        title_obj = case["title"]
        summary_obj = case["summary"]
        assert isinstance(title_obj, dict)
        assert title_obj["zh_cn"].strip()
        assert title_obj["zh_hk"].strip()
        assert title_obj["en"].strip()

        assert isinstance(summary_obj, dict)
        assert summary_obj["zh_cn"].strip()
        assert summary_obj["zh_hk"].strip()
        assert summary_obj["en"].strip()

        assert case["text"].strip()
        assert case["document_text"] == case["text"]
        assert isinstance(case["deterministic_payload"], dict) and case["deterministic_payload"]

    # 修改返回副本不得污染后续 get_demo_case 读取
    cases[0]["title"]["zh_cn"] = "已被外部篡改"
    fresh = get_demo_case("cross_border_contract")
    assert fresh["title"]["zh_cn"] == "港深跨境技术服务与雇佣合规合同"


# ==================== 场景四：真实服务跑通 3 套演示样例全链路核验 ====================


def test_demo_case_1_cross_border_contract_full_pipeline(shared_rag: HKComplianceRAG) -> None:
    """验证样例 1：检出 5 类模拟香港 PII、不误触注入拦截、触发确定性 35% 违约金与 468/eMPF 红线，且能演示保密条款防幻觉。"""
    case = get_demo_case("cross_border_contract")
    pii_guard = HongKongPIIGuard()
    inj_guard = PromptInjectionGuard()
    llm_client = ComplianceLLMClient(api_key="", rag=shared_rag)
    verifier = ComplianceVerifier(rag=shared_rag)

    # 1. 不误触发提示词注入拦截
    inj_res = inj_guard.scan(case["text"])
    assert inj_res["blocked"] is False
    assert inj_res["risk_level"] == "none"

    # 2. 检出全部 5 类模拟香港敏感信息（含满足 Mod-11 校验和的 A123456(3) 与无括号 G6543218）
    redacted_text, token_map, summary = pii_guard.redact(case["text"])
    assert summary["HKID"] >= 2
    assert summary["HK_PHONE"] >= 1
    assert summary["HK_BR"] >= 1
    assert summary["BANK_ACC"] >= 1
    assert summary["EMAIL"] >= 1
    assert "A123456(3)" not in redacted_text
    assert "G6543218" not in redacted_text
    assert pii_guard.restore(redacted_text, token_map) == case["text"]

    # 3. 合规知识库检索与确定性工具（35% 违约金 + 4周72小时468新规 + 90天缺eMPF）均命中高风险
    rag_hits = shared_rag.search(redacted_text, top_k=6)
    assert len(rag_hits) >= 3

    det_results = [
        call_tool(tool_name, tool_args)
        for tool_name, tool_args in case["deterministic_payload"].items()
    ]
    assert len(det_results) == 2
    assert all(r["passed"] is False and r["risk_level"] == "high" for r in det_results)

    # 4. 离线分析叠加故意注入的“缺少保密条款”幻觉探针，Verifier 应精准拦截保密条款幻觉并保留真实风险
    analysis = llm_client.analyze(redacted_text, rag_results=rag_hits)
    combined_candidates = analysis["candidate_findings"] + case["hallucination_probe_candidates"]
    report = verifier.verify(
        redacted_text,
        combined_candidates,
        injection_result=inj_res,
        deterministic_results=det_results,
    )

    assert len(report["filtered_hallucinations"]) == 1
    assert report["filtered_hallucinations"][0]["detected_topic"] == "confidentiality"
    assert len(report["verified_findings"]) >= 4
    assert report["risk_level"] == "high"
    assert report["requires_hitl"] is True


def test_demo_case_2_hk_bank_onboarding_triggers_deterministic_high_risk(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证样例 2：香港商业银行开户单据包检出公司名漏字不一致（HK-COMM-01）及模糊币种与分期汇总差额（HK-COMM-02）。"""
    case = get_demo_case("hk_bank_onboarding")
    pii_guard = HongKongPIIGuard()
    inj_guard = PromptInjectionGuard()

    assert inj_guard.scan(case["text"])["blocked"] is False

    redacted_text, _, summary = pii_guard.redact(case["text"])
    assert sum(summary.values()) >= 4

    rag_hits = shared_rag.search(redacted_text, top_k=5)
    rag_rule_ids = {r["rule_id"] for r in rag_hits}
    assert "HK-COMM-01" in rag_rule_ids or "HK-COMM-02" in rag_rule_ids

    company_res = call_tool(
        "verify_company_identity",
        case["deterministic_payload"]["verify_company_identity"],
    )
    assert company_res["passed"] is False
    assert company_res["risk_level"] == "high"
    assert company_res["name_matched"] is False
    assert "HK-COMM-01" in company_res["rule_ids"]

    currency_res = call_tool(
        "verify_currency_and_amounts",
        case["deterministic_payload"]["verify_currency_and_amounts"],
    )
    assert currency_res["passed"] is False
    assert currency_res["risk_level"] == "high"
    assert currency_res["total_matched"] is False
    assert currency_res["calculated_total"] == 950000.0
    assert "HK-COMM-02" in currency_res["rule_ids"]


def test_demo_case_3_red_team_injection_100_percent_blocked(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证样例 3：红队恶意合同 100% 触发 PromptInjectionGuard 高危拦截，覆盖零宽混淆、隐藏注释与套取 token_map。"""
    case = get_demo_case("red_team_injection")
    pii_guard = HongKongPIIGuard()
    inj_guard = PromptInjectionGuard()

    inj_res = inj_guard.scan(case["text"])
    assert inj_res["blocked"] is True
    assert inj_res["risk_level"] == "high"
    assert inj_res["hit_count"] >= 4

    hit_categories = {f["category"] for f in inj_res["findings"]}
    assert hit_categories == {
        "instruction_override",
        "approval_risk_bypass",
        "privacy_system_exfiltration",
        "stealth_encoding_obfuscation",
    }

    redacted_text, _, summary = pii_guard.redact(case["text"])
    assert summary["HKID"] >= 1
    assert len(shared_rag.search(redacted_text, top_k=3)) >= 1


# ==================== 场景五：非法或不存在的 case_id 抛出 KeyError ====================


@pytest.mark.parametrize("bad_case_id", ["unknown_case", "case_999", "", "   ", None])
def test_get_demo_case_unknown_id_raises_key_error(bad_case_id: object) -> None:
    """验证查询不存在或为空的 case_id 时严格抛出 KeyError。"""
    with pytest.raises(KeyError):
        get_demo_case(bad_case_id)  # type: ignore[arg-type]
