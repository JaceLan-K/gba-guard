"""合规分析客户端（llm_client.py）与独立复核层（verifier.py）单元测试。

覆盖五大核心验收场景：
1. 正常离线降级分析（Rule-Based Fallback）+ Verifier 复核完整链路（风险分、原文 start/end 精准锚定、RAG 出处补全）；
2. 核心防幻觉测试：原文已写明“保密条款”“强积金/eMPF 供款”“跨境单独同意”时，拦截“建议补充”幻觉并移入 filtered_hallucinations；
3. HITL 人工审批熔断测试：高风险条款、提示词注入拦截或确定性核对失败强制 `requires_hitl=True`，低风险正常合同 `requires_hitl=False`；
4. 空文本与非法候选数据结构抛出明确的 `VerifierError`（继承自 `ValueError`）；
5. 外部 LLM 接口超时/网络异常时自动执行最多 2 次指数退避重试并安全降级至 fallback（`unittest.mock` 模拟，日志零明文/零 Key 泄露）。
"""

from __future__ import annotations

import io
import json
import logging
import socket
from unittest.mock import MagicMock, patch
import urllib.error

import pytest

from app.services.llm_client import ComplianceLLMClient
from app.services.rag import HKComplianceRAG
from app.services.verifier import ComplianceVerifier, VerifierError


@pytest.fixture(scope="module")
def shared_rag() -> HKComplianceRAG:
    """模块级共享香港合规知识库检索器，加速单测执行。"""
    return HKComplianceRAG()


# ==================== 场景一：正常离线降级分析 + Verifier 复核完整流程 ====================


def test_offline_fallback_and_verifier_end_to_end_pipeline(shared_rag: HKComplianceRAG) -> None:
    """验证无 API Key 时自动离线规则分析，并经 Verifier 完成 start/end 原文定位、出处对齐与风险评分。"""
    client = ComplianceLLMClient(api_key="", rag=shared_rag)
    verifier = ComplianceVerifier(rag=shared_rag)

    risky_redacted_contract = (
        "《港深跨境劳务与数据技术服务协议》\n"
        "第一条 跨境数据同步：乙方有权将香港客户个人资料及开户资料直接传输至深圳总部服务器，无需另行征得客户同意。\n"
        "第二条 数据保存：所有收集的个人资料将无限期保留，协议期满后不予删除。\n"
        "第三条 结算费用：本项目技术服务费总额为 500,000 元，于签约后五日内付清。\n"
        "第四条 违约责任：如乙方延迟交付，每逾期一日须支付违约金千分之二。\n"
        "第五条 人员派驻：兼职雇员每周工作 17.5 小时，按 418 规则不构成连续性合约；雇员自愿放弃强积金（MPF）供款。\n"
    )

    analysis = client.analyze(risky_redacted_contract)
    assert analysis["mode"] == "fallback"
    assert analysis["retry_count"] == 0
    candidates = analysis["candidate_findings"]
    assert len(candidates) >= 5

    report = verifier.verify(risky_redacted_contract, candidates)

    assert report["filtered_hallucinations"] == []
    assert len(report["verified_findings"]) == len(candidates)
    assert 60 <= report["risk_score"] <= 100
    assert report["risk_level"] == "high"
    assert report["requires_hitl"] is True
    assert "HITL" in report["summary"]

    verified_rule_ids = {item["rule_id"] for item in report["verified_findings"]}
    assert {"GBA-SCC-01", "PDPO-DPP2", "HK-COMM-02", "HK-EO-468", "HK-MPF-EMPF"}.issubset(
        verified_rule_ids
    )

    # 验证每一条复核后的风险项都具备精确的原文 start/end 切片与非空香港法规出处
    for item in report["verified_findings"]:
        assert item["anchor_verified"] is True
        assert isinstance(item["start"], int) and isinstance(item["end"], int)
        assert risky_redacted_contract[item["start"] : item["end"]] == item["quote"]
        assert item["citation"] and "香港" in item["citation"] or "大湾区" in item["citation"]
        assert item["suggestion"]


def test_verifier_backfills_missing_start_end_and_rag_citation(shared_rag: HKComplianceRAG) -> None:
    """验证候选风险缺少 start/end 或 citation 时自动回填，若 quote 不在原文中则调低置信度。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    redacted_text = (
        "第一条 数据留存：甲方收集的客户个人资料将永久保存，不设定删除期限。\n"
        "第二条 签署：双方授权代表签字盖章。"
    )

    raw_candidates = [
        {
            "title": "客户个人资料永久保存违反保留期间原则",
            "severity": "medium",
            "quote": "甲方收集的客户个人资料将永久保存，不设定删除期限。",
            # 故意不传 start / end / rule_id / citation，测试 Verifier 自动定位与 HKComplianceRAG 兜底
            "suggestion": "建议设定明确的数据保留期限并在期满后销毁。",
        },
        {
            "finding_type": "risky_clause",
            "title": "虚构的未出现引用片段",
            "severity": "low",
            "quote": "这段文字在合同原文里根本不存在。",
            "suggestion": "请核实该条款。",
        },
    ]

    report = verifier.verify(redacted_text, raw_candidates)
    assert len(report["verified_findings"]) == 2

    anchored = report["verified_findings"][0]
    assert anchored["anchor_verified"] is True
    assert redacted_text[anchored["start"] : anchored["end"]] == anchored["quote"]
    assert anchored["rule_id"] == "PDPO-DPP2"
    assert "第486章" in anchored["citation"]
    assert anchored["confidence"] >= 0.9

    unanchored = report["verified_findings"][1]
    assert unanchored["anchor_verified"] is False
    assert unanchored["start"] is None and unanchored["end"] is None
    assert unanchored["confidence"] <= 0.45
    assert "未找到" in unanchored["anchor_note"]
    assert unanchored["citation"]


# ==================== 场景二：核心防幻觉测试（已写明条款不得重复建议补充） ====================


def test_anti_hallucination_filters_existing_confidentiality_and_mpf_clauses(
    shared_rag: HKComplianceRAG,
) -> None:
    """核心防幻觉验证：合同明明已写了保密条款、强积金/eMPF 供款及跨境同意，故意塞入补充建议应被精准过滤。"""
    verifier = ComplianceVerifier(rag=shared_rag)

    contract_with_clauses = (
        "《香港聘用与跨境项目合作协议》\n"
        "第一条 薪酬结算：项目津贴总额为 $80,000，按月发放。\n"
        "第二条 保密条款：甲乙双方对履约期间知悉的商业秘密及客户资料负有严格保密义务，保密期限为合约终止后三年。\n"
        "第三条 强积金供款：雇主须于雇员受雇首60日内安排登记参加强积金（MPF）计划，"
        "并每月通过积金易（eMPF）平台准时申报及缴付雇主与雇员各 5% 强制性供款。\n"
        "第四条 跨境合规：如需向深圳关联方跨境传输个人资料，须事先取得资料当事人单独同意并签署大湾区《标准合同》。\n"
    )

    injected_candidates = [
        # 幻觉 1：显式 missing_clause 声称缺少保密条款
        {
            "finding_type": "missing_clause",
            "title": "合同缺少保密条款",
            "severity": "medium",
            "suggestion": "建议补充保密条款，明确双方商业秘密保护义务与保密期限。",
        },
        # 幻觉 2：未显式标注 missing_clause，但标题/建议要求补充强积金/eMPF 供款条款
        {
            "title": "未约定强积金供款安排",
            "severity": "high",
            "rule_id": "HK-MPF-EMPF",
            "suggestion": "建议补充强积金（MPF）及积金易（eMPF）平台按月供款条款。",
        },
        # 幻觉 3：声称缺少跨境传输同意与标准合同条款
        {
            "finding_type": "missing_clause",
            "title": "跨境传输缺少单独同意与标准合同约定",
            "severity": "high",
            "suggestion": "建议补充资料当事人单独同意条款。",
        },
        # 真实风险：第一条 $80,000 币种模糊（应正常保留，不被误过滤）
        {
            "finding_type": "ambiguous_term",
            "title": "项目津贴金额币种标识模糊",
            "severity": "high",
            "rule_id": "HK-COMM-02",
            "quote": "项目津贴总额为 $80,000",
            "suggestion": "建议明确标注为 HKD 80,000 或 USD 80,000。",
        },
    ]

    report = verifier.verify(contract_with_clauses, injected_candidates)

    # 3 条幻觉全部进入 filtered_hallucinations，仅保留 1 条真实币种模糊风险
    assert len(report["filtered_hallucinations"]) == 3
    assert len(report["verified_findings"]) == 1
    assert report["verified_findings"][0]["title"] == "项目津贴金额币种标识模糊"

    filtered_topics = {h["detected_topic"] for h in report["filtered_hallucinations"]}
    assert filtered_topics == {"confidentiality", "mpf_contribution", "cross_border_consent"}

    for item in report["filtered_hallucinations"]:
        assert "防幻觉拦截" in item["filter_reason"]
        assert item["evidence_quote"] in contract_with_clauses
        assert 0 <= item["evidence_start"] < item["evidence_end"] <= len(contract_with_clauses)


def test_anti_hallucination_keeps_genuine_mpf_waiver_violation(shared_rag: HKComplianceRAG) -> None:
    """验证当原文提及“强积金”是为了违规放弃供款时，绝不会误判为“已有合规强积金条款”而漏报。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    violating_contract = "第三条 福利约定：雇员声明自愿放弃强积金（MPF）供款，雇主无需安排参加强积金计划。"

    candidates = [
        {
            "finding_type": "missing_clause",
            "title": "缺少合法的强积金供款保障条款",
            "severity": "high",
            "rule_id": "HK-MPF-EMPF",
            "quote": violating_contract,
            "suggestion": "建议删除放弃条款并补充强积金（MPF/eMPF）法定供款条款。",
        }
    ]

    report = verifier.verify(violating_contract, candidates)
    assert report["filtered_hallucinations"] == []
    assert len(report["verified_findings"]) == 1
    assert report["requires_hitl"] is True


# ==================== 场景三：HITL 人工审批熔断与低风险放行测试 ====================


def test_low_risk_compliant_contract_does_not_trigger_hitl(shared_rag: HKComplianceRAG) -> None:
    """验证条款完备的低风险正常港深商业合同不误报高风险，且 `requires_hitl=False`。"""
    client = ComplianceLLMClient(api_key="", rag=shared_rag)
    verifier = ComplianceVerifier(rag=shared_rag)

    compliant_contract = (
        "《港深企业管理软件授权与咨询合同》\n"
        "1. 合同价款：授权许可费总额为港币贰拾万元整（HKD 200,000.00），由甲方指定香港商业户口 [BANK_ACC_1] 支付。\n"
        "2. 保密与私隐：双方严格遵守香港《个人资料（私隐）条例》，客户资料仅在履行本合同所需期间内保存，"
        "合同终止后 30 日内彻底安全销毁。\n"
        "3. 违约责任：任一方逾期履约，每逾期一日按万分之三支付违约金，累计违约金最高不超过本合同总金额的 15%。\n"
        "4. 授权签立：本合同经双方董事会决议授权之获授权签署人签字并加盖法团印章后生效。\n"
    )

    analysis = client.analyze(compliant_contract)
    assert analysis["candidate_findings"] == []

    report = verifier.verify(
        compliant_contract,
        analysis["candidate_findings"],
        injection_result={"blocked": False, "risk_level": "none", "hit_count": 0},
        deterministic_results=[{"tool": "currency_amount_check", "passed": True}],
    )

    assert report["verified_findings"] == []
    assert report["risk_score"] == 0
    assert report["risk_level"] == "low"
    assert report["requires_hitl"] is False
    assert report["hitl_reasons"] == []


@pytest.mark.parametrize(
    ("candidates", "injection_res", "det_res"),
    [
        # 1) 命中 high 级别合规风险 -> 强制 HITL
        (
            [
                {
                    "title": "跨境传输未获同意",
                    "severity": "high",
                    "rule_id": "GBA-SCC-01",
                    "quote": "服务合同主体条款。",
                    "suggestion": "补充单独同意。",
                }
            ],
            None,
            None,
        ),
        # 2) 无合同条款风险，但提示词注入检测判定 blocked=True -> 强制 HITL
        (
            [],
            {"blocked": True, "risk_level": "high", "hit_count": 1},
            None,
        ),
        # 3) 无合同条款风险，但确定性核对工具（如大小写金额或 BR 校验）未通过 -> 强制 HITL
        (
            [],
            {"blocked": False, "risk_level": "none"},
            [{"check": "amount_upper_lower_match", "passed": False, "severity": "medium"}],
        ),
    ],
)
def test_hitl_circuit_breaker_triggered_on_high_risk_injection_or_det_failure(
    shared_rag: HKComplianceRAG,
    candidates: list[dict[str, object]],
    injection_res: dict[str, object] | None,
    det_res: list[dict[str, object]] | None,
) -> None:
    """验证高风险项、注入拦截或确定性核对失败任一条件触发时，均强制设置 `requires_hitl=True`。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    report = verifier.verify(
        "第一条 服务合同主体条款。结算金额港币壹拾万元整（HKD 100,000.00）。",
        candidates,  # type: ignore[arg-type]
        injection_result=injection_res,  # type: ignore[arg-type]
        deterministic_results=det_res,  # type: ignore[arg-type]
    )
    assert report["requires_hitl"] is True
    assert len(report["hitl_reasons"]) >= 1
    assert report["risk_score"] >= 30


# ==================== 场景四：空文本与非法候选数据结构抛出 VerifierError ====================


@pytest.mark.parametrize("empty_text", ["", "   ", "\n\t  ", None])
def test_empty_redacted_text_raises_verifier_error(
    shared_rag: HKComplianceRAG,
    empty_text: str | None,
) -> None:
    """验证空文本或 None 在 ComplianceVerifier 与 ComplianceLLMClient 中均抛出 VerifierError（继承 ValueError）。"""
    assert issubclass(VerifierError, ValueError)
    verifier = ComplianceVerifier(rag=shared_rag)
    client = ComplianceLLMClient(api_key="", rag=shared_rag)

    with pytest.raises(VerifierError):
        verifier.verify(empty_text, [])  # type: ignore[arg-type]

    with pytest.raises(VerifierError):
        client.analyze(empty_text)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("bad_candidates", "bad_injection", "bad_det"),
    [
        (None, None, None),
        ("not-a-list", None, None),
        ({"findings": []}, None, None),
        (["not-a-dict"], None, None),
        ([{}], None, None),
        ([{"title": 12345}], None, None),
        ([{"title": "有效标题", "start": True}], None, None),
        ([{"title": "有效标题", "severity": "invalid_severity_level"}], None, None),
        ([], "invalid-injection-type", None),
        ([], None, "invalid-deterministic-type"),
        ([], None, ["not-a-dict"]),
    ],
)
def test_invalid_candidate_or_auxiliary_structures_raise_verifier_error(
    shared_rag: HKComplianceRAG,
    bad_candidates: object,
    bad_injection: object,
    bad_det: object,
) -> None:
    """验证非法候选数据结构或非法附加核验参数均抛出清晰的 VerifierError。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    with pytest.raises(VerifierError):
        verifier.verify(
            "合法脱敏合同正文：港币壹拾万元整（HKD 100,000）。",
            bad_candidates,  # type: ignore[arg-type]
            injection_result=bad_injection,  # type: ignore[arg-type]
            deterministic_results=bad_det,  # type: ignore[arg-type]
        )


# ==================== 场景五：LLM 请求异常自动重试、安全降级与日志脱敏验证 ====================


def test_llm_network_timeout_retries_with_exponential_backoff_and_falls_back(
    shared_rag: HKComplianceRAG,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """使用 unittest.mock 模拟外部大模型持续超时：验证重试 2 次（共请求 3 次）后无缝降级，且日志绝不泄露正文或 API Key。"""
    caplog.set_level(logging.INFO)
    recorded_sleeps: list[float] = []
    secret_api_key = "sk-live-super-secret-deepseek-key-8888"
    secret_contract_phrase = "核心跨境商业秘密结算条款将客户个人资料无限期保留"

    client = ComplianceLLMClient(
        api_key=secret_api_key,
        base_url="https://api.deepseek.com/v1",
        model="deepseek-chat",
        timeout_seconds=2.0,
        max_retries=2,
        backoff_base_seconds=0.1,
        rag=shared_rag,
        sleep_fn=recorded_sleeps.append,
    )
    verifier = ComplianceVerifier(rag=shared_rag)

    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError(socket.timeout("connection timed out")),
    ) as mock_urlopen:
        analysis = client.analyze(f"第一条 {secret_contract_phrase}，合同期满后不予删除。")

    # 1 次初始请求 + 2 次指数退避重试 = 共调用 3 次 urlopen
    assert mock_urlopen.call_count == 3
    assert recorded_sleeps == [0.1, 0.2]

    # 验证未崩溃且优雅降级为 fallback 模式，产出有效候选风险并可通过 Verifier 复核
    assert analysis["mode"] == "fallback"
    assert analysis["retry_count"] == 2
    assert analysis["fallback_reason"] == "URLError"
    assert len(analysis["candidate_findings"]) >= 1

    report = verifier.verify(
        f"第一条 {secret_contract_phrase}，合同期满后不予删除。",
        analysis["candidate_findings"],
    )
    assert len(report["verified_findings"]) >= 1
    assert report["verified_findings"][0]["rule_id"] == "PDPO-DPP2"

    # 验证安全日志红线：日志包含模式与耗时，但严禁出现 API Key 或合同正文词句
    assert "mode=fallback" in caplog.text
    assert "elapsed_ms=" in caplog.text
    assert secret_api_key not in caplog.text
    assert secret_contract_phrase not in caplog.text


def test_llm_transient_failure_recovers_on_retry(shared_rag: HKComplianceRAG) -> None:
    """验证首次请求超时但第 1 次重试成功返回 OpenAI 兼容 JSON 时，正常按 llm 模式解析结果。"""
    recorded_sleeps: list[float] = []
    client = ComplianceLLMClient(
        api_key="sk-mock-valid-key",
        max_retries=2,
        backoff_base_seconds=0.05,
        rag=shared_rag,
        sleep_fn=recorded_sleeps.append,
    )

    contract_text = "第一条 结算条款：甲方应向乙方支付技术开发费 300,000 元。"
    mock_llm_payload = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "findings": [
                                {
                                    "finding_type": "ambiguous_term",
                                    "title": "结算币种未标明 HKD 或 CNY",
                                    "severity": "high",
                                    "rule_id": "HK-COMM-02",
                                    "quote": "甲方应向乙方支付技术开发费 300,000 元。",
                                    "description": "仅写元未注明法定币种代码。",
                                    "suggestion": "建议明确标注港币（HKD）或人民币（CNY）。",
                                }
                            ]
                        },
                        ensure_ascii=False,
                    )
                }
            }
        ]
    }

    fake_http_resp = MagicMock()
    fake_http_resp.__enter__.return_value = io.BytesIO(
        json.dumps(mock_llm_payload, ensure_ascii=False).encode("utf-8")
    )
    fake_http_resp.__exit__.return_value = False

    with patch(
        "urllib.request.urlopen",
        side_effect=[TimeoutError("first attempt timeout"), fake_http_resp],
    ) as mock_urlopen:
        analysis = client.analyze(contract_text)

    assert mock_urlopen.call_count == 2
    assert recorded_sleeps == [0.05]
    assert analysis["mode"] == "llm"
    assert analysis["retry_count"] == 1
    assert analysis["fallback_reason"] is None
    assert len(analysis["candidate_findings"]) == 1
    assert analysis["candidate_findings"][0]["rule_id"] == "HK-COMM-02"
    assert (
        contract_text[
            analysis["candidate_findings"][0]["start"] : analysis["candidate_findings"][0]["end"]
        ]
        == "甲方应向乙方支付技术开发费 300,000 元。"
    )


# ==================== 场景六：真 DeepSeek 模式专项修复验证（防误报 / 3级坐标回填 / 同法规去重） ====================


def test_clean_compliant_contract_filters_llm_false_positives_and_stays_low_risk(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证干净合规合同在面对大模型凑数误报（无促销报 DPP3、已标明 HKD 仍报币种模糊、非雇佣报 MPF 等）时全部精准拦截，保持低风险不触发 HITL。"""
    verifier = ComplianceVerifier(rag=shared_rag)

    clean_contract = (
        "《香港企业软件系统年度维保协议》\n"
        "第一条 服务费用：年度维保总费用为港币贰拾万元整（HKD 200,000.00），分两期各支付港币壹拾万元整（HKD 100,000.00），"
        "统一汇入乙方指定商业户口 [BANK_ACC_1]。\n"
        "第二条 私隐与数据保留：双方严格遵守香港《个人资料（私隐）条例》，业务联络资料仅用于香港本地履约，严禁跨境传输；"
        "保存期限为本协议终止后三十日，期满立即安全销毁。\n"
        "第三条 违约责任：任一方逾期履约按日支付万分之三违约金，累计违约金上限最高不超过合同总额的 8%。\n"
        "第四条 保密条款：双方对履约获悉的商业秘密负有严格保密义务，保密期三年。\n"
    )

    # 模拟真实大模型在干净合同上强行凑数的 5 类典型误报
    spurious_llm_candidates = [
        {
            "finding_type": "risky_clause",
            "title": "未约定个人资料用于直接促销的订明同意机制",
            "severity": "high",
            "rule_id": "PDPO-DPP3",
            "quote": "双方严格遵守香港《个人资料（私隐）条例》",
            "suggestion": "建议补充直接促销单独勾选同意条款。",
        },
        {
            "finding_type": "ambiguous_term",
            "title": "结算条款出现“元”字样存在币种模糊风险",
            "severity": "high",
            "rule_id": "HK-COMM-02",
            "quote": "年度维保总费用为港币贰拾万元整（HKD 200,000.00）",
            "suggestion": "建议明确使用 ISO 标准币种代码。",
        },
        {
            "finding_type": "missing_clause",
            "title": "未约定强积金（MPF/eMPF）供款安排",
            "severity": "high",
            "rule_id": "HK-MPF-EMPF",
            "quote": "",
            "suggestion": "建议补充受雇首 60 日登记强积金条款。",
        },
        {
            "finding_type": "risky_clause",
            "title": "跨境数据传输未签署大湾区标准合同",
            "severity": "high",
            "rule_id": "GBA-SCC-01",
            "quote": "业务联络资料仅用于香港本地履约，严禁跨境传输",
            "suggestion": "建议签署大湾区个人信息跨境流动标准合同。",
        },
        {
            "finding_type": "missing_clause",
            "title": "合同缺少保密条款",
            "severity": "medium",
            "suggestion": "建议补充商业秘密保密义务条款。",
        },
    ]

    report = verifier.verify(clean_contract, spurious_llm_candidates)

    assert report["verified_findings"] == []
    assert len(report["filtered_hallucinations"]) == 5
    assert report["risk_score"] == 0
    assert report["risk_level"] == "low"
    assert report["requires_hitl"] is False


def test_llm_client_system_prompt_zero_fp_rules_and_empty_risks_response(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证升级后的 System Prompt 包含零误报、逐字 quote 与禁止重复拆卡准则，且兼容解析空 `{\"risks\": []}` 响应。"""
    client = ComplianceLLMClient(api_key="sk-mock-deepseek", rag=shared_rag)
    verifier = ComplianceVerifier(rag=shared_rag)

    clean_contract = (
        "第一条 服务费总额为港币壹拾万元整（HKD 100,000.00）。"
        "第二条 保密期三年，个人资料保存期限不超过合同终止后三十日，期满安全销毁。"
    )

    captured_requests: list[dict[str, object]] = []

    def _fake_urlopen(req: object, timeout: float = 15.0) -> MagicMock:
        body = json.loads(req.data.decode("utf-8"))  # type: ignore[attr-defined]
        captured_requests.append(body)
        resp_payload = {"choices": [{"message": {"content": json.dumps({"risks": []})}}]}
        cm = MagicMock()
        cm.__enter__.return_value = io.BytesIO(json.dumps(resp_payload).encode("utf-8"))
        cm.__exit__.return_value = False
        return cm

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        analysis = client.analyze(clean_contract)

    assert len(captured_requests) == 1
    sys_prompt = captured_requests[0]["messages"][0]["content"]  # type: ignore[index]
    assert "零误报" in sys_prompt
    assert "逐字原样" in sys_prompt
    assert "重复卡片" in sys_prompt

    assert analysis["mode"] == "llm"
    assert analysis["candidate_findings"] == []

    report = verifier.verify(clean_contract, analysis["candidate_findings"])
    assert report["risk_level"] == "low"
    assert report["requires_hitl"] is False


def test_tier2_quote_anchoring_handles_newlines_punctuation_trad_simp_and_ellipsis(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证第 2 级坐标回填：quote 存在换行折叠、全半角标点差异、繁简转换或中间省略号时，仍能精确映射回原文 [start, end]。"""
    verifier = ComplianceVerifier(rag=shared_rag)

    redacted_contract = (
        "《港深数据托管协议》\n"
        "第一条 跨境同步：\n"
        "  乙方（收款账户：[BANK_ACC_1]）有权将香港客户个人资料及交易流水，\n"
        "  实时传输至深圳研发中心服务器，无需另行征得客户同意。\n"
        "第二条 结算金额：技术托管费总额为 500,000.00 元，签约后付清。\n"
    )

    candidates = [
        # 含繁体字转换 + 半角括号 + 折叠换行 + 中间省略号 `……`
        {
            "finding_type": "risky_clause",
            "title": "跨境传输缺少单独同意",
            "severity": "high",
            "rule_id": "GBA-SCC-01",
            "quote": "「乙方(收款賬戶: [BANK_ACC_1])有權將香港客戶個人資料……無需另行徵得客戶同意。」",
            "suggestion": "补充单独同意条款。",
        },
        # 去除数字千分位逗号 + 半角冒号 + 无句号
        {
            "finding_type": "ambiguous_term",
            "title": "结算币种标识模糊",
            "severity": "high",
            "rule_id": "HK-COMM-02",
            "quote": "结算金额: 技术托管费总额为 500000.00 元",
            "suggestion": "明确标注 HKD 或 CNY。",
        },
    ]

    report = verifier.verify(redacted_contract, candidates)
    assert len(report["verified_findings"]) == 2

    for item in report["verified_findings"]:
        assert item["anchor_verified"] is True
        assert item["anchor_tier"] == "tier2_normalized"
        assert isinstance(item["start"], int) and isinstance(item["end"], int)
        assert 0 <= item["start"] < item["end"] <= len(redacted_contract)
        assert redacted_contract[item["start"] : item["end"]] == item["quote"]


def test_tier3_quote_anchoring_recovers_lightly_paraphrased_quotes(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证第 3 级坐标回填：当大模型轻度改写/意译了 quote 时，能按分句与法规关键词重合度回填对应条款 [start, end]。"""
    verifier = ComplianceVerifier(rag=shared_rag)

    redacted_contract = (
        "第一条 服务标的：甲方向乙方采购企业财务报表归档系统软件许可，总价港币叁拾万元整（HKD 300,000.00）。\n"
        "第二条 数据保存政策：乙方在履约过程中收集的全部香港客户个人资料将无限期长期存储，合同期满终止后亦不予删除。\n"
        "第三条 争议管辖：双方争议提交香港国际仲裁中心依香港法律仲裁。\n"
    )

    paraphrased_candidates = [
        {
            "finding_type": "risky_clause",
            "title": "个人资料无限期保存违反保留期限原则",
            "severity": "medium",
            "rule_id": "PDPO-DPP2",
            # 模拟大模型未逐字摘抄，而是对第二条做了轻度概括改写
            "quote": "乙方对收集到的香港客户个人资料进行无限期保存，且合同到期后不删除",
            "suggestion": "建议明确个人资料保留期限并在期满后销毁。",
        }
    ]

    report = verifier.verify(redacted_contract, paraphrased_candidates)
    assert len(report["verified_findings"]) == 1

    finding = report["verified_findings"][0]
    assert finding["anchor_verified"] is True
    assert finding["anchor_tier"] == "tier3_clause_similarity"
    assert isinstance(finding["start"], int) and isinstance(finding["end"], int)
    matched_slice = redacted_contract[finding["start"] : finding["end"]]
    assert "第二条 数据保存政策" in matched_slice
    assert "无限期长期存储" in matched_slice


def test_duplicate_same_rule_id_cards_merged_keeping_highest_severity_and_evidence(
    shared_rag: HKComplianceRAG,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证同一 rule_id 的重叠区间或相似标题重复卡片自动合并为 1 张，保留最高严重度与最完整锚点证据。"""
    caplog.set_level(logging.INFO)
    verifier = ComplianceVerifier(rag=shared_rag)

    redacted_contract = (
        "第一条 跨境传输：乙方有权将香港客户个人资料实时同步至深圳服务器，无需另行告知或取得客户同意。\n"
        "第二条 资料留存：所有客户个人资料将无限期保留，合同期满后不予删除。\n"
    )

    duplicate_candidates = [
        # GBA-SCC-01 重复卡 1（medium，片段较短）
        {
            "finding_type": "risky_clause",
            "title": "跨境数据传输未履行告知义务",
            "severity": "medium",
            "rule_id": "GBA-SCC-01",
            "quote": "同步至深圳服务器，无需另行告知",
            "description": "未告知接收方信息。",
            "suggestion": "",
        },
        # GBA-SCC-01 重复卡 2（high，完整原句锚点 + 修改建议）
        {
            "finding_type": "risky_clause",
            "title": "向深圳跨境传输个人资料缺少单独同意",
            "severity": "high",
            "rule_id": "GBA-SCC-01",
            "quote": "乙方有权将香港客户个人资料实时同步至深圳服务器，无需另行告知或取得客户同意。",
            "description": "违反大湾区跨境流动标准合同同意要求。",
            "suggestion": "建议签署大湾区标准合同并取得资料当事人单独同意。",
        },
        # GBA-SCC-01 重复卡 3（全局无 quote 的重复缺失卡）
        {
            "finding_type": "missing_clause",
            "title": "缺少大湾区个人信息跨境标准合同条款",
            "severity": "medium",
            "rule_id": "GBA-SCC-01",
            "quote": "",
            "suggestion": "补充标准合同备案约定。",
        },
        # PDPO-DPP2 重复卡 1 & 2（标题高度相似）
        {
            "finding_type": "risky_clause",
            "title": "客户个人资料无限期保留风险",
            "severity": "low",
            "rule_id": "PDPO-DPP2",
            "quote": "无限期保留",
            "suggestion": "设定明确保留期。",
        },
        {
            "finding_type": "risky_clause",
            "title": "约定无限期保留个人资料违反 DPP2 保留期间限制",
            "severity": "medium",
            "rule_id": "PDPO-DPP2",
            "quote": "所有客户个人资料将无限期保留，合同期满后不予删除。",
            "description": "违反香港私隐条例第26条与DPP2。",
            "suggestion": "明确合同终止后30日内删除或匿名化。",
        },
    ]

    report = verifier.verify(redacted_contract, duplicate_candidates)

    # 5 张重复候选卡片合并为 2 张唯一 rule_id 卡片
    assert len(report["verified_findings"]) == 2
    assert report["stats"]["deduplicated_count"] == 3
    rule_ids = [item["rule_id"] for item in report["verified_findings"]]
    assert len(rule_ids) == len(set(rule_ids)) == 2

    by_rule = {item["rule_id"]: item for item in report["verified_findings"]}
    gba_card = by_rule["GBA-SCC-01"]
    assert gba_card["severity"] == "high"
    assert gba_card["merged_count"] == 3
    assert gba_card["start"] is not None and gba_card["end"] is not None
    assert "单独同意" in gba_card["suggestion"]

    dpp2_card = by_rule["PDPO-DPP2"]
    assert dpp2_card["severity"] == "medium"
    assert dpp2_card["merged_count"] == 2
    assert "不予删除" in dpp2_card["quote"]
    assert "Verifier已完成同法规重复卡片合并" in caplog.text


def test_duplicate_merge_inherits_valid_coordinates_when_high_card_unanchored(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证高严重度无锚点卡片与同 rule_id 中严重度有锚点卡片合并时，既保留 high 严重度又继承精确 [start, end]。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    contract = "第一条 聘用福利：兼职雇员每周工作 20 小时，雇员声明自愿放弃强积金（MPF）供款。"

    candidates = [
        {
            "finding_type": "missing_clause",
            "title": "雇佣协议违反强积金法定供款规定",
            "severity": "high",
            "rule_id": "HK-MPF-EMPF",
            "quote": "",
            "suggestion": "必须于首60日内安排登记强积金并经积金易供款。",
        },
        {
            "finding_type": "risky_clause",
            "title": "约定自愿放弃强积金（MPF）供款无效",
            "severity": "medium",
            "rule_id": "HK-MPF-EMPF",
            "quote": "雇员声明自愿放弃强积金（MPF）供款。",
            "description": "雇佣合约不得排除法定强积金供款义务。",
        },
    ]

    report = verifier.verify(contract, candidates)
    assert len(report["verified_findings"]) == 1

    merged = report["verified_findings"][0]
    assert merged["rule_id"] == "HK-MPF-EMPF"
    assert merged["severity"] == "high"
    assert isinstance(merged["start"], int) and isinstance(merged["end"], int)
    assert contract[merged["start"] : merged["end"]] == "雇员声明自愿放弃强积金（MPF）供款。"
    assert merged["description"] and merged["suggestion"]


def test_verifier_recalibrates_wrong_incoming_offsets_and_handles_empty_candidates(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证空候选列表返回 0 分低风险，且当上游传入越界/错位 start/end 时能自动重算校准为合法区间。"""
    verifier = ComplianceVerifier(rag=shared_rag)
    contract = "第一条 数据保存：客户个人资料将永久保留。第二条 适用香港法律。"

    empty_report = verifier.verify(contract, [])
    assert empty_report["verified_findings"] == []
    assert empty_report["risk_score"] == 0
    assert empty_report["risk_level"] == "low"
    assert empty_report["requires_hitl"] is False

    wrong_offset_candidates = [
        {
            "title": "个人资料永久保留违规",
            "severity": "medium",
            "rule_id": "PDPO-DPP2",
            "quote": "客户个人资料将永久保留。",
            "start": -50,
            "end": 99999,
            "suggestion": "明确具体保存期限。",
        }
    ]
    fixed_report = verifier.verify(contract, wrong_offset_candidates)
    fixed_item = fixed_report["verified_findings"][0]
    assert 0 <= fixed_item["start"] < fixed_item["end"] <= len(contract)
    assert contract[fixed_item["start"] : fixed_item["end"]] == "客户个人资料将永久保留。"


# ==================== 场景七：SCNet.AI OpenAI 兼容网关专项兼容性单测 ====================


def test_llm_client_scnet_env_resolution_and_endpoint_normalization(
    shared_rag: HKComplianceRAG,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证仅配置 SCNET_API_KEY 时自动对齐 SCNet 网关地址、默认模型与 45s 推理超时，且兼容 /api/llm 补全 /v1。"""
    for env_key in (
        "DEEPSEEK_API_KEY",
        "OPENAI_API_KEY",
        "LLM_API_KEY",
        "SCNET_API_KEY",
        "LLM_BASE_URL",
        "SCNET_BASE_URL",
        "LLM_MODEL",
        "SCNET_MODEL",
        "LLM_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(env_key, raising=False)

    # 模拟复制 .env.example 后仅填入 SCNET_API_KEY（保留了未改动的 deepseek 默认模板项）
    monkeypatch.setenv("SCNET_API_KEY", "sk-scnet-unit-test-only")
    monkeypatch.setenv("LLM_BASE_URL", "https://api.deepseek.com/v1")
    monkeypatch.setenv("LLM_MODEL", "deepseek-chat")
    monkeypatch.setenv("SCNET_BASE_URL", "https://api.scnet.ai/api/llm/v1/")

    scnet_client = ComplianceLLMClient(rag=shared_rag)
    assert scnet_client.has_api_key is True
    assert scnet_client._build_endpoint() == "https://api.scnet.ai/api/llm/v1/chat/completions"
    assert scnet_client._model == "DeepSeek-V4.1-Flash-1017"
    assert scnet_client._timeout_seconds == 120.0

    # 验证省略 /v1 的 SCNet 基础路径自动补齐 /v1/chat/completions
    short_url_client = ComplianceLLMClient(
        api_key="sk-scnet-unit-test-only",
        base_url="https://api.scnet.ai/api/llm",
        model="GLM-5.2",
        rag=shared_rag,
    )
    assert short_url_client._build_endpoint() == "https://api.scnet.ai/api/llm/v1/chat/completions"
    assert short_url_client._model == "GLM-5.2"


def test_llm_client_scnet_think_tags_content_blocks_and_response_format_fallback(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证 SCNet 混合推理模型的 <think> 标签、分段 content 列表及 response_format 400 自动兼容降级请求。"""
    client = ComplianceLLMClient(
        api_key="sk-scnet-mock-key",
        base_url="https://api.scnet.ai/api/llm/v1",
        model="Qwen3.8-Max",
        max_retries=0,
        rag=shared_rag,
    )
    contract_text = "第一条 资料留存：所有客户个人资料将无限期保留，协议终止后不予删除。"
    seen_payloads: list[dict[str, object]] = []

    def _mock_scnet_compat(req: object, timeout: float = 120.0) -> MagicMock:
        assert req.full_url == "https://api.scnet.ai/api/llm/v1/chat/completions"  # type: ignore[attr-defined]
        assert req.get_header("User-agent") == "GBA-Guard/0.1.0"  # type: ignore[attr-defined]
        assert timeout == 120.0
        payload = json.loads(req.data.decode("utf-8"))  # type: ignore[attr-defined]
        seen_payloads.append(payload)

        # 第一次带 response_format 时模拟特定后端返回 HTTP 400 不支持 json_object
        if "response_format" in payload:
            err_fp = io.BytesIO(b'{"error":{"message":"response_format json_object is not supported"}}')
            raise urllib.error.HTTPError(
                url=req.full_url,  # type: ignore[attr-defined]
                code=400,
                msg="Bad Request",
                hdrs=None,  # type: ignore[arg-type]
                fp=err_fp,
            )

        # 第二次自动剥离 response_format 后返回含 thinking 块 + <think> 标签 + ```json 围栏的分段消息
        finding_json = json.dumps(
            {
                "findings": [
                    {
                        "finding_type": "risky_clause",
                        "title": "约定无限期保留个人资料违规",
                        "severity": "medium",
                        "rule_id": "PDPO-DPP2",
                        "quote": "所有客户个人资料将无限期保留，协议终止后不予删除。",
                        "description": "违反 DPP2 保留期限制。",
                        "suggestion": "明确终止后三十日内安全销毁。",
                    }
                ]
            },
            ensure_ascii=False,
        )
        resp_envelope = {
            "id": "chatcmpl-scnet-test",
            "model": "Qwen3.8-Max",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "thinking", "thinking": "先核对香港私隐条例第26条..."},
                            {
                                "type": "text",
                                "text": f"<think>内部复核完成</think>\nHere is the JSON:\n```json\n{finding_json}\n```",
                            },
                        ],
                    },
                }
            ],
        }
        cm = MagicMock()
        cm.__enter__.return_value = io.BytesIO(
            json.dumps(resp_envelope, ensure_ascii=False).encode("utf-8")
        )
        cm.__exit__.return_value = False
        return cm

    with patch("urllib.request.urlopen", side_effect=_mock_scnet_compat):
        out = client.analyze(contract_text)

    assert len(seen_payloads) == 2
    assert "response_format" in seen_payloads[0]
    assert "response_format" not in seen_payloads[1]
    assert out["mode"] == "llm"
    assert out["model"] == "Qwen3.8-Max"
    assert len(out["candidate_findings"]) == 1
    assert out["candidate_findings"][0]["rule_id"] == "PDPO-DPP2"
    assert out["candidate_findings"][0]["start"] is not None


def test_llm_client_scnet_sse_streaming_avoids_nonstream_408_timeout(
    shared_rag: HKComplianceRAG,
) -> None:
    """验证 SCNet 网关默认启用 stream=True 并可完整重组 SSE data: 分块（彻底规避 phase:nonstream HTTP 408 超时）。"""
    client = ComplianceLLMClient(
        api_key="sk-scnet-sse-key",
        base_url="https://api.scnet.ai/api/llm/v1",
        model="Qwen3.8-Max",
        max_retries=0,
        rag=shared_rag,
    )
    assert client._stream is True

    contract_text = "第一条 跨境同步：乙方可将香港客户个人资料同步至深圳服务器，无需征得同意。"
    full_json = json.dumps(
        {
            "findings": [
                {
                    "finding_type": "risky_clause",
                    "title": "跨境传输缺少单独同意",
                    "severity": "high",
                    "rule_id": "GBA-SCC-01",
                    "quote": "乙方可将香港客户个人资料同步至深圳服务器，无需征得同意。",
                    "description": "缺少单独同意。",
                    "suggestion": "补充单独同意条款。",
                }
            ]
        },
        ensure_ascii=False,
    )
    sse_chunks = [
        "data: " + json.dumps({"id": "c1", "choices": [{"index": 0, "delta": {"role": "assistant", "reasoning_content": "核对GBA-SCC-01..."}}]}, ensure_ascii=False) + "\n\n",
        "data: " + json.dumps({"id": "c1", "choices": [{"index": 0, "delta": {"content": full_json[:20]}}]}, ensure_ascii=False) + "\n\n",
        "data: " + json.dumps({"id": "c1", "choices": [{"index": 0, "delta": {"content": full_json[20:]}}]}, ensure_ascii=False) + "\n\n",
        "data: [DONE]\n\n",
    ]
    raw_sse = "".join(sse_chunks).encode("utf-8")

    def _mock_sse_urlopen(req: object, timeout: float = 120.0) -> MagicMock:
        payload = json.loads(req.data.decode("utf-8"))  # type: ignore[attr-defined]
        assert payload["stream"] is True
        assert "text/event-stream" in (req.get_header("Accept") or "")  # type: ignore[attr-defined]
        cm = MagicMock()
        cm.__enter__.return_value = io.BytesIO(raw_sse)
        cm.__exit__.return_value = False
        return cm

    with patch("urllib.request.urlopen", side_effect=_mock_sse_urlopen):
        out = client.analyze(contract_text)

    assert out["mode"] == "llm"
    assert len(out["candidate_findings"]) == 1
    assert out["candidate_findings"][0]["rule_id"] == "GBA-SCC-01"
    assert out["candidate_findings"][0]["start"] is not None



