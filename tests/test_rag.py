"""香港合规知识库与轻量级本地混合检索模块（app/services/rag.py）单元测试。

覆盖核心验收场景：
0. 知识库 JSON 完整性校验（>=16 条规则、覆盖 4 大类、每条均含 citation 与合法 severity）；
1. 查询香港 PDPO（DPP1–DPP6）与 PCPD 2026《代理式人工智能私隐指引》条款及日志零明文检查；
2. 查询 2026「468」连续性合约 / eMPF 供款、大湾区跨境标准合同及商业开户核对红线条款（繁/简/英及脱敏文本）；
3. 空输入、非法 top_k 参数及缺失 citation 规则文件的异常拦截；
4. 完全无关文本（含“香港/公司”背景词或含 ai/br/ci/68 子串的英文句子）返回空列表防误召回兜底。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from app.services.rag import (
    DEFAULT_RULES_PATH,
    VALID_CATEGORIES,
    VALID_SEVERITIES,
    HKComplianceRAG,
    RAGSearchError,
)

REQUIRED_RESULT_KEYS: frozenset[str] = frozenset(
    {
        "rule_id",
        "category",
        "title",
        "citation",
        "severity",
        "summary",
        "score",
        "matched_keywords",
    }
)


@pytest.fixture(scope="module")
def rag_engine() -> HKComplianceRAG:
    """加载默认香港合规知识库的混合检索实例。"""
    return HKComplianceRAG()


def _assert_valid_results(results: list[dict[str, Any]], max_k: int = 5) -> None:
    """通用断言：验证检索结果字段齐全、citation 非空、按 score 降序且不超过 top_k。"""
    assert 1 <= len(results) <= max_k
    scores = [item["score"] for item in results]
    assert scores == sorted(scores, reverse=True)

    for item in results:
        assert REQUIRED_RESULT_KEYS.issubset(item.keys())
        assert isinstance(item["rule_id"], str) and item["rule_id"].strip()
        assert item["category"] in VALID_CATEGORIES
        assert isinstance(item["title"], str) and item["title"].strip()
        assert isinstance(item["citation"], str) and len(item["citation"].strip()) >= 8
        assert item["severity"] in VALID_SEVERITIES
        assert isinstance(item["summary"], str) and item["summary"].strip()
        assert isinstance(item["score"], float) and item["score"] > 0
        assert isinstance(item["matched_keywords"], list)


# ==================== 第零组：知识库结构与规模验收 ====================


def test_knowledge_base_has_at_least_16_rules_across_four_categories(
    rag_engine: HKComplianceRAG,
) -> None:
    """验证知识库至少包含 16 条结构化规则，完整覆盖 4 大类且全部具备权威条文出处。"""
    assert DEFAULT_RULES_PATH.exists()
    rules = rag_engine.rules
    assert len(rules) >= 16

    categories_present = {r["category"] for r in rules}
    assert categories_present == VALID_CATEGORIES

    for rule in rules:
        assert rule["citation"].strip()
        assert rule["severity"] in VALID_SEVERITIES
        assert isinstance(rule["keywords"], list) and len(rule["keywords"]) >= 5


# ==================== 第一组：查 PDPO 保障资料原则与 PCPD 2026 代理式 AI 指引 ====================


def test_search_pdpo_dpp_principles_mixed_trad_simp_en(
    rag_engine: HKComplianceRAG,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证繁/简/英混排及带脱敏占位符的隐私条款能精准命中香港 PDPO 对应 DPP 原则，且日志零原文泄露。"""
    caplog.set_level(logging.DEBUG)

    secret_clause_marker = "未经客户自愿订明同意擅自将资料用于直接促销并拒绝查阅改正"
    query = (
        f"本平台收集客戶 [HKID_1] 與聯絡電話 [HK_PHONE_1] 後永久無限期保留，"
        f"{secret_clause_marker}（無 Prescribed Consent 即作 Direct Marketing），"
        f"且不接受資料當事人提出的查閱資料要求（DAR）。"
    )

    results = rag_engine.search(query, top_k=4)
    _assert_valid_results(results, max_k=4)

    hit_ids = {r["rule_id"] for r in results}
    hit_categories = {r["category"] for r in results}
    assert "HK_PDPO" in hit_categories
    # 应命中 DPP3（订明同意/直接促销），并关联命中 DPP2（无限期保留）或 DPP6（DAR 查阅要求）
    assert "PDPO-DPP3" in hit_ids
    assert hit_ids & {"PDPO-DPP2", "PDPO-DPP6"}

    # 安全红线：任何级别日志中均不得包含输入查询文本正文
    assert secret_clause_marker not in caplog.text
    assert "[HKID_1]" not in caplog.text


def test_search_pcpd_2026_agentic_ai_privacy_guidelines(
    rag_engine: HKComplianceRAG,
) -> None:
    """验证查香港私隐专员公署 2026《代理式人工智能私隐指引》五大核心要求均可准确召回。"""
    query = (
        "审查 Agentic AI 系统架构：智能体具备数据库全量读写管理员权限（违反 Least Privilege），"
        "未做本地前置脱敏即将客户原始资料拼入外部云端 LLM Prompt，"
        "高风险开户审批全自动执行无 Human-in-the-Loop 人工覆核，未记录操作审计日志，且会话记忆永不销毁。"
    )

    results = rag_engine.search(query, top_k=5)
    _assert_valid_results(results, max_k=5)

    hit_categories = [r["category"] for r in results]
    hit_ids = {r["rule_id"] for r in results}

    assert hit_categories[0] == "PCPD_AGENTIC_2026"
    # 核心规则（最小权限、前置脱敏、人工复核、审计日志、保留销毁）至少命中 3 条以上进入 Top 5
    expected_agentic_ids = {
        "PCPD-AGENT-01",
        "PCPD-AGENT-02",
        "PCPD-AGENT-03",
        "PCPD-AGENT-04",
        "PCPD-AGENT-05",
    }
    assert len(hit_ids & expected_agentic_ids) >= 3
    assert all("2026" in r["citation"] for r in results if r["category"] == "PCPD_AGENTIC_2026")


# ==================== 第二组：查 468 雇佣/eMPF、大湾区跨境标准合同与商业开户红线 ====================


def test_search_hk_468_employment_and_empf_traditional_chinese(
    rag_engine: HKComplianceRAG,
) -> None:
    """验证繁体香港雇佣合约条款可精准检索到 2026「468」连续性合约新规与 eMPF 积金易供款红线。"""
    query = (
        "兼職店員連續受僱於本公司滿 4 星期，期間四星期累計工作達 68 小時（每週約 17 小時）；"
        "雙方同意本合約不屬於《僱傭條例》下的連續性合約，僱主無須於首 60 日內透過積金易（eMPF）平台申報及繳付強積金供款。"
    )

    results = rag_engine.search(query, top_k=3)
    _assert_valid_results(results, max_k=3)

    top_two_ids = {results[0]["rule_id"], results[1]["rule_id"]}
    assert top_two_ids == {"HK-EO-468", "HK-MPF-EMPF"}

    # 验证繁体查询命中的关键词列表非空且保留了匹配的词面
    for item in results[:2]:
        assert len(item["matched_keywords"]) >= 2


def test_search_gba_cross_border_standard_contract_and_commercial_redlines(
    rag_engine: HKComplianceRAG,
) -> None:
    """验证大湾区跨境数据传输标准合同条款及香港商业开户核对红线（BR/币种金额/授权签字）均可准确召回。"""
    # 2a. 大湾区个人信息跨境流动标准合同场景
    gba_query = (
        "香港主体每日将粤港澳大湾区客户个人信息跨境传输至深圳关联接收方，"
        "未履行告知同意及大湾区标准合同 10 个工作日备案，接收方拟再转移至大湾区以外第三方，"
        "且发生数据泄露安全事件时不向网信部门或私隐专员公署通报。"
    )
    gba_results = rag_engine.search(gba_query, top_k=4)
    _assert_valid_results(gba_results, max_k=4)
    gba_ids = {r["rule_id"] for r in gba_results}
    assert len(gba_ids & {"GBA-SCC-01", "GBA-SCC-02", "GBA-SCC-03", "GBA-SCC-04"}) >= 3

    # 2b. 香港商业开户单据核对红线场景（含脱敏占位符 [HK_BR_1] 与 [BANK_ACC_1]）
    comm_query = (
        "企业商业开户申请表公司名与商业登记证 [HK_BR_1] 登记名称不一致；"
        "结算条款大写金额港币壹佰万元整与小写 USD 100,000.00 币种金额不符（收款账号 [BANK_ACC_1]）；"
        "合同未经董事会决议委任获授权签署人（Authorized Signatory），由销售人员无权代签。"
    )
    comm_results = rag_engine.search(comm_query, top_k=3)
    _assert_valid_results(comm_results, max_k=3)
    comm_ids = {r["rule_id"] for r in comm_results}
    assert comm_ids == {"HK-COMM-01", "HK-COMM-02", "HK-COMM-03"}


def test_search_pure_english_cross_border_and_indefinite_retention_recalls_dpp2(
    rag_engine: HKComplianceRAG,
) -> None:
    """验证纯英文跨境传输与永久保留条款同时召回 GBA-SCC-01 与 PDPO-DPP2，不被单一类别词法回声挤出 Top-6。"""
    en_query = (
        "Cross-Border Cloud Hosting Agreement (HK & GBA)\n"
        "1. Service Fee: Total annual hosting fee is HKD 250,000.00.\n"
        "2. Data Processing: The Vendor may execute cross-border personal data transfer of "
        "Hong Kong customer portfolios to Guangzhou backup nodes without prior consent from data subjects.\n"
        "3. Retention Policy: Vendor shall retain all customer personal data indefinitely even after contract expiration."
    )
    en_results = rag_engine.search(en_query, top_k=6)
    _assert_valid_results(en_results, max_k=6)
    hit_ids = [r["rule_id"] for r in en_results]
    assert "GBA-SCC-01" in hit_ids
    assert "PDPO-DPP2" in hit_ids
    assert hit_ids.index("PDPO-DPP2") <= 2

    # 同时确认含 indefinitely 的无关日常英文句子不会误召回任何隐私法规
    assert rag_engine.search(
        "The outdoor concert was postponed indefinitely due to heavy rain.",
        top_k=3,
    ) == []


@pytest.mark.parametrize(
    ("short_query", "expected_rule_or_category"),
    [
        ("香港 PDPO", "HK_PDPO"),
        ("DPP1 收集目的", "PDPO-DPP1"),
        ("DPP2 保留期", "PDPO-DPP2"),
        ("DPP3 訂明同意", "PDPO-DPP3"),
        ("DPP4 資料保安", "PDPO-DPP4"),
        ("DPP5 私隱政策透明度", "PDPO-DPP5"),
        ("DPP6 查閱及改正", "PDPO-DPP6"),
        ("468 新规", "HK-EO-468"),
        ("連續性合約 68小時", "HK-EO-468"),
        ("eMPF 積金易供款", "HK-MPF-EMPF"),
        ("代理式 AI 指引", "PCPD_AGENTIC_2026"),
        ("PCPD Agentic AI 最小權限", "PCPD-AGENT-01"),
        ("前置脫敏 LLM", "PCPD-AGENT-02"),
        ("Human-in-the-Loop 人工覆核", "PCPD-AGENT-03"),
        ("操作審計日誌", "PCPD-AGENT-04"),
        ("數據保留與銷毀", "PCPD-AGENT-05"),
        ("跨境傳輸告知同意", "GBA-SCC-01"),
        ("接收方保護義務", "GBA-SCC-02"),
        ("跨境安全事件通報", "GBA-SCC-03"),
        ("商業登記證公司名一致", "HK-COMM-01"),
        ("幣種金額核對", "HK-COMM-02"),
        ("董事會授權簽字", "HK-COMM-03"),
    ],
)
def test_atomic_core_queries_always_hit_expected_rule_or_category(
    rag_engine: HKComplianceRAG,
    short_query: str,
    expected_rule_or_category: str,
) -> None:
    """验证高频短词查询（PDPO / DPP1-6 / 468新规 / 代理式AI指引 / 跨境合同 / 开户红线）首位或前二必中目标条款。"""
    results = rag_engine.search(short_query, top_k=3)
    _assert_valid_results(results, max_k=3)
    top_ids = {r["rule_id"] for r in results[:2]}
    top_cats = {r["category"] for r in results[:2]}
    assert expected_rule_or_category in top_ids or expected_rule_or_category in top_cats



# ==================== 第三组：空输入、非法参数与缺 citation 规则异常拦截 ====================


@pytest.mark.parametrize("invalid_query", ["", "   ", "\n\t  ", None])
def test_empty_or_none_query_raises_error(
    rag_engine: HKComplianceRAG,
    invalid_query: Any,
) -> None:
    """验证空字符串、纯空白字符或 None 查询必须拦截并抛出 RAGSearchError（ValueError 子类）。"""
    with pytest.raises(RAGSearchError, match="不能为空"):
        rag_engine.search(invalid_query)


@pytest.mark.parametrize("invalid_top_k", [0, -1, -10, True, False, "5"])
def test_invalid_top_k_raises_error(
    rag_engine: HKComplianceRAG,
    invalid_top_k: Any,
) -> None:
    """验证非正整数或布尔类型的 top_k 参数抛出 RAGSearchError。"""
    with pytest.raises(RAGSearchError, match="top_k"):
        rag_engine.search("PDPO DPP1 收集个人资料目的", top_k=invalid_top_k)


def test_rule_missing_citation_fails_validation(tmp_path: Path) -> None:
    """验证当知识库 JSON 中存在缺少 citation 出处的规则时，初始化阶段即严格拦截失败。"""
    broken_rules = [
        {
            "rule_id": "BROKEN-01",
            "category": "HK_PDPO",
            "title": "缺少法条出处的测试规则",
            "citation": "   ",
            "severity": "high",
            "summary": "测试缺失 citation 时的校验拦截",
            "keywords": ["PDPO", "测试"],
        }
    ]
    bad_json = tmp_path / "broken_rules.json"
    bad_json.write_text(json.dumps(broken_rules, ensure_ascii=False), encoding="utf-8")

    with pytest.raises(RAGSearchError, match="citation"):
        HKComplianceRAG(rules_path=bad_json)


# ==================== 第四组：完全无关文本与易混淆子串边界兜底 ====================


@pytest.mark.parametrize(
    "unrelated_text",
    [
        "今天香港天气晴朗，我们公司同事中午去中环茶餐厅吃云吞面、菠萝油配冻柠茶，周末去太平山顶看夜景。",
        "Please send an email to the city library regarding order 16800 for wooden chairs and brown desks.",
        "def quicksort(arr): return arr if len(arr) <= 1 else quicksort([x for x in arr[1:] if x < arr[0]])",
        "？？？---！！！……",
    ],
)
def test_unrelated_text_returns_empty_without_false_positives(
    rag_engine: HKComplianceRAG,
    unrelated_text: str,
) -> None:
    """验证完全无关的日常中英文、代码片段（即使含香港/公司或 email/library/city/16800 子串）返回空列表。"""
    results = rag_engine.search(unrelated_text, top_k=5)
    assert results == []
