"""香港开户与跨境合同确定性硬校验工具层与 MCP 封装入口单元测试。

覆盖五大核心场景：
1. 正常全通过用例（公司名/8位BR规范化一致、HKD 精确汇总一致、非 468 工时且含 MPF、低违约金 <=10%）；
2. 高风险与中风险检出用例（公司名漏字/简称/BR不符、“元”/“$”/空币种/多币种混用/总额对不上、4周累计68小时触发468新规、满60天缺MPF、违约金15%中风险与35%高风险）；
3. 边界与异常输入拦截用例（空参数、负数工时/金额、布尔值伪装数字、零或负合同金额等均抛出 DeterministicCheckError）；
4. mcp_server.py 的 list_tools() 与 call_tool() 调度及未知工具/非法参数报错测试；
5. create_fastmcp_server() 在无 fastmcp 环境安全降级及有 fastmcp 环境自动注册 4 个工具的兼容性测试。
"""

from __future__ import annotations

import logging
import sys
import types
from typing import Any

import pytest

from app.mcp_server import (
    MCPToolError,
    call_tool,
    create_fastmcp_server,
    list_tools,
)
from app.services.deterministic_tools import (
    DeterministicCheckError,
    verify_company_identity,
    verify_currency_and_amounts,
    verify_employment_468_and_mpf,
    verify_penalty_cap,
)

UNIFIED_KEYS: frozenset[str] = frozenset(
    {"passed", "risk_level", "rule_ids", "issues", "summary"}
)


def _assert_unified_schema(res: dict[str, Any]) -> None:
    """校验返回结果符合统一结构化字典契约。"""
    assert UNIFIED_KEYS.issubset(res.keys())
    assert isinstance(res["passed"], bool)
    assert res["risk_level"] in {"low", "medium", "high"}
    assert isinstance(res["rule_ids"], list)
    assert isinstance(res["issues"], list)
    assert isinstance(res["summary"], str) and res["summary"].strip()


# ==================== 第一组：正常全通过用例 & 日志零明文验证 ====================


def test_all_four_tools_pass_on_compliant_inputs_without_leaking_pii_in_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """验证公司名/BR一致、HKD 精确加总一致、非 468 工时、低违约金全部通过，且日志零敏感明文。"""
    caplog.set_level(logging.DEBUG)

    # 1. 公司名（含大小写、全半角括号与多余空格差异）及 8 位 BR 号一致
    secret_co = "香江智赋（香港）贸易有限公司"
    secret_br = "38492011"
    r_co = verify_company_identity(
        doc_a_name=f"  {secret_co}  ",
        doc_b_name="香江智赋(香港)贸易有限公司",
        br_a=secret_br,
        br_b=" 38492011 ",
    )
    _assert_unified_schema(r_co)
    assert r_co["passed"] is True
    assert r_co["risk_level"] == "low"
    assert r_co["rule_ids"] == []
    assert r_co["issues"] == []
    assert r_co["name_matched"] is True
    assert r_co["br_matched"] is True

    # 英文大小写与常见标点规范化一致
    r_co_en = verify_company_identity(
        "  HONG KONG   GBA  TECH,  LIMITED. ",
        "Hong Kong GBA Tech Limited",
    )
    assert r_co_en["passed"] is True

    # 2. HKD 币种明确且 Decimal 精确汇总一致（覆盖二进制浮点 0.1+0.2=0.3 场景与 0.01 容差边界）
    r_amt = verify_currency_and_amounts(
        items=[
            {"currency": "HKD", "amount": 100000.10},
            {"currency": "hkd", "amount": 200000.20},
        ],
        declared_total=300000.30,
        expected_currency="HKD",
    )
    _assert_unified_schema(r_amt)
    assert r_amt["passed"] is True
    assert r_amt["risk_level"] == "low"
    assert r_amt["rule_ids"] == []
    assert r_amt["calculated_total"] == 300000.30

    # 3. 非 468 连续性合约工时（4周累计 51 小时 < 68，每周 < 17）且强积金合规
    r_emp = verify_employment_468_and_mpf(
        weekly_hours=[12.0, 14.5, 15.0, 9.5],
        employed_days=45,
        has_mpf_clause=False,
    )
    _assert_unified_schema(r_emp)
    assert r_emp["passed"] is True
    assert r_emp["risk_level"] == "low"
    assert r_emp["is_continuous_contract"] is False
    assert r_emp["rule_ids"] == []

    # 4. 低违约金（<= 10%）：直接百分比与金额自动折算两种传参方式均通过
    r_pen_pct = verify_penalty_cap(penalty_rate_pct=10.0)
    _assert_unified_schema(r_pen_pct)
    assert r_pen_pct["passed"] is True
    assert r_pen_pct["risk_level"] == "low"

    r_pen_amt = verify_penalty_cap(contract_amount=500000.0, penalty_amount=25000.0)
    assert r_pen_amt["passed"] is True
    assert r_pen_amt["effective_penalty_rate_pct"] == 5.0

    # 验证运行日志中绝不泄露公司名称或商业登记证号明文
    assert secret_co not in caplog.text
    assert secret_br not in caplog.text


# ==================== 第二组：高风险与中风险精准检出用例 ====================


def test_company_identity_flags_missing_words_abbreviations_and_br_mismatch() -> None:
    """验证公司名漏字、英文简称（Ltd vs Limited）、BR 格式非 8 位或 BR 不一致均标高风险 HK-COMM-01。"""
    # 中文漏掉“贸易”二字
    res_missing = verify_company_identity("香江智赋贸易有限公司", "香江智赋有限公司")
    _assert_unified_schema(res_missing)
    assert res_missing["passed"] is False
    assert res_missing["risk_level"] == "high"
    assert res_missing["rule_ids"] == ["HK-COMM-01"]
    assert len(res_missing["issues"]) >= 1

    # 英文将 Limited 简写为 Ltd
    res_abbr = verify_company_identity(
        "Hong Kong GBA Trading Limited",
        "Hong Kong GBA Trading Ltd.",
    )
    assert res_abbr["passed"] is False
    assert res_abbr["risk_level"] == "high"
    assert res_abbr["rule_ids"] == ["HK-COMM-01"]

    # 公司名一致但 BR 号不一致 / 格式不足 8 位
    res_br_diff = verify_company_identity(
        "香江智赋贸易有限公司",
        "香江智赋贸易有限公司",
        br_a="38492011",
        br_b="38492099",
    )
    assert res_br_diff["passed"] is False
    assert res_br_diff["risk_level"] == "high"
    assert res_br_diff["rule_ids"] == ["HK-COMM-01"]
    assert res_br_diff["br_matched"] is False

    res_br_bad_fmt = verify_company_identity(
        "香江智赋贸易有限公司",
        "香江智赋贸易有限公司",
        br_a="12345",
        br_b="12345",
    )
    assert res_br_bad_fmt["passed"] is False
    assert res_br_bad_fmt["rule_ids"] == ["HK-COMM-01"]


@pytest.mark.parametrize("ambiguous_ccy", ["元", "$", "HK$", "港币", "", "   ", None])
def test_currency_flags_ambiguous_symbols_mixed_currencies_and_total_mismatch(
    ambiguous_ccy: str | None,
) -> None:
    """验证“元”“$”或空币种、多币种混用及分项加总不等于声明总额均触发高风险 HK-COMM-02。"""
    res_ambig = verify_currency_and_amounts(
        items=[{"currency": ambiguous_ccy, "amount": 50000.0}],
        declared_total=50000.0,
    )
    _assert_unified_schema(res_ambig)
    assert res_ambig["passed"] is False
    assert res_ambig["risk_level"] == "high"
    assert res_ambig["rule_ids"] == ["HK-COMM-02"]

    # 多币种混用（HKD + USD）
    res_mixed = verify_currency_and_amounts(
        items=[
            {"currency": "HKD", "amount": 60000.0},
            {"currency": "USD", "amount": 40000.0},
        ],
        declared_total=100000.0,
    )
    assert res_mixed["passed"] is False
    assert res_mixed["risk_level"] == "high"
    assert res_mixed["rule_ids"] == ["HK-COMM-02"]

    # 币种均为 HKD，但分项汇总 95000 != 声明总额 100000
    res_mismatch = verify_currency_and_amounts(
        items=[
            {"currency": "HKD", "amount": 45000.0},
            {"currency": "HKD", "amount": 50000.0},
        ],
        declared_total=100000.0,
    )
    assert res_mismatch["passed"] is False
    assert res_mismatch["risk_level"] == "high"
    assert res_mismatch["rule_ids"] == ["HK-COMM-02"]
    assert res_mismatch["total_matched"] is False


def test_employment_468_sliding_window_and_60day_mpf_redlines() -> None:
    """验证 4 周累计满 68 小时（含拆散单周工时手法）触发 HK-EO-468，满 60 天缺 MPF 触发 HK-MPF-EMPF。"""
    # 1. 典型滑动窗口与拆散工时案例：前 4 周 0+22+22+22=66 未满，后 4 周 22+22+22+2=68 恰好触达「468」门槛！
    res_468 = verify_employment_468_and_mpf(
        weekly_hours=[0.0, 22.0, 22.0, 22.0, 2.0],
        employed_days=35,
        has_mpf_clause=True,
    )
    _assert_unified_schema(res_468)
    assert res_468["passed"] is False
    assert res_468["risk_level"] == "high"
    assert res_468["is_continuous_contract"] is True
    assert res_468["rule_ids"] == ["HK-EO-468"]
    assert res_468["max_4week_hours"] == 68.0

    # 边界对照：4 周累计 67.99 小时且存在单周 < 17 小时则不触发
    res_below = verify_employment_468_and_mpf(
        weekly_hours=[22.0, 22.0, 22.0, 1.99],
        employed_days=28,
        has_mpf_clause=True,
    )
    assert res_below["passed"] is True
    assert res_below["is_continuous_contract"] is False

    # 2. 工时未满 468，但受雇满 60 天且缺失 MPF 强积金条款 -> 命中 HK-MPF-EMPF
    res_mpf = verify_employment_468_and_mpf(
        weekly_hours=[8.0, 8.0, 8.0, 8.0],
        employed_days=60,
        has_mpf_clause=False,
    )
    _assert_unified_schema(res_mpf)
    assert res_mpf["passed"] is False
    assert res_mpf["risk_level"] == "high"
    assert res_mpf["is_continuous_contract"] is False
    assert res_mpf["rule_ids"] == ["HK-MPF-EMPF"]

    # 3. 同时违反 468 与 60 天 eMPF 两项红线
    res_both = verify_employment_468_and_mpf(
        weekly_hours=[18.0, 18.0, 18.0, 18.0],
        employed_days=90,
        has_mpf_clause=False,
    )
    assert res_both["passed"] is False
    assert res_both["is_continuous_contract"] is True
    assert res_both["rule_ids"] == ["HK-EO-468", "HK-MPF-EMPF"]


def test_penalty_cap_flags_high_above_20_and_medium_between_10_and_20() -> None:
    """验证违约金 35% 判高风险（>20%），15% 判中风险（10%~20%）。"""
    res_high = verify_penalty_cap(penalty_rate_pct=35.0)
    _assert_unified_schema(res_high)
    assert res_high["passed"] is False
    assert res_high["risk_level"] == "high"
    assert res_high["effective_penalty_rate_pct"] == 35.0

    res_high_by_amt = verify_penalty_cap(contract_amount=100000.0, penalty_amount=35000.0)
    assert res_high_by_amt["passed"] is False
    assert res_high_by_amt["risk_level"] == "high"

    res_med = verify_penalty_cap(contract_amount=200000.0, penalty_amount=30000.0)
    _assert_unified_schema(res_med)
    assert res_med["passed"] is False
    assert res_med["risk_level"] == "medium"
    assert res_med["effective_penalty_rate_pct"] == 15.0


# ==================== 第三组：边界与异常输入抛出 DeterministicCheckError ====================


def test_invalid_or_negative_inputs_raise_deterministic_check_error() -> None:
    """验证空参数、负数工时/金额、布尔伪装数值、非法类型均抛出 DeterministicCheckError（ValueError 子类）。"""
    assert issubclass(DeterministicCheckError, ValueError)

    # 1. 公司名校验异常
    with pytest.raises(DeterministicCheckError):
        verify_company_identity("", "香江智赋有限公司")
    with pytest.raises(DeterministicCheckError):
        verify_company_identity("... --- ()", "香江智赋有限公司")
    with pytest.raises(DeterministicCheckError):
        verify_company_identity("香江智赋有限公司", "香江智赋有限公司", br_a=12345678)  # type: ignore[arg-type]

    # 2. 币种与金额校验异常
    with pytest.raises(DeterministicCheckError):
        verify_currency_and_amounts([])
    with pytest.raises(DeterministicCheckError):
        verify_currency_and_amounts([{"currency": "HKD", "amount": -100.0}])
    with pytest.raises(DeterministicCheckError):
        verify_currency_and_amounts([{"currency": "HKD", "amount": True}])
    with pytest.raises(DeterministicCheckError):
        verify_currency_and_amounts(
            [{"currency": "HKD", "amount": 100.0}],
            declared_total=-1.0,
        )

    # 3. 雇佣 468 与 MPF 校验异常
    with pytest.raises(DeterministicCheckError):
        verify_employment_468_and_mpf([])
    with pytest.raises(DeterministicCheckError):
        verify_employment_468_and_mpf([16.0, -2.0, 18.0, 18.0])
    with pytest.raises(DeterministicCheckError):
        verify_employment_468_and_mpf([200.0, 10.0, 10.0, 10.0])
    with pytest.raises(DeterministicCheckError):
        verify_employment_468_and_mpf([10.0, 10.0], employed_days=-5)
    with pytest.raises(DeterministicCheckError):
        verify_employment_468_and_mpf([10.0, 10.0], employed_days=True)  # type: ignore[arg-type]

    # 4. 违约金比例校验异常
    with pytest.raises(DeterministicCheckError):
        verify_penalty_cap()
    with pytest.raises(DeterministicCheckError):
        verify_penalty_cap(contract_amount=100000.0)
    with pytest.raises(DeterministicCheckError):
        verify_penalty_cap(contract_amount=0.0, penalty_amount=1000.0)
    with pytest.raises(DeterministicCheckError):
        verify_penalty_cap(penalty_rate_pct=-5.0)
    with pytest.raises(DeterministicCheckError):
        verify_penalty_cap(penalty_rate_pct=float("nan"))


# ==================== 第四组：MCP 工具清单注册与 call_tool 调度测试 ====================


def test_mcp_list_tools_and_call_tool_dispatch() -> None:
    """验证 list_tools() 返回完整 4 个标准工具 Schema，且 call_tool() 可准确调度并拦截未知工具。"""
    tools = list_tools()
    assert len(tools) == 4
    tool_names = [t["name"] for t in tools]
    assert tool_names == [
        "verify_company_identity",
        "verify_currency_and_amounts",
        "verify_employment_468_and_mpf",
        "verify_penalty_cap",
    ]
    for tool in tools:
        assert isinstance(tool["description"], str) and tool["description"]
        assert tool["inputSchema"]["type"] == "object"

    # 验证通过 call_tool 正常调度 4 个工具
    r1 = call_tool(
        "verify_company_identity",
        {"doc_a_name": "GBA Guard Limited", "doc_b_name": "GBA Ltd"},
    )
    assert r1["passed"] is False and r1["rule_ids"] == ["HK-COMM-01"]

    r2 = call_tool(
        "verify_currency_and_amounts",
        {"items": [{"currency": "HKD", "amount": 8800.0}], "declared_total": 8800.0},
    )
    assert r2["passed"] is True

    r3 = call_tool(
        "verify_employment_468_and_mpf",
        {"weekly_hours": [17.0, 17.0, 17.0, 17.0], "employed_days": 30},
    )
    assert r3["is_continuous_contract"] is True and "HK-EO-468" in r3["rule_ids"]

    r4 = call_tool("verify_penalty_cap", {"penalty_rate_pct": 8.5})
    assert r4["passed"] is True

    # 未知工具名、空工具名、缺失必填参数或含未知参数均抛出 MCPToolError（DeterministicCheckError 子类）
    with pytest.raises(MCPToolError, match="未知"):
        call_tool("non_existent_tool", {})
    with pytest.raises(MCPToolError):
        call_tool("   ", {})
    with pytest.raises(MCPToolError, match="缺少必填参数"):
        call_tool("verify_company_identity", {"doc_a_name": "Only One Doc Ltd"})
    with pytest.raises(MCPToolError, match="未定义的参数"):
        call_tool("verify_penalty_cap", {"penalty_rate_pct": 5.0, "unexpected_key": 1})


# ==================== 第五组：可选 fastmcp 包装器兼容测试 ====================


def test_create_fastmcp_server_graceful_fallback_and_mocked_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证未安装 fastmcp 时不报错安全返回 None；安装 fastmcp 时自动完成 4 个工具注册。"""
    # 1. 模拟未安装 fastmcp 环境
    monkeypatch.setitem(sys.modules, "fastmcp", None)
    assert create_fastmcp_server() is None

    # 2. 模拟已安装 fastmcp 环境
    registered: list[str] = []

    class DummyFastMCP:
        def __init__(self, name: str) -> None:
            self.name = name

        def tool(self, name: str, description: str = "") -> Any:
            def _decorator(fn: Any) -> Any:
                registered.append(name)
                return fn

            return _decorator

    fake_module = types.ModuleType("fastmcp")
    fake_module.FastMCP = DummyFastMCP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fastmcp", fake_module)

    server = create_fastmcp_server("test-gba-mcp")
    assert server is not None
    assert server.name == "test-gba-mcp"
    assert registered == [
        "verify_company_identity",
        "verify_currency_and_amounts",
        "verify_employment_468_and_mpf",
        "verify_penalty_cap",
    ]
