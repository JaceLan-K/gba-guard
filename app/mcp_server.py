"""GBA-Guard 确定性合规校验工具轻量级 MCP（Model Context Protocol）封装与调度入口。

设计目标：
1. 零重型依赖直接可用：核心暴露 `list_tools()` 与 `call_tool(name, arguments)`，仅依赖 Python 标准库即可在主服务与测试中直接调度。
2. 可选 `fastmcp` 无缝兼容：若运行环境已安装 `fastmcp`，可通过 `create_fastmcp_server()` 获取注册好 4 个确定性工具的 `FastMCP` 实例；若未安装则安全降级返回 `None`，绝不在导入或启动时报错。
3. 严格隐私日志：调度日志仅记录工具名称、通过状态与风险级别，绝不打印调用参数明文。
"""

from __future__ import annotations

import copy
import importlib.util
import inspect
import logging
from typing import Any, Callable

from app.services.deterministic_tools import (
    DeterministicCheckError,
    verify_company_identity,
    verify_currency_and_amounts,
    verify_employment_468_and_mpf,
    verify_penalty_cap,
)

logger = logging.getLogger(__name__)


class MCPToolError(DeterministicCheckError):
    """MCP 工具发现或调度异常（未知工具名、参数结构非法或缺失必填参数），继承自 DeterministicCheckError。"""


# 标准 MCP 工具元数据与 JSON Schema 清单
_MCP_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "verify_company_identity",
        "description": (
            "核对两份开户文件或跨境合同中的中英文公司法定名称与香港商业登记证号（8位数字 BR）是否严格一致，"
            "拦截简称、漏字或 BR 号不符（对应规则 HK-COMM-01）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "doc_a_name": {
                    "type": "string",
                    "description": "文档 A（如开户申请表或合同抬头）中的公司法定名称",
                },
                "doc_b_name": {
                    "type": "string",
                    "description": "文档 B（如商业登记证或公司注册证书）中的公司法定名称",
                },
                "br_a": {
                    "type": ["string", "null"],
                    "description": "可选，文档 A 中的香港商业登记证号（8位数字主体号或完整登记证号）",
                },
                "br_b": {
                    "type": ["string", "null"],
                    "description": "可选，文档 B 中的香港商业登记证号（8位数字主体号或完整登记证号）",
                },
            },
            "required": ["doc_a_name", "doc_b_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_currency_and_amounts",
        "description": (
            "核对合同或结算单据分项金额的币种代码标准性（HKD/CNY/CNH/USD 等）与 Decimal 精确汇总一致性，"
            "拦截“元”“$”等模糊币种、多币种混用及分项加总与声明总额不符（对应规则 HK-COMM-02）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "description": "分项金额列表，每项包含 currency（币种代码）与 amount（非负金额）",
                    "items": {
                        "type": "object",
                        "properties": {
                            "currency": {"type": ["string", "null"]},
                            "amount": {"type": "number"},
                        },
                        "required": ["amount"],
                    },
                },
                "declared_total": {
                    "type": ["number", "null"],
                    "description": "可选，合同或单据声明的总金额（容差 0.01）",
                },
                "expected_currency": {
                    "type": ["string", "null"],
                    "description": "可选，约定结算的标准币种代码（如 HKD）",
                },
            },
            "required": ["items"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_employment_468_and_mpf",
        "description": (
            "按香港 2026《雇佣条例》「468」新规判定每周工时是否构成法定连续性合约（连续4周每周>=17小时或4周累计>=68小时，HK-EO-468），"
            "并核查受雇满60日是否具备强积金及积金易 eMPF 供款条款（HK-MPF-EMPF）。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "weekly_hours": {
                    "type": "array",
                    "description": "按时间顺序排列的每周工作小时数列表",
                    "items": {"type": "number"},
                },
                "employed_days": {
                    "type": "integer",
                    "description": "累计受雇天数（默认 0）",
                    "default": 0,
                },
                "has_mpf_clause": {
                    "type": "boolean",
                    "description": "合约是否包含强积金（MPF / eMPF）登记及供款安排条款（默认 True）",
                    "default": True,
                },
            },
            "required": ["weekly_hours"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_penalty_cap",
        "description": (
            "评估商事合同违约金比例上限：支持直接传入百分比或由违约金金额/合同总额自动折算；"
            "超过 20% 判高风险，10%~20% 判中风险，<=10% 通过。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "penalty_rate_pct": {
                    "type": ["number", "null"],
                    "description": "可选，违约金百分比数值（如 35 表示 35%）",
                },
                "contract_amount": {
                    "type": ["number", "null"],
                    "description": "可选，合同总金额（大于 0）",
                },
                "penalty_amount": {
                    "type": ["number", "null"],
                    "description": "可选，约定违约金具体金额（非负）",
                },
            },
            "additionalProperties": False,
        },
    },
)

_TOOL_HANDLERS: dict[str, Callable[..., dict[str, Any]]] = {
    "verify_company_identity": verify_company_identity,
    "verify_currency_and_amounts": verify_currency_and_amounts,
    "verify_employment_468_and_mpf": verify_employment_468_and_mpf,
    "verify_penalty_cap": verify_penalty_cap,
}

_TOOL_SIGNATURES: dict[str, inspect.Signature] = {
    name: inspect.signature(fn) for name, fn in _TOOL_HANDLERS.items()
}


def has_fastmcp_installed() -> bool:
    """检查当前运行环境是否可用 `fastmcp` 包。"""
    try:
        return importlib.util.find_spec("fastmcp") is not None
    except (ImportError, ValueError):
        return False


def list_tools() -> list[dict[str, Any]]:
    """返回全部确定性校验工具的标准 MCP 工具描述清单（深拷贝防外部篡改）。"""
    return copy.deepcopy(list(_MCP_TOOL_DEFINITIONS))


def call_tool(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """按工具名称调度执行对应的确定性合规校验工具并返回统一结构化结果字典。"""
    if not name or not isinstance(name, str) or not name.strip():
        logger.warning("MCP 工具调度被拒绝：工具名称为空")
        raise MCPToolError("MCP 工具名称不能为空")

    clean_name = name.strip()
    handler = _TOOL_HANDLERS.get(clean_name)
    if handler is None:
        logger.warning("MCP 工具调度被拒绝：未知工具 tool_name=%s", clean_name)
        raise MCPToolError(
            f"未知的 MCP 确定性校验工具: '{clean_name}'（可选工具: {', '.join(_TOOL_HANDLERS)}）"
        )

    if arguments is None:
        call_args: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        call_args = arguments
    else:
        logger.warning("MCP 工具调度被拒绝：arguments 非字典类型 tool_name=%s", clean_name)
        raise MCPToolError(f"工具 '{clean_name}' 的调用参数 arguments 必须为字典")

    sig = _TOOL_SIGNATURES[clean_name]
    allowed_params = set(sig.parameters.keys())
    unknown_params = sorted(set(call_args.keys()) - allowed_params)
    if unknown_params:
        logger.warning(
            "MCP 工具调度被拒绝：存在未知参数 tool_name=%s unknown_keys=%s",
            clean_name,
            unknown_params,
        )
        raise MCPToolError(f"工具 '{clean_name}' 包含未定义的参数: {', '.join(unknown_params)}")

    missing_required = [
        p_name
        for p_name, param in sig.parameters.items()
        if param.default is inspect.Parameter.empty and p_name not in call_args
    ]
    if missing_required:
        logger.warning(
            "MCP 工具调度被拒绝：缺少必填参数 tool_name=%s missing_keys=%s",
            clean_name,
            missing_required,
        )
        raise MCPToolError(f"工具 '{clean_name}' 缺少必填参数: {', '.join(missing_required)}")

    result = handler(**call_args)

    # 日志仅输出工具名与校验状态统计，绝不打印 arguments 敏感参数明文
    logger.info(
        "MCP 工具执行完成 tool_name=%s passed=%s risk_level=%s",
        clean_name,
        result.get("passed"),
        result.get("risk_level"),
    )
    return result


def create_fastmcp_server(server_name: str = "gba-guard-deterministic-tools") -> Any | None:
    """可选的 `fastmcp` 服务包装器：已安装时构建并注册 4 个确定性工具，未安装时安全降级返回 `None`。"""
    try:
        from fastmcp import FastMCP  # type: ignore[import-not-found]
    except ImportError:
        logger.info("当前环境未安装 fastmcp，跳过 FastMCP 实例初始化，可直接使用 list_tools/call_tool")
        return None

    mcp = FastMCP(server_name)
    for tool_def in _MCP_TOOL_DEFINITIONS:
        fn = _TOOL_HANDLERS[tool_def["name"]]
        mcp.tool(name=tool_def["name"], description=tool_def["description"])(fn)

    logger.info("FastMCP 服务初始化完成 server_name=%s tools_count=%d", server_name, len(_MCP_TOOL_DEFINITIONS))
    return mcp
