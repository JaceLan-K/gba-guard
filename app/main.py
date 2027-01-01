"""GBA-Guard FastAPI 主服务入口（Day 1–4 全链路合规审查、MCP 确定性核对、防幻觉复核、SHA-256 审计链与隐私销毁）。"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import Body, FastAPI, File, Form, Header, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.datastructures import State

from app.knowledge.demo_cases import get_demo_case, list_demo_cases
from app.mcp_server import call_tool
from app.services.amount_extractor import (
    build_blocked_amount_extraction_result,
    build_findings_from_amount_extraction,
    extract_and_verify_pdf_amounts,
)
from app.services.audit_store import AuditStore, AuditStoreError
from app.services.deterministic_tools import DeterministicCheckError
from app.services.injection_guard import InjectionGuardError, PromptInjectionGuard
from app.services.llm_client import ComplianceLLMClient
from app.services.parser import DocumentParseError, parse_document
from app.services.pii_guard import HongKongPIIGuard, InMemoryPIIVault, PIIGuardError
from app.services.rag import HKComplianceRAG, RAGSearchError
from app.services.verifier import ComplianceVerifier, VerifierError

load_dotenv()

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "10"))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024
PII_SESSION_CACHE_SIZE = int(os.getenv("PII_SESSION_CACHE_SIZE", "256"))
DEFAULT_AUDIT_DB_PATH = os.getenv("AUDIT_DB_PATH", "data/gba_guard_audit.db").strip() or "data/gba_guard_audit.db"


class _AppState(State):
    """支持按需延迟初始化 AuditStore 的应用状态容器。

    生产环境首次访问 `app.state.audit_store` 时自动按 `AUDIT_DB_PATH`（默认 `data/gba_guard_audit.db`）创建；
    测试环境可在导入 `app` 后直接将 `app.state.audit_store` 替换为 `tmp_path` 临时库，绝不污染仓库目录。
    """

    def __getattr__(self, key: Any) -> Any:
        if key == "audit_store" and "audit_store" not in self._state:
            configured_path = os.getenv("AUDIT_DB_PATH", DEFAULT_AUDIT_DB_PATH).strip()
            db_path = configured_path or DEFAULT_AUDIT_DB_PATH
            self._state["audit_store"] = AuditStore(db_path=db_path)
        return super().__getattr__(key)


app = FastAPI(
    title="GBA-Guard",
    description=(
        "港企开户与跨境合同安全审查 Agent — 集成本地可逆香港 PII 脱敏、提示词注入防线、"
        "MCP 确定性合规校验、防幻觉 Verifier、SQLite SHA-256 防篡改审计链与 HITL 人工审批"
    ),
    version="0.1.0",
)

# 配置 CORS 中间件，允许本地前端（Vite / Next.js / Streamlit / 本地静态页等）跨域调用
_raw_cors_origins = os.getenv("CORS_ALLOW_ORIGINS", "*").strip()
_cors_origins = (
    ["*"]
    if _raw_cors_origins == "*" or not _raw_cors_origins
    else [origin.strip() for origin in _raw_cors_origins.split(",") if origin.strip()]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=_cors_origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# 初始化核心无状态/纯内存组件并统一挂载至 app.state，便于测试隔离与替换
pii_guard = HongKongPIIGuard()
pii_vault = InMemoryPIIVault(max_sessions=PII_SESSION_CACHE_SIZE)
injection_guard = PromptInjectionGuard()
compliance_rag = HKComplianceRAG()
llm_client = ComplianceLLMClient(rag=compliance_rag)
compliance_verifier = ComplianceVerifier(rag=compliance_rag)

app.state = _AppState()
app.state.pii_guard = pii_guard
app.state.pii_vault = pii_vault
app.state.injection_guard = injection_guard
app.state.rag = compliance_rag
app.state.llm_client = llm_client
app.state.verifier = compliance_verifier

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ==================== 请求与响应 Pydantic 模型 ====================


class HealthResponse(BaseModel):
    """健康检查响应模型（严格保持 Day 1 向后兼容）。"""

    status: str = Field(default="ok", description="服务运行状态")
    service: str = Field(default="gba-guard", description="服务标识")
    version: str = Field(default="0.1.0", description="当前版本号")


class IngestPreviewResponse(BaseModel):
    """文档解析与本地可逆脱敏预览响应模型（严格保持 Day 1 向后兼容，绝不含原始敏感明文映射表）。"""

    session_id: str = Field(..., description="内存态脱敏会话 ID，用于后续在内存中按映射表还原原文")
    vault_token: str = Field(
        ...,
        description="仅驻留内存的会话级还原/销毁授权凭证（通过 X-Vault-Token 请求头校验，绝不落盘或入审计表）",
    )
    source_type: Literal["file", "text"] = Field(..., description="输入来源：file 或 text")
    filename: str | None = Field(default=None, description="上传文件名（已做安全脱敏处理）")
    original_length: int = Field(..., description="原始提取文本字符数")
    redacted_text: str = Field(..., description="脱敏后的安全文本")
    summary: dict[str, int] = Field(..., description="各类敏感实体命中替换次数统计")
    total_redactions: int = Field(..., description="本次脱敏替换总次数")
    unique_entities: int = Field(..., description="去重后的唯一敏感实体数量")


class ReviewRequest(BaseModel):
    """JSON 全链路合规审查请求模型（支持直接传 `text` 或传 `case_id` 一键运行内置演示样例）。"""

    text: str | None = Field(default=None, description="待审查的繁/简/英混排合同或开户单据纯文本")
    case_id: str | None = Field(default=None, description="内置路演演示样例 ID（如 cross_border_contract）")
    deterministic_payload: dict[str, Any] | None = Field(
        default=None,
        description="可选 MCP 确定性核对工具调用参数字典（key 为工具名，value 为参数字典）",
    )
    include_hallucination_probe: bool = Field(
        default=True,
        description="运行演示样例时是否一并送入样例自带的防幻觉探针候选，以展示 Verifier 过滤效果",
    )


class ReviewResponse(BaseModel):
    """统一的全链路合规审查结构化响应报告（零原始 PII 明文外泄）。"""

    session_id: str = Field(..., description="内存态脱敏会话 ID（支持后续本地视图还原或一键彻底销毁）")
    vault_token: str = Field(
        ...,
        description="仅驻留内存的会话级还原/销毁授权凭证（通过 X-Vault-Token 请求头校验，绝不落盘或入审计表）",
    )
    source_type: Literal["text", "demo_case", "file"] = Field(..., description="审查输入来源类型")
    case_id: str | None = Field(default=None, description="命中的演示样例 ID（非演示样例时为 None）")
    filename: str | None = Field(default=None, description="安全脱敏后的文件名（纯文本审查时为 None）")
    redacted_text: str = Field(..., description="已完成香港 5 类敏感实体替换的安全脱敏正文")
    pii_summary: dict[str, int] = Field(..., description="各类香港敏感实体命中替换次数统计")
    total_redactions: int = Field(..., description="本次敏感信息脱敏替换总次数")
    unique_entities: int = Field(..., description="去重后的唯一敏感实体数量")
    injection_result: dict[str, Any] = Field(..., description="第一道防线：文档层提示词注入扫描结果")
    deterministic_results: list[dict[str, Any]] = Field(
        ...,
        description="MCP 确定性合规核对工具执行结果列表",
    )
    amount_extraction: dict[str, Any] | None = Field(
        default=None,
        description="文本型 PDF 自动金额与分期确定性提取及 MCP Decimal 核算结果（未触发时为 None）",
    )
    llm_skipped: bool = Field(..., description="是否因触发高危提示词注入拦截而短路跳过 LLM 分析")
    analysis_metadata: dict[str, Any] = Field(..., description="LLM / 离线规则降级分析运行元数据")
    review_report: dict[str, Any] = Field(..., description="ComplianceVerifier 独立防幻觉复核与风险评分报告")
    approval_ticket: dict[str, Any] | None = Field(
        default=None,
        description="触发 HITL 人工审批熔断时自动生成的 pending 工单（未触发时为 None）",
    )
    audit_events_count: int = Field(..., description="本次审查会话已写入 SHA-256 审计哈希链的事件条数")


class ApprovalDecisionRequest(BaseModel):
    """HITL 人工审批工单裁决请求模型。"""

    decision: str = Field(..., description="审批结论：'approved'（批准放行）或 'rejected'（驳回拦截）")
    reviewer: str = Field(..., description="审批人标识或姓名")
    comment: str | None = Field(default="", description="可选审批复核意见")


class SessionRestoreRequest(BaseModel):
    """前端本地视图按需还原脱敏文本请求模型。"""

    redacted_text: str = Field(..., description="包含脱敏占位符（如 [HKID_1]）的待还原文本")


# ==================== 统一错误响应构造与全局异常处理器 ====================


def _bad_request_response(detail: str) -> JSONResponse:
    """构造统一的 400 可读 JSON 错误响应。"""
    return JSONResponse(
        status_code=400,
        content={
            "status": "error",
            "detail": detail,
        },
    )


def _forbidden_response(detail: str) -> JSONResponse:
    """构造统一的 403 可读 JSON 错误响应。"""
    return JSONResponse(
        status_code=403,
        content={
            "status": "error",
            "detail": detail,
        },
    )


def _not_found_response(detail: str) -> JSONResponse:
    """构造统一的 404 可读 JSON 错误响应。"""
    return JSONResponse(
        status_code=404,
        content={
            "status": "error",
            "detail": detail,
        },
    )


@app.exception_handler(DocumentParseError)
async def handle_document_parse_error(_: Request, exc: DocumentParseError) -> JSONResponse:
    """捕获文档解析异常并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(PIIGuardError)
async def handle_pii_guard_error(_: Request, exc: PIIGuardError) -> JSONResponse:
    """捕获 PII 脱敏/内存仓库参数异常并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(InjectionGuardError)
async def handle_injection_guard_error(_: Request, exc: InjectionGuardError) -> JSONResponse:
    """捕获提示词注入扫描输入异常并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(DeterministicCheckError)
async def handle_deterministic_check_error(_: Request, exc: DeterministicCheckError) -> JSONResponse:
    """捕获确定性校验及 MCP 工具调度异常（含 MCPToolError）并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(VerifierError)
async def handle_verifier_error(_: Request, exc: VerifierError) -> JSONResponse:
    """捕获独立复核层与 LLM 客户端异常（含 LLMClientError）并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(RAGSearchError)
async def handle_rag_search_error(_: Request, exc: RAGSearchError) -> JSONResponse:
    """捕获合规知识库检索参数异常并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


@app.exception_handler(AuditStoreError)
async def handle_audit_store_error(_: Request, exc: AuditStoreError) -> JSONResponse:
    """捕获审计链与 HITL 工单异常：未知工单返回 404，重复审批或非法参数返回 400。"""
    msg = str(exc)
    if "未找到审批工单" in msg:
        return _not_found_response(msg)
    return _bad_request_response(msg)


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    """将请求体 JSON 格式错误或字段类型不匹配统一转换为 400 可读 JSON（严禁回显原始敏感输入）。"""
    messages: list[str] = []
    for err in exc.errors():
        loc_parts = [str(p) for p in err.get("loc", ()) if p != "body"]
        loc_str = ".".join(loc_parts) if loc_parts else "request_body"
        msg_str = str(err.get("msg", "参数格式无效"))
        messages.append(f"{loc_str}: {msg_str}")
    detail = "请求参数格式校验失败：" + "；".join(messages) if messages else "请求参数格式无效"
    return _bad_request_response(detail)


# ==================== 内部状态读取与全链路审查流水线 ====================


def _get_pii_vault() -> InMemoryPIIVault:
    """获取当前挂载在 `app.state` 上的内存脱敏映射表仓库。"""
    return app.state.pii_vault


def _get_audit_store() -> AuditStore:
    """获取当前挂载在 `app.state` 上的 SQLite 审计与审批持久化仓库。"""
    return app.state.audit_store


def restore_session_text(session_id: str, redacted_text: str) -> str:
    """供内部流程与向后兼容测试按 `session_id` 在内存中还原脱敏文本的辅助方法。"""
    vault = _get_pii_vault()
    guard: HongKongPIIGuard = app.state.pii_guard
    return vault.restore(session_id=session_id, redacted_text=redacted_text, guard=guard)


def _execute_deterministic_checks(
    deterministic_payload: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """逐项调用 `app.mcp_server.call_tool` 执行确定性合规硬核校验。"""
    if deterministic_payload is None:
        return []
    if not isinstance(deterministic_payload, dict):
        raise DeterministicCheckError("参数 'deterministic_payload' 必须为字典对象")
    if not deterministic_payload:
        return []

    results: list[dict[str, Any]] = []
    for tool_name, raw_args in deterministic_payload.items():
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise DeterministicCheckError("deterministic_payload 中的工具名称必须为非空字符串")
        if raw_args is not None and not isinstance(raw_args, dict):
            raise DeterministicCheckError(f"工具 '{tool_name}' 的调用参数必须为字典对象")
        clean_tool = tool_name.strip()
        tool_output = call_tool(clean_tool, raw_args)
        results.append({"tool_name": clean_tool, **tool_output})
    return results


def _run_compliance_review_pipeline(
    *,
    raw_text: str,
    source_type: Literal["text", "demo_case", "file"],
    case_id: str | None = None,
    safe_filename: str | None = None,
    deterministic_payload: dict[str, Any] | None = None,
    hallucination_probe_candidates: list[dict[str, Any]] | None = None,
    enable_pdf_amount_extraction: bool = False,
) -> ReviewResponse:
    """严格遵循香港私隐专员公署（PCPD）2026.8《代理式人工智能指引》顺序执行全链路安全审查。

    流水线顺序：
    1. `PromptInjectionGuard.scan(raw_text)` 第一道防线扫描；
    2. `HongKongPIIGuard.redact(raw_text)` 本地可逆脱敏并存入纯内存 `InMemoryPIIVault`；
    3. `app.mcp_server.call_tool(...)` 执行确定性金额/公司名/468工时/违约金硬校验；
    4. 按流水线顺序将 `injection_blocked`/`injection_passed`、`pii_redacted`、`mcp_checked` 写入 SHA-256 审计链；
    5. 注入短路保护：`blocked=True` 时严禁调用 LLM，直接以空候选集进入 `ComplianceVerifier.verify`；
       未拦截时仅向 `ComplianceLLMClient.analyze` 发送脱敏后文本 `redacted_text`，再由 `ComplianceVerifier` 防幻觉复核；
    6. 写入 `review_completed` 审计事件；若 `requires_hitl=True`，自动创建 `pending` 人工审批单。
    """
    inj_guard: PromptInjectionGuard = app.state.injection_guard
    guard: HongKongPIIGuard = app.state.pii_guard
    vault: InMemoryPIIVault = _get_pii_vault()
    store: AuditStore = _get_audit_store()
    active_llm_client: ComplianceLLMClient = app.state.llm_client
    verifier: ComplianceVerifier = app.state.verifier

    # 步骤 ②：对原始输入文本执行文档层提示词注入扫描（若为空白文本自动抛出 InjectionGuardError -> 400）
    injection_result = inj_guard.scan(raw_text)

    # 步骤 ③（脱敏计算）与步骤 ④（MCP 确定性参数校验与计算）：确保若有 400 参数错误不会写入脏会话或半截审计事件
    redacted_text, token_map, pii_summary = guard.redact(raw_text)
    deterministic_results = _execute_deterministic_checks(deterministic_payload)

    is_blocked = bool(injection_result.get("blocked", False))
    amount_extraction: dict[str, Any] | None = None
    if enable_pdf_amount_extraction:
        if is_blocked:
            amount_extraction = build_blocked_amount_extraction_result()
        else:
            amount_extraction = extract_and_verify_pdf_amounts(
                redacted_text,
                already_redacted=True,
                pii_guard=guard,
            )

    # 将 token_map 存入纯内存仓库获取全局唯一 session_id 与内存态 vault_token（vault_token 绝不落盘或入审计表）
    session_id, vault_token = vault.save_with_token(token_map)
    total_redactions = sum(pii_summary.values())
    unique_entities = len(token_map)
    events_written = 0

    # 按严格流水线时序落盘审计事件 1：提示词注入检测结论
    inj_event_type = "injection_blocked" if is_blocked else "injection_passed"
    inj_summary = (
        f"提示词注入防线触发高危拦截（命中 {injection_result['hit_count']} 项规则），已执行大模型调用短路保护"
        if is_blocked
        else f"提示词注入安全扫描通过（risk_level={injection_result['risk_level']}, hit_count={injection_result['hit_count']}）"
    )
    store.append_event(
        session_id=session_id,
        event_type=inj_event_type,
        summary=inj_summary,
        metadata={
            "blocked": is_blocked,
            "hit_count": int(injection_result["hit_count"]),
            "matched_rules": [f["rule_name"] for f in injection_result.get("findings", [])],
            "risk_level": str(injection_result["risk_level"]),
        },
    )
    events_written += 1

    # 按严格流水线时序落盘审计事件 2：本地香港 PII 可逆脱敏统计（严禁记录任何敏感明文或 token_map）
    store.append_event(
        session_id=session_id,
        event_type="pii_redacted",
        summary=f"完成香港本地可逆 PII 脱敏（共替换 {total_redactions} 处，去重敏感实体 {unique_entities} 个）",
        metadata={
            "case_id": case_id,
            "entity_counts": pii_summary,
            "source_type": source_type,
            "total_redactions": total_redactions,
            "unique_entities": unique_entities,
        },
    )
    events_written += 1

    # 按严格流水线时序落盘审计事件 3（若执行了确定性工具）：MCP 校验统计（严禁记录公司名或商业登记证参数明文）
    if deterministic_results:
        det_failed_count = sum(1 for item in deterministic_results if not item.get("passed", True))
        triggered_rules = sorted(
            {rid for item in deterministic_results for rid in item.get("rule_ids", [])}
        )
        store.append_event(
            session_id=session_id,
            event_type="mcp_checked",
            summary=f"完成 {len(deterministic_results)} 项 MCP 确定性合规校验（未通过 {det_failed_count} 项）",
            metadata={
                "all_passed": det_failed_count == 0,
                "failed_count": det_failed_count,
                "tools_called": [item["tool_name"] for item in deterministic_results],
                "total_checks": len(deterministic_results),
                "triggered_rules": triggered_rules,
            },
        )
        events_written += 1

    # 步骤 ⑤：注入短路保护 —— 若 blocked=True，严禁将恶意正文发给 LLM！
    if is_blocked:
        llm_skipped = True
        candidate_findings: list[dict[str, Any]] = []
        analysis_metadata: dict[str, Any] = {
            "mode": "skipped_due_to_injection",
            "model": None,
            "retry_count": 0,
            "fallback_reason": "prompt_injection_blocked",
            "elapsed_ms": 0.0,
            "rag_rules_used": [],
        }
        logger.warning(
            "审查流水线触发注入短路保护：已跳过 LLM 调用 session_id=%s hit_count=%d",
            session_id,
            injection_result["hit_count"],
        )
    else:
        llm_skipped = False
        analysis_output = active_llm_client.analyze(redacted_text)
        candidate_findings = list(analysis_output.get("candidate_findings", []))
        if amount_extraction is not None:
            candidate_findings.extend(
                build_findings_from_amount_extraction(amount_extraction)
            )
        if hallucination_probe_candidates:
            candidate_findings.extend(hallucination_probe_candidates)
        analysis_metadata = {
            "mode": analysis_output.get("mode", "fallback"),
            "model": analysis_output.get("model"),
            "retry_count": analysis_output.get("retry_count", 0),
            "fallback_reason": analysis_output.get("fallback_reason"),
            "elapsed_ms": analysis_output.get("elapsed_ms", 0.0),
            "rag_rules_used": analysis_output.get("rag_rules_used", []),
        }

    # 独立防幻觉 Verifier 交叉核验、原文锚点定位、法规出处兜底与风险分计算
    review_report = verifier.verify(
        redacted_text=redacted_text,
        candidate_findings=candidate_findings,
        injection_result=injection_result,
        deterministic_results=deterministic_results,
    )

    # 步骤 ⑥：写入 review_completed 审计事件；若触发 requires_hitl=True 则自动创建 pending 人工审批工单
    approval_ticket: dict[str, Any] | None = None
    requires_hitl = bool(review_report.get("requires_hitl", False))
    if requires_hitl:
        hitl_reasons = review_report.get("hitl_reasons") or []
        ticket_reason = (
            "；".join(str(r) for r in hitl_reasons if str(r).strip())
            or f"综合合规风险评分达 {review_report['risk_score']}（{review_report['risk_level']}），触发人工复核熔断"
        )
        approval_ticket = store.create_ticket(
            session_id=session_id,
            risk_score=review_report["risk_score"],
            risk_level=review_report["risk_level"],
            reason=ticket_reason,
        )

    store.append_event(
        session_id=session_id,
        event_type="review_completed",
        summary=(
            f"全链路合规审查完成：risk_score={review_report['risk_score']}, "
            f"risk_level={review_report['risk_level']}, requires_hitl={requires_hitl}"
        ),
        metadata={
            "analysis_mode": analysis_metadata["mode"],
            "filtered_hallucination_count": len(review_report.get("filtered_hallucinations", [])),
            "llm_skipped": llm_skipped,
            "requires_hitl": requires_hitl,
            "risk_level": review_report["risk_level"],
            "risk_score": review_report["risk_score"],
            "ticket_id": approval_ticket["ticket_id"] if approval_ticket else None,
            "verified_count": len(review_report.get("verified_findings", [])),
        },
    )
    events_written += 1

    logger.info(
        "全链路审查完成 source_type=%s session_id=%s llm_skipped=%s risk_score=%d risk_level=%s requires_hitl=%s audit_events=%d",
        source_type,
        session_id,
        llm_skipped,
        review_report["risk_score"],
        review_report["risk_level"],
        requires_hitl,
        events_written,
    )

    return ReviewResponse(
        session_id=session_id,
        vault_token=vault_token,
        source_type=source_type,
        case_id=case_id,
        filename=safe_filename,
        redacted_text=redacted_text,
        pii_summary=pii_summary,
        total_redactions=total_redactions,
        unique_entities=unique_entities,
        injection_result=injection_result,
        deterministic_results=deterministic_results,
        amount_extraction=amount_extraction,
        llm_skipped=llm_skipped,
        analysis_metadata=analysis_metadata,
        review_report=review_report,
        approval_ticket=approval_ticket,
        audit_events_count=events_written,
    )


# ==================== Day 5 Web 工作台首页与 Day 1 基础接口 ====================


@app.get("/", response_class=FileResponse, tags=["Web Workbench"])
async def serve_workbench_index() -> FileResponse:
    """返回 GBA-Guard 繁/简/英三语左右分栏 Web 合规工作台首页。"""
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    """服务健康检查接口。"""
    return HealthResponse()


@app.post(
    "/api/v1/ingest-preview",
    response_model=IngestPreviewResponse,
    tags=["Ingest & PII Guard"],
)
async def ingest_preview(
    file: UploadFile | None = File(default=None, description="待解析的 PDF / DOCX / TXT 文件"),
    text: str | None = Form(default=None, description="直接提交的繁/简/英混排表单文本"),
) -> IngestPreviewResponse | JSONResponse:
    """接收上传文件或表单纯文本，完成文档解析与香港本地可逆 PII 脱敏预览。"""
    has_file = file is not None and bool(file.filename and file.filename.strip())
    has_text = text is not None and bool(text.strip())

    if has_file and has_text:
        logger.warning("请求被拒绝：同时提交了上传文件与非空表单文本")
        return _bad_request_response("请仅选择上传文件或提交表单文本其中一种方式，不要同时提交")

    if not has_file and not has_text:
        # 区分上传了无文件名的异常对象或纯空文本输入
        logger.warning("请求被拒绝：未提供有效文件或表单文本为空")
        return _bad_request_response("输入不能为空：请上传 PDF/DOCX/TXT 文件，或提交非空表单文本")

    guard: HongKongPIIGuard = app.state.pii_guard
    vault: InMemoryPIIVault = _get_pii_vault()

    source_type: Literal["file", "text"]
    safe_filename: str | None = None

    if has_file and file is not None and file.filename is not None:
        source_type = "file"
        raw_basename = Path(file.filename.strip()).name
        content = await file.read()
        if len(content) > MAX_UPLOAD_SIZE_BYTES:
            ext = Path(raw_basename).suffix.lower()
            logger.warning(
                "上传文件超出大小限制 ext=%s size_bytes=%d limit_bytes=%d",
                ext,
                len(content),
                MAX_UPLOAD_SIZE_BYTES,
            )
            return _bad_request_response(
                f"上传文件过大，单文件最大允许 {MAX_UPLOAD_SIZE_MB} MB"
            )

        extracted_text = parse_document(content=content, filename=raw_basename)
        # 对回显文件名也执行一次脱敏保护，防止客户将身份证或手机号写在文件名中造成回显泄露
        safe_filename = guard.redact(raw_basename)[0] if raw_basename.strip() else raw_basename
    else:
        source_type = "text"
        extracted_text = (text or "").strip()

    redacted_text, token_map, summary = guard.redact(extracted_text)
    session_id, vault_token = vault.save_with_token(token_map)
    total_redactions = sum(summary.values())
    unique_entities = len(token_map)

    logger.info(
        "脱敏预览处理成功 source_type=%s session_id=%s total_redactions=%d unique_entities=%d",
        source_type,
        session_id,
        total_redactions,
        unique_entities,
    )

    return IngestPreviewResponse(
        session_id=session_id,
        vault_token=vault_token,
        source_type=source_type,
        filename=safe_filename,
        original_length=len(extracted_text),
        redacted_text=redacted_text,
        summary=summary,
        total_redactions=total_redactions,
        unique_entities=unique_entities,
    )


# ==================== Day 4 新增接口 1：内置演示样例查询 ====================


@app.get("/api/v1/demo-cases", tags=["Demo Cases"])
async def get_all_demo_cases() -> dict[str, Any]:
    """返回内置 3 套香港开户与跨境合同安全审查演示样例列表。"""
    cases = list_demo_cases()
    return {
        "total": len(cases),
        "cases": cases,
    }


@app.get("/api/v1/demo-cases/{case_id}", response_model=None, tags=["Demo Cases"])
async def get_single_demo_case(case_id: str) -> dict[str, Any] | JSONResponse:
    """按 `case_id` 获取单套演示样例完整详情；未知 `case_id` 返回 404 JSON。"""
    if not case_id or not case_id.strip():
        return _bad_request_response("演示样例 case_id 不能为空")
    try:
        return get_demo_case(case_id.strip())
    except KeyError as exc:
        detail_msg = str(exc.args[0]) if exc.args else f"未找到对应的演示样例 case_id: '{case_id}'"
        return _not_found_response(detail_msg)


# ==================== Day 4 新增接口 2：全链路合规审查（JSON / 文件上传） ====================


@app.post(
    "/api/v1/review",
    response_model=ReviewResponse,
    tags=["Compliance Review"],
)
async def review_json(payload: ReviewRequest) -> ReviewResponse | JSONResponse:
    """通过 JSON 提交纯文本或指定 `case_id` 执行全链路香港合规与防注入审查。"""
    raw_text: str
    source_type: Literal["text", "demo_case"]
    resolved_case_id: str | None = None
    safe_filename: str | None = None
    effective_det_payload: dict[str, Any] | None = payload.deterministic_payload
    probe_candidates: list[dict[str, Any]] = []

    if payload.case_id is not None:
        if not payload.case_id.strip():
            return _bad_request_response("参数 'case_id' 不能为空白字符串")
        normalized_cid = payload.case_id.strip()
        try:
            demo_case = get_demo_case(normalized_cid)
        except KeyError as exc:
            detail_msg = str(exc.args[0]) if exc.args else f"未找到对应的演示样例 case_id: '{normalized_cid}'"
            return _not_found_response(detail_msg)

        source_type = "demo_case"
        resolved_case_id = demo_case["case_id"]
        safe_filename = demo_case.get("filename")
        raw_text = (
            payload.text
            if (payload.text is not None and payload.text.strip())
            else demo_case["text"]
        )
        if effective_det_payload is None:
            effective_det_payload = demo_case.get("deterministic_payload")
        if payload.include_hallucination_probe:
            probe_candidates = list(demo_case.get("hallucination_probe_candidates", []))
    else:
        if payload.text is None or not payload.text.strip():
            return _bad_request_response("输入不能为空：请提供非空合同文本 'text' 或有效的演示样例 'case_id'")
        source_type = "text"
        raw_text = payload.text

    return _run_compliance_review_pipeline(
        raw_text=raw_text,
        source_type=source_type,
        case_id=resolved_case_id,
        safe_filename=safe_filename,
        deterministic_payload=effective_det_payload,
        hallucination_probe_candidates=probe_candidates,
    )


@app.post(
    "/api/v1/review-file",
    response_model=ReviewResponse,
    tags=["Compliance Review"],
)
async def review_file(
    file: UploadFile | None = File(default=None, description="待审查的 PDF / DOCX / TXT 文件"),
    deterministic_payload: str | None = Form(
        default=None,
        description="可选 JSON 字符串格式的 MCP 确定性校验工具参数字典",
    ),
) -> ReviewResponse | JSONResponse:
    """上传 PDF / DOCX / TXT 文件执行文档提取与全链路香港合规安全审查。"""
    has_file = file is not None and bool(file.filename and file.filename.strip())
    if not has_file or file is None or file.filename is None:
        logger.warning("文件审查请求被拒绝：未提供有效上传文件")
        return _bad_request_response("请上传待审查的 PDF / DOCX / TXT 文件")

    parsed_det_payload: dict[str, Any] | None = None
    if deterministic_payload is not None and deterministic_payload.strip():
        try:
            loaded = json.loads(deterministic_payload)
        except ValueError:
            return _bad_request_response("表单字段 'deterministic_payload' 不是合法的 JSON 字符串")
        if not isinstance(loaded, dict):
            return _bad_request_response("表单字段 'deterministic_payload' 解析后必须为 JSON 对象（dict）")
        parsed_det_payload = loaded

    raw_basename = Path(file.filename.strip()).name
    content = await file.read()
    if len(content) > MAX_UPLOAD_SIZE_BYTES:
        ext = Path(raw_basename).suffix.lower()
        logger.warning(
            "审查上传文件超出大小限制 ext=%s size_bytes=%d limit_bytes=%d",
            ext,
            len(content),
            MAX_UPLOAD_SIZE_BYTES,
        )
        return _bad_request_response(f"上传文件过大，单文件最大允许 {MAX_UPLOAD_SIZE_MB} MB")

    extracted_text = parse_document(content=content, filename=raw_basename)
    guard: HongKongPIIGuard = app.state.pii_guard
    safe_filename = guard.redact(raw_basename)[0] if raw_basename.strip() else raw_basename
    should_extract_pdf_amounts = (
        Path(raw_basename).suffix.lower() == ".pdf" and not parsed_det_payload
    )

    return _run_compliance_review_pipeline(
        raw_text=extracted_text,
        source_type="file",
        case_id=None,
        safe_filename=safe_filename,
        deterministic_payload=parsed_det_payload,
        hallucination_probe_candidates=None,
        enable_pdf_amount_extraction=should_extract_pdf_amounts,
    )


# ==================== Day 4 新增接口 3：SHA-256 审计哈希链查询与验链 ====================


def _mask_session_id(session_id: str) -> str:
    """对审计接口对外返回的 session_id 做截断掩码（仅保留前 8 位，如 'dd4acaff...'），防止暴露完整会话 ID。"""
    clean = session_id.strip()
    if len(clean) <= 8:
        return f"{clean[:4]}..." if len(clean) > 4 else "..."
    return f"{clean[:8]}..."


@app.get("/api/v1/audit/events", tags=["Audit Chain"])
async def list_audit_events(
    session_id: str | None = Query(default=None, description="可选，按会话 ID 过滤审计事件"),
    limit: int = Query(default=100, description="返回最大事件条数（正整数，默认 100）"),
) -> dict[str, Any]:
    """按链序号升序查询 SQLite 审计事件流（支持按 `session_id` 精确过滤，默认掩码隐藏完整 `session_id`）。"""
    store = _get_audit_store()
    events = store.list_events(session_id=session_id, limit=limit)
    masked_events = [
        {**ev, "session_id": _mask_session_id(str(ev["session_id"]))}
        for ev in events
    ]
    return {
        "total": len(masked_events),
        "session_id": _mask_session_id(session_id) if (session_id and session_id.strip()) else None,
        "limit": limit,
        "events": masked_events,
    }


@app.get("/api/v1/audit/verify", tags=["Audit Chain"])
async def verify_audit_chain() -> dict[str, Any]:
    """全量逐行重算并核验 SQLite SHA-256 审计哈希链完整性与序号连续性。"""
    store = _get_audit_store()
    return store.verify_chain()


# ==================== Day 4 新增接口 4：HITL 人工审批工单查询与裁决 ====================


@app.get("/api/v1/approvals", tags=["HITL Approvals"])
async def list_approval_tickets(
    status: str | None = Query(
        default=None,
        description="可选状态过滤：pending / approved / rejected",
    ),
    limit: int = Query(default=50, description="返回最大工单条数（正整数，默认 50）"),
) -> dict[str, Any]:
    """查询 HITL 人工审批工单列表（支持 `?status=pending` 过滤待处理工单）。"""
    store = _get_audit_store()
    tickets = store.list_tickets(status=status, limit=limit)
    return {
        "total": len(tickets),
        "status": status.strip().lower() if status else None,
        "tickets": tickets,
    }


@app.post("/api/v1/approvals/{ticket_id}/decision", tags=["HITL Approvals"])
async def decide_approval_ticket(
    ticket_id: str,
    payload: ApprovalDecisionRequest,
) -> dict[str, Any]:
    """对处于 `pending` 状态的审批工单执行批准（`approved`）或驳回（`rejected`），并原子同步上链。"""
    store = _get_audit_store()
    return store.decide_ticket(
        ticket_id=ticket_id,
        decision=payload.decision,
        reviewer=payload.reviewer,
        comment=payload.comment or "",
    )


# ==================== Day 4 新增接口 5 & 6：会话隐私一键销毁与按需本地还原 ====================


@app.delete("/api/v1/sessions/{session_id}/pii", response_model=None, tags=["Session Privacy"])
async def purge_session_pii(
    session_id: str,
    x_vault_token: str | None = Header(
        default=None,
        alias="X-Vault-Token",
        description="创建会话时生成的内存态授权凭证",
    ),
) -> dict[str, Any] | JSONResponse:
    """一键彻底销毁指定会话驻留在内存中的敏感信息脱敏映射表，并向审计链追加 `pii_purged` 事件。"""
    vault = _get_pii_vault()
    if not vault.verify_vault_token(session_id, x_vault_token):
        logger.warning("拒绝未授权的会话隐私销毁请求")
        return _forbidden_response("缺少或无效的 X-Vault-Token 授权凭证，拒绝销毁该会话隐私数据")

    store = _get_audit_store()

    purge_res = vault.delete(session_id)
    clean_id = purge_res["session_id"]
    deleted = bool(purge_res["deleted"])
    purged_count = int(purge_res["purged_token_count"])

    summary_text = (
        f"已一键彻底销毁会话内存隐私映射表（清除 {purged_count} 个敏感实体占位符）"
        if deleted
        else "执行会话内存隐私销毁确认（该会话无驻留映射表或此前已销毁）"
    )
    audit_event = store.append_event(
        session_id=clean_id,
        event_type="pii_purged",
        summary=summary_text,
        metadata={
            "deleted": deleted,
            "purged_token_count": purged_count,
        },
    )

    return {
        "session_id": clean_id,
        "deleted": deleted,
        "purged_token_count": purged_count,
        "audit_seq": audit_event["seq"],
        "audit_event_hash": audit_event["event_hash"],
        "message": (
            "会话隐私映射表已从内存彻底销毁并写入防篡改审计链"
            if deleted
            else "会话不存在或隐私映射表此前已销毁（幂等销毁确认已上链）"
        ),
    }


@app.post("/api/v1/sessions/{session_id}/restore", response_model=None, tags=["Session Privacy"])
async def restore_session_pii(
    session_id: str,
    payload: SessionRestoreRequest | None = Body(default=None),
    x_vault_token: str | None = Header(
        default=None,
        alias="X-Vault-Token",
        description="创建会话时生成的内存态授权凭证",
    ),
) -> dict[str, Any] | JSONResponse:
    """供前端本地授权视图按需将脱敏文本还原为明文；缺失或错误 X-Vault-Token 统一返回 403，已销毁则返回 404 JSON。"""
    vault = _get_pii_vault()
    if not vault.verify_vault_token(session_id, x_vault_token):
        logger.warning("拒绝未授权的会话隐私还原请求")
        return _forbidden_response("缺少或无效的 X-Vault-Token 授权凭证，拒绝还原该会话隐私数据")

    if not session_id or not session_id.strip():
        return _bad_request_response("session_id 不能为空")
    if payload is None or payload.redacted_text is None or not payload.redacted_text.strip():
        return _bad_request_response("待还原文本 'redacted_text' 不能为空")

    clean_id = session_id.strip()
    token_map = vault.get(clean_id)
    if token_map is None:
        return _not_found_response("会话隐私数据已销毁，无法还原")

    guard: HongKongPIIGuard = app.state.pii_guard
    restored_text = guard.restore(payload.redacted_text, token_map)
    return {
        "session_id": clean_id,
        "restored_text": restored_text,
    }
