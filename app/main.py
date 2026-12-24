"""GBA-Guard FastAPI 服务入口（Day 1：文档解析与香港本地可逆 PII 脱敏预览）。"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.services.parser import DocumentParseError, parse_document
from app.services.pii_guard import HongKongPIIGuard, InMemoryPIIVault, PIIGuardError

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

app = FastAPI(
    title="GBA-Guard",
    description="港企开户与跨境合同安全审查 Agent - Day 1 文档解析与香港本地可逆隐私脱敏服务",
    version="0.1.0",
)

pii_guard = HongKongPIIGuard()
pii_vault = InMemoryPIIVault(max_sessions=PII_SESSION_CACHE_SIZE)


class HealthResponse(BaseModel):
    """健康检查响应模型。"""

    status: str = Field(default="ok", description="服务运行状态")
    service: str = Field(default="gba-guard", description="服务标识")
    version: str = Field(default="0.1.0", description="当前版本号")


class IngestPreviewResponse(BaseModel):
    """文档解析与本地可逆脱敏预览响应模型（绝不包含原始敏感明文映射表）。"""

    session_id: str = Field(..., description="内存态脱敏会话 ID，用于后续在内存中按映射表还原原文")
    source_type: Literal["file", "text"] = Field(..., description="输入来源：file 或 text")
    filename: str | None = Field(default=None, description="上传文件名（已做安全脱敏处理）")
    original_length: int = Field(..., description="原始提取文本字符数")
    redacted_text: str = Field(..., description="脱敏后的安全文本")
    summary: dict[str, int] = Field(..., description="各类敏感实体命中替换次数统计")
    total_redactions: int = Field(..., description="本次脱敏替换总次数")
    unique_entities: int = Field(..., description="去重后的唯一敏感实体数量")


def _bad_request_response(detail: str) -> JSONResponse:
    """构造统一的 400 可读 JSON 错误响应。"""
    return JSONResponse(
        status_code=400,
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
    """捕获 PII 脱敏异常并转换为 400 JSON 错误。"""
    return _bad_request_response(str(exc))


def restore_session_text(session_id: str, redacted_text: str) -> str:
    """供后续内部流程按 `session_id` 在内存中还原脱敏文本的辅助方法。"""
    return pii_vault.restore(session_id=session_id, redacted_text=redacted_text, guard=pii_guard)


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
        safe_filename = pii_guard.redact(raw_basename)[0] if raw_basename.strip() else raw_basename
    else:
        source_type = "text"
        extracted_text = (text or "").strip()

    redacted_text, token_map, summary = pii_guard.redact(extracted_text)
    session_id = pii_vault.save(token_map)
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
        source_type=source_type,
        filename=safe_filename,
        original_length=len(extracted_text),
        redacted_text=redacted_text,
        summary=summary,
        total_redactions=total_redactions,
        unique_entities=unique_entities,
    )
