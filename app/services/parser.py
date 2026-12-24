"""文档解析服务模块：支持 PDF、DOCX、TXT（UTF-8 / GB18030）文本提取。

安全约束：日志仅记录文件后缀、字节大小、字符长度与异常类型，严禁输出任何文档正文或文件名敏感明文。
"""

from __future__ import annotations

import io
import logging
from pathlib import Path

from docx import Document
from docx.table import Table
from docx.text.paragraph import Paragraph
from pypdf import PdfReader

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".pdf", ".docx", ".txt"})


class DocumentParseError(ValueError):
    """文档解析异常（空文件、不支持的格式、编码错误或文件损坏），用于向上层转换为 400 响应。"""


def parse_document(content: bytes, filename: str) -> str:
    """根据文件名后缀分发解析 PDF / DOCX / TXT 文档并返回纯文本。"""
    if not filename or not isinstance(filename, str) or not filename.strip():
        logger.warning("文档解析被拒绝：缺少文件名")
        raise DocumentParseError("文件名不能为空，请上传带有 .pdf / .docx / .txt 后缀的文件")

    ext = Path(filename.strip()).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        # 仅记录后缀名，不记录完整文件名，防止文件名中包含姓名或身份证号泄露到日志
        logger.warning("文档解析被拒绝：不支持的文件后缀 ext=%s", ext or "<none>")
        raise DocumentParseError(
            f"不支持的文件格式 '{ext or '无后缀'}'，目前仅支持 PDF、DOCX、TXT 文件"
        )

    if not isinstance(content, (bytes, bytearray)) or len(content) == 0:
        logger.warning("文档解析失败：空文件 ext=%s size=0", ext)
        raise DocumentParseError("上传的文件内容为空")

    raw_bytes = bytes(content)
    byte_size = len(raw_bytes)
    logger.info("开始解析文档 ext=%s size_bytes=%d", ext, byte_size)

    if ext == ".pdf":
        text = parse_pdf(raw_bytes)
    elif ext == ".docx":
        text = parse_docx(raw_bytes)
    else:
        text = parse_txt(raw_bytes)

    logger.info("文档解析完成 ext=%s size_bytes=%d char_count=%d", ext, byte_size, len(text))
    return text


def parse_pdf(content: bytes) -> str:
    """使用 pypdf 提取 PDF 文本，自动拦截空文件、加密文件与损坏文件。"""
    if not content:
        raise DocumentParseError("PDF 文件内容为空")

    if not content.lstrip().startswith(b"%PDF-"):
        logger.warning("PDF 解析失败：文件头不是有效的 %%PDF- 标记 size_bytes=%d", len(content))
        raise DocumentParseError("PDF 文件损坏或格式无效")

    try:
        reader = PdfReader(io.BytesIO(content))
        if reader.is_encrypted:
            decrypt_result = reader.decrypt("")
            if not decrypt_result:
                logger.warning("PDF 解析失败：文件受密码保护 size_bytes=%d", len(content))
                raise DocumentParseError("PDF 文件已加密，无法解析")

        pages_text: list[str] = []
        for page in reader.pages:
            extracted = page.extract_text() or ""
            if extracted.strip():
                pages_text.append(extracted.strip())
    except DocumentParseError:
        raise
    except Exception as exc:
        logger.warning(
            "PDF 解析异常 size_bytes=%d error_type=%s",
            len(content),
            type(exc).__name__,
        )
        raise DocumentParseError("PDF 文件损坏或无法读取") from exc

    full_text = "\n\n".join(pages_text).strip()
    if not full_text:
        logger.warning("PDF 解析结果为空文本 size_bytes=%d", len(content))
        raise DocumentParseError("PDF 文件未提取到有效文本（可能为空白页或纯扫描图片）")

    return full_text


def _extract_table_lines(table: Table, seen_cells: set[object]) -> list[str]:
    """提取 Word 表格中的文本行，自动跳过横向/纵向合并单元格的重复引用。"""
    lines: list[str] = []
    for row in table.rows:
        row_cells: list[str] = []
        for cell in row.cells:
            tc_id = cell._tc
            if tc_id in seen_cells:
                continue
            seen_cells.add(tc_id)
            cell_parts: list[str] = []
            for p in cell.paragraphs:
                if p.text and p.text.strip():
                    cell_parts.append(p.text.strip())
            for nested_table in cell.tables:
                cell_parts.extend(_extract_table_lines(nested_table, seen_cells))
            if cell_parts:
                row_cells.append(" ".join(cell_parts))
        if row_cells:
            lines.append(" | ".join(row_cells))
    return lines


def parse_docx(content: bytes) -> str:
    """使用 python-docx 按文档顺序提取段落与表格文本。"""
    if not content:
        raise DocumentParseError("DOCX 文件内容为空")

    try:
        doc = Document(io.BytesIO(content))
        blocks: list[str] = []
        seen_cells: set[object] = set()

        if hasattr(doc, "iter_inner_content"):
            for item in doc.iter_inner_content():
                if isinstance(item, Paragraph):
                    if item.text and item.text.strip():
                        blocks.append(item.text.strip())
                elif isinstance(item, Table):
                    blocks.extend(_extract_table_lines(item, seen_cells))
        else:
            for paragraph in doc.paragraphs:
                if paragraph.text and paragraph.text.strip():
                    blocks.append(paragraph.text.strip())
            for table in doc.tables:
                blocks.extend(_extract_table_lines(table, seen_cells))
    except DocumentParseError:
        raise
    except Exception as exc:
        logger.warning(
            "DOCX 解析异常 size_bytes=%d error_type=%s",
            len(content),
            type(exc).__name__,
        )
        raise DocumentParseError("DOCX 文件损坏或不是有效的 Word 文档") from exc

    full_text = "\n".join(blocks).strip()
    if not full_text:
        logger.warning("DOCX 解析结果为空文本 size_bytes=%d", len(content))
        raise DocumentParseError("DOCX 文件内容为空，未提取到有效文本")

    return full_text


def parse_txt(content: bytes) -> str:
    """解析 TXT 纯文本字节流，自动兼容 UTF-8（含 BOM）与 GB18030（兼容 GBK/GB2312）。"""
    if not content:
        raise DocumentParseError("TXT 文件内容为空")

    if b"\x00" in content:
        logger.warning("TXT 解析失败：检测到空字节二进制内容 size_bytes=%d", len(content))
        raise DocumentParseError("TXT 文件包含二进制数据或文件已损坏")

    decoded: str | None = None
    used_encoding: str = ""
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            decoded = content.decode(encoding)
            used_encoding = encoding
            break
        except UnicodeDecodeError:
            continue

    if decoded is None:
        logger.warning("TXT 解码失败：既非有效 UTF-8 也非有效 GB18030 size_bytes=%d", len(content))
        raise DocumentParseError("TXT 文件编码不支持或文件已损坏（仅支持 UTF-8 与 GB18030）")

    # 拦截伪装成 TXT 的损坏二进制控制字符流
    if any(ord(ch) < 32 and ch not in "\t\n\r\f" for ch in decoded):
        logger.warning("TXT 解析失败：检测到非法控制字符 size_bytes=%d", len(content))
        raise DocumentParseError("TXT 文件包含非法二进制控制字符，文件可能已损坏")

    normalized = decoded.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        logger.warning("TXT 解析结果为空白文本 size_bytes=%d encoding=%s", len(content), used_encoding)
        raise DocumentParseError("TXT 文件内容为空或仅包含空白字符")

    logger.debug("TXT 解码成功 encoding=%s char_count=%d", used_encoding, len(normalized))
    return normalized
