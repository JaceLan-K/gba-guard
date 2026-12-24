"""文档解析模块（app/services/parser.py）单元测试。

覆盖三组核心场景：
1. 正常含香港隐私信息的 PDF / DOCX / TXT（UTF-8 与 GB18030）解析；
2. 空输入（0 字节文件、纯空白文本、空白页 PDF、空白 DOCX、缺失文件名）；
3. 格式错误 / 损坏文件及日志零敏感明文泄露验证。
"""

from __future__ import annotations

import io
import logging

from docx import Document
from pypdf import PdfWriter
import pytest

from app.services.parser import DocumentParseError, parse_document, parse_txt


def build_minimal_pdf(lines: list[str]) -> bytes:
    """在内存中构造标准 PDF 1.4 字节流（无需外部二进制测试固件）。"""
    content_ops = ["BT", "/F1 11 Tf", "48 740 Td", "16 TL"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx == 0:
            content_ops.append(f"({escaped}) Tj")
        else:
            content_ops.append(f"T* ({escaped}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream_bytes)).encode("ascii") + b" >>\nstream\n"
        + stream_bytes
        + b"\nendstream",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(obj_body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def build_docx_bytes(paragraphs: list[str], table_rows: list[list[str]] | None = None) -> bytes:
    """在内存中构造包含段落和表格的 DOCX 字节流。"""
    doc = Document()
    for text in paragraphs:
        doc.add_paragraph(text)
    if table_rows:
        cols = max(len(r) for r in table_rows)
        table = doc.add_table(rows=len(table_rows), cols=cols)
        for r_idx, row in enumerate(table_rows):
            for c_idx, val in enumerate(row):
                table.cell(r_idx, c_idx).text = val
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ==================== 第一组：正常含香港隐私文本解析 ====================


def test_parse_txt_utf8_and_gb18030_with_hk_pii(caplog: pytest.LogCaptureFixture) -> None:
    """验证 UTF-8 与 GB18030 编码的繁/简/英混排 TXT 均可正确解析，且日志不打印原文。"""
    caplog.set_level(logging.DEBUG)
    raw_text = (
        "港企开户申请：香江跨境科技有限公司（商業登記證號碼：38492011-000-05-26-A）\n"
        "董事陳大文 HKID: A123456(3)，聯絡電話：+852 9123 4567，邮箱：chan@hkcorp.com.hk"
    )

    utf8_parsed = parse_document(raw_text.encode("utf-8-sig"), "申请表_A123456(3).txt")
    gb_parsed = parse_document(raw_text.encode("gb18030"), "contract_gb18030.txt")

    assert "A123456(3)" in utf8_parsed
    assert "+852 9123 4567" in gb_parsed
    assert "商業登記證號碼" in gb_parsed

    # 校验日志中绝不泄露正文或文件名中的敏感信息
    full_logs = caplog.text
    assert "A123456(3)" not in full_logs
    assert "9123 4567" not in full_logs
    assert "38492011" not in full_logs
    assert "chan@hkcorp.com.hk" not in full_logs


def test_parse_docx_with_paragraphs_and_table() -> None:
    """验证 DOCX 段落与表格中的香港企业开户信息能够完整提取。"""
    docx_bytes = build_docx_bytes(
        paragraphs=["GBA-Guard 跨境服务协议（繁/简/英混排）"],
        table_rows=[
            ["董事姓名", "陈大文 (Chan Tai Man)"],
            ["香港身份证", "AB123456(7)"],
            ["收款账户", "808-123456-838"],
        ],
    )
    extracted = parse_document(docx_bytes, "account_opening.docx")
    assert "跨境服务协议" in extracted
    assert "AB123456(7)" in extracted
    assert "808-123456-838" in extracted


def test_parse_pdf_with_hk_pii() -> None:
    """验证标准 PDF 文档中的香港隐私文本能够被准确提取。"""
    pdf_bytes = build_minimal_pdf(
        [
            "GBA-Guard HK Corporate Onboarding Form",
            "Director HKID: Z654321(A) | Tel: +852 6123 4567",
            "BR No: 76543210-000-01-26-B | Bank: 012-875-12345678",
        ]
    )
    extracted = parse_document(pdf_bytes, "onboarding.pdf")
    assert "Z654321(A)" in extracted
    assert "+852 6123 4567" in extracted
    assert "76543210-000-01-26-B" in extracted


# ==================== 第二组：空输入与空白文档拦截 ====================


@pytest.mark.parametrize("filename", ["empty.txt", "empty.pdf", "empty.docx"])
def test_parse_empty_zero_byte_files_rejected(filename: str) -> None:
    """验证 0 字节的空文件抛出 DocumentParseError。"""
    with pytest.raises(DocumentParseError, match="为空"):
        parse_document(b"", filename)


def test_parse_whitespace_only_documents_rejected() -> None:
    """验证仅含空白字符的 TXT、空 DOCX 与空白页 PDF 均被判定为失败。"""
    with pytest.raises(DocumentParseError, match="为空"):
        parse_document("   \r\n\t  ".encode("utf-8"), "blank.txt")

    empty_docx = build_docx_bytes(paragraphs=["   "])
    with pytest.raises(DocumentParseError, match="未提取到有效文本"):
        parse_document(empty_docx, "blank.docx")

    writer = PdfWriter()
    writer.add_blank_page(width=595, height=842)
    pdf_buf = io.BytesIO()
    writer.write(pdf_buf)
    with pytest.raises(DocumentParseError, match="未提取到有效文本"):
        parse_document(pdf_buf.getvalue(), "blank_scan.pdf")


def test_parse_missing_filename_rejected() -> None:
    """验证缺失文件名时抛出可读的 DocumentParseError。"""
    with pytest.raises(DocumentParseError, match="文件名不能为空"):
        parse_document(b"hello", "   ")


# ==================== 第三组：不支持格式与损坏文件拦截 ====================


@pytest.mark.parametrize("bad_filename", ["malware.exe", "sheet.xlsx", "photo.jpg", "noext"])
def test_parse_unsupported_extension_rejected(bad_filename: str) -> None:
    """验证不支持的文件格式直接拒绝，不进入后续解析器。"""
    with pytest.raises(DocumentParseError, match="不支持的文件格式"):
        parse_document(b"dummy content", bad_filename)


def test_parse_corrupted_pdf_docx_and_binary_txt_rejected() -> None:
    """验证伪造或损坏的 PDF、DOCX 及二进制伪装 TXT 均优雅抛出异常而不崩溃。"""
    with pytest.raises(DocumentParseError, match="PDF 文件损坏"):
        parse_document(b"THIS_IS_NOT_A_PDF", "broken.pdf")

    with pytest.raises(DocumentParseError, match="PDF 文件"):
        parse_document(b"%PDF-1.4\n%%corrupted_body_without_xref", "truncated.pdf")

    with pytest.raises(DocumentParseError, match="DOCX 文件损坏"):
        parse_document(b"PK\x03\x04_corrupted_zip_payload", "broken.docx")

    with pytest.raises(DocumentParseError, match="二进制数据"):
        parse_txt(b"hello\x00world\x00binary")

    with pytest.raises(DocumentParseError, match="编码不支持或文件已损坏"):
        parse_txt(b"\xff\xff\xfe\xff")
