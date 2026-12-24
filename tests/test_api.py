"""FastAPI 接口集成测试（/health 与 /api/v1/ingest-preview）。"""

from __future__ import annotations

import logging

from fastapi.testclient import TestClient
import pytest

from app.main import app, restore_session_text
from tests.test_parser import build_docx_bytes, build_minimal_pdf

client = TestClient(app)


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
