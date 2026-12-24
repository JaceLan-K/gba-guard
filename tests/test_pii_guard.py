"""香港本地可逆隐私脱敏模块（app/services/pii_guard.py）单元测试。

覆盖三组核心场景：
1. 正常含香港 5 类敏感信息的繁/简/英混排文本脱敏、同明文占位符一致性与内存无损还原；
2. 空输入与无效会话异常拦截；
3. 易误伤的普通数字（日期、时间戳、订单号、合同编号、金额）零误判与日志零明文安全检查。
"""

from __future__ import annotations

import logging

import pytest

from app.services.pii_guard import HongKongPIIGuard, InMemoryPIIVault, PIIGuardError


# ==================== 第一组：正常香港隐私脱敏、一致性与无损还原 ====================


def test_redact_all_five_hk_pii_types_and_restore(caplog: pytest.LogCaptureFixture) -> None:
    """验证繁/简/英混排合同中 5 类香港敏感实体完整脱敏、支持原样还原，且日志零明文残留。"""
    caplog.set_level(logging.DEBUG)
    guard = HongKongPIIGuard()

    original_text = (
        "【跨境开户审查】甲方：香江智賦貿易有限公司（商業登記證號碼：38492011-000-05-26-A），"
        "授权董事陳大文持有香港身份證 A123456(3)（备用双字母证件 AB654321（A））。"
        "緊急聯絡電話+852 9123 4567或座机(+852) 2123-4567，"
        "电子邮箱chan.taiman@gba-guard.com.hk及数字邮箱85291234567@163.com请查收。"
        "指定匯豐收款戶口：808-123456-838，中銀香港備用賬號：012-875-12345678。"
    )

    redacted_text, token_map, summary = guard.redact(original_text)

    # 1. 验证占位符均已生成且统计准确
    assert summary["HK_BR"] == 1
    assert summary["HKID"] == 2
    assert summary["HK_PHONE"] == 2
    assert summary["EMAIL"] == 2
    assert summary["BANK_ACC"] == 2

    assert "[HK_BR_1]" in redacted_text
    assert "[HKID_1]" in redacted_text and "[HKID_2]" in redacted_text
    assert "[HK_PHONE_1]" in redacted_text and "[HK_PHONE_2]" in redacted_text
    assert "[EMAIL_1]" in redacted_text and "[EMAIL_2]" in redacted_text
    assert "[BANK_ACC_1]" in redacted_text and "[BANK_ACC_2]" in redacted_text

    # 2. 验证脱敏文本中绝无任何原始敏感信息残留
    raw_secrets = [
        "38492011-000-05-26-A",
        "A123456(3)",
        "AB654321（A）",
        "+852 9123 4567",
        "(+852) 2123-4567",
        "chan.taiman@gba-guard.com.hk",
        "85291234567@163.com",
        "808-123456-838",
        "012-875-12345678",
    ]
    for secret in raw_secrets:
        assert secret not in redacted_text

    # 3. 验证内存按映射表无损还原（以及 InMemoryPIIVault 会话还原）
    assert guard.restore(redacted_text, token_map) == original_text

    vault = InMemoryPIIVault()
    session_id = vault.save(token_map)
    assert vault.restore(session_id, redacted_text, guard=guard) == original_text

    # 4. 验证日志中绝不打印任何原始 PII 明文
    for secret in raw_secrets:
        assert secret not in caplog.text


def test_same_plaintext_reuses_identical_placeholder_in_document() -> None:
    """验证同一敏感明文在同一文档多次出现时保持相同占位符，不同明文递增编号。"""
    guard = HongKongPIIGuard()
    text = (
        "首页签字人身份证：A123456(3)，手机：+852 9123 4567；"
        "见证人身份证：Z654321(A)；"
        "末页确认签字人身份证仍为 A123456(3)，联系手机仍为 +852 9123 4567。"
    )

    redacted, token_map, summary = guard.redact(text)

    assert redacted.count("[HKID_1]") == 2
    assert redacted.count("[HKID_2]") == 1
    assert "[HKID_3]" not in redacted
    assert redacted.count("[HK_PHONE_1]") == 2
    assert "[HK_PHONE_2]" not in redacted

    # 命中总次数为 3 次 HKID、2 次手机号；唯一实体映射共 3 个
    assert summary["HKID"] == 3
    assert summary["HK_PHONE"] == 2
    assert len(token_map) == 3
    assert guard.restore(redacted, token_map) == text


def test_context_labeled_short_br_phone_and_unparenthesized_hkid() -> None:
    """验证带业务语境的 8 位商业登记证号、无 +852 本地电话、无括号身份证及 10 位银行账号识别。"""
    guard = HongKongPIIGuard()
    text = (
        "商业登记证号：76543210；香港身份证号码：A1234563；"
        "联络电话：6123 4567；公司户口号码：1234567890"
    )
    redacted, token_map, summary = guard.redact(text)

    assert redacted == (
        "商业登记证号：[HK_BR_1]；香港身份证号码：[HKID_1]；"
        "联络电话：[HK_PHONE_1]；公司户口号码：[BANK_ACC_1]"
    )
    assert summary == {"HKID": 1, "HK_PHONE": 1, "HK_BR": 1, "BANK_ACC": 1, "EMAIL": 0}
    assert guard.restore(redacted, token_map) == text


# ==================== 第二组：空输入与非法参数拦截 ====================


@pytest.mark.parametrize("empty_input", ["", "   ", "\n\t  "])
def test_redact_empty_or_whitespace_raises_error(empty_input: str) -> None:
    """验证空字符串或纯空白输入抛出 PIIGuardError。"""
    guard = HongKongPIIGuard()
    with pytest.raises(PIIGuardError, match="不能为空"):
        guard.redact(empty_input)


def test_redact_none_and_unknown_vault_session_raises_error() -> None:
    """验证 None 输入及不存在的内存会话 ID 均抛出可读的 PIIGuardError。"""
    guard = HongKongPIIGuard()
    with pytest.raises(PIIGuardError):
        guard.redact(None)  # type: ignore[arg-type]

    vault = InMemoryPIIVault(max_sessions=2)
    with pytest.raises(PIIGuardError, match="未找到或已过期"):
        vault.restore("non_existent_session_id", "[HKID_1]")


# ==================== 第三组：易误伤的普通数字（日期、订单号、金额）防误伤 ====================


def test_dates_order_numbers_and_amounts_are_not_false_positives() -> None:
    """验证合同常见日期、时间戳、订单编号、发票号、采购单号及金额不会被误判为敏感信息。"""
    guard = HongKongPIIGuard()
    benign_contract_text = (
        "合同签署日期：2026-12-24（有效期限 2026/12/24 至 2029/12/23，归档批次 20261224）。\n"
        "系统流水时间戳：20261224115030；业务订单编号：ORD-20261224-001；采购单号：PO1234567。\n"
        "纯数字订单号：88990011223344；合同编号：202612240001；发票编号：INV-123-456789-001。\n"
        "合同总金额为 HKD 15,000,000.00（折合人民币 ¥13800000.00），违约金比例 3.50%。"
    )

    redacted, token_map, summary = guard.redact(benign_contract_text)

    assert redacted == benign_contract_text
    assert token_map == {}
    assert sum(summary.values()) == 0
