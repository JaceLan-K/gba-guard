"""香港商业开户与跨境合同确定性硬校验工具层（Deterministic Verification Tools）。

纯 Python 标准库实现（基于 `decimal.Decimal` 精确算术，零外部依赖），提供 4 个零幻觉确定性核对函数：
1. `verify_company_identity`       : 跨文档中英文公司法定名称与香港商业登记证号（BR）一致性核对（HK-COMM-01）
2. `verify_currency_and_amounts`   : 标准币种代码校验、多币种混用拦截与分项金额精确汇总比对（HK-COMM-02）
3. `verify_employment_468_and_mpf` : 香港 2026《雇佣条例》「468」连续性合约滑动窗口判定与 60 日 eMPF 强积金核查（HK-EO-468 / HK-MPF-EMPF）
4. `verify_penalty_cap`            : 合同违约金比例上限确定性分级评估（<=10% 通过 / 10%~20% 中风险 / >20% 高风险）

安全约束：所有标准 `logging` 日志仅输出布尔状态、条目数量、风险等级与规则编号，严禁打印公司名、商业登记证号等敏感明文。
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import logging
import re
from typing import Any, Literal
import unicodedata

logger = logging.getLogger(__name__)

RiskLevel = Literal["low", "medium", "high"]

# 标准 ISO 4217 结算币种代码集合（兼容跨境合同常见明确的 RMB 写法，拦截 "元"/"$"/"港币" 等模糊符号或口语）
STANDARD_CURRENCY_CODES: frozenset[str] = frozenset(
    {
        "HKD",
        "CNY",
        "CNH",
        "RMB",
        "USD",
        "EUR",
        "GBP",
        "JPY",
        "SGD",
        "AUD",
        "CAD",
        "CHF",
        "MOP",
        "TWD",
        "NZD",
    }
)

# 香港商业登记证号（BR）：核心主体号为 8 位纯数字，亦兼容带分行及校验位的官方 11/16 位标准证号格式
_HK_BR_8DIGIT_RE = re.compile(r"^\d{8}$")
_HK_BR_EXTENDED_RE = re.compile(r"^(?P<core>\d{8})-\d{3}(?:-\d{2}-\d{2}-[0-9A-Za-z])?$")

# 公司名称常见标点与装饰符号（规范化时统一替换为空格，不删除任何法定文字或公司后缀以防漏判简称/漏字）
_COMPANY_PUNCT_RE = re.compile(r"[\s.,，。、·•'\"“”‘’`()（）\[\]【】<>《》\-_/\\]+")
_CJK_ADJACENT_SPACE_RE = re.compile(
    r"(?<=[\u4e00-\u9fff])\s+(?=[\u4e00-\u9fff])"
    r"|(?<=[\u4e00-\u9fff])\s+(?=[a-z0-9])"
    r"|(?<=[a-z0-9])\s+(?=[\u4e00-\u9fff])"
)


class DeterministicCheckError(ValueError):
    """确定性校验工具输入参数异常（空值、非法类型、负数金额/工时或越界参数），继承自 ValueError。"""


def _to_non_negative_decimal(
    value: Any,
    field_name: str,
    *,
    allow_zero: bool = True,
) -> Decimal:
    """将数值安全转换为精确的 `Decimal`，严格拦截 `bool`、`NaN`、`Infinity`、非数值字符串及负数。"""
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise DeterministicCheckError(f"参数 '{field_name}' 必须为有效的非布尔数值类型")

    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise DeterministicCheckError(f"参数 '{field_name}' 无法解析为有效十进制数值") from exc

    if not dec.is_finite():
        raise DeterministicCheckError(f"参数 '{field_name}' 不能为 NaN 或无穷大")

    if allow_zero and dec < Decimal("0"):
        raise DeterministicCheckError(f"参数 '{field_name}' 不能为负数")
    if not allow_zero and dec <= Decimal("0"):
        raise DeterministicCheckError(f"参数 '{field_name}' 必须大于 0")

    return dec


def _normalize_company_name(raw_name: Any, field_name: str) -> str:
    """规范化公司名称：执行 NFKC 全半角统一、转小写、消除多余空格与常见标点，保留完整法定字号与后缀。"""
    if raw_name is None or not isinstance(raw_name, str) or not raw_name.strip():
        raise DeterministicCheckError(f"参数 '{field_name}' 公司名称不能为空且必须为字符串")

    nfkc = unicodedata.normalize("NFKC", raw_name).lower().strip()
    without_punct = _COMPANY_PUNCT_RE.sub(" ", nfkc).strip()
    if not without_punct:
        raise DeterministicCheckError(f"参数 '{field_name}' 不能仅包含标点或空白字符")

    compact = _CJK_ADJACENT_SPACE_RE.sub("", without_punct)
    return re.sub(r"\s+", " ", compact).strip()


def _parse_and_validate_br(raw_br: Any, field_name: str) -> tuple[bool, str, str]:
    """校验传入的香港商业登记证号格式。

    返回 `(is_valid_format, normalized_full, core_8digits)`：
    - 若传入非字符串（如 int/bool）或纯空白字符串，抛出 `DeterministicCheckError`；
    - 若为非空字符串但不符合香港 8 位数字 BR 标准（或 8 位主体+分行扩展格式），返回 `is_valid_format=False`。
    """
    if isinstance(raw_br, bool) or not isinstance(raw_br, str):
        raise DeterministicCheckError(f"参数 '{field_name}' 商业登记证号必须为字符串或 None")

    cleaned = unicodedata.normalize("NFKC", raw_br).strip().upper()
    if not cleaned:
        raise DeterministicCheckError(f"参数 '{field_name}' 若传入则不能为空白字符串")

    if _HK_BR_8DIGIT_RE.fullmatch(cleaned):
        return True, cleaned, cleaned

    ext_match = _HK_BR_EXTENDED_RE.fullmatch(cleaned)
    if ext_match:
        return True, cleaned, ext_match.group("core")

    return False, cleaned, ""


def _build_result(
    *,
    passed: bool,
    risk_level: RiskLevel,
    rule_ids: list[str],
    issues: list[str],
    summary: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造统一的确定性校验结果字典（含 `passed`、`risk_level`、`rule_ids`、`issues` 与中文说明 `summary`）。"""
    dedup_rules = list(dict.fromkeys(rule_ids))
    payload: dict[str, Any] = {
        "passed": passed,
        "risk_level": risk_level,
        "rule_ids": dedup_rules,
        "issues": issues,
        "summary": summary,
    }
    if extra:
        payload.update(extra)
    return payload


def verify_company_identity(
    doc_a_name: str,
    doc_b_name: str,
    br_a: str | None = None,
    br_b: str | None = None,
) -> dict[str, Any]:
    """比对两份开户单据或跨境合同中的公司法定中英文名称及商业登记证号（BR）是否严格一致。

    核对规则（对应 `HK-COMM-01`）：
    1. 规范化全半角空格、大小写与常见标点后逐字比对公司全称；出现简称、漏字（如漏掉“贸易”或将 Limited 简写为 Ltd）即判高风险。
    2. 若传入商业登记证号，校验其是否符合香港 8 位数字标准格式，并在两边均提供时核对号码是否完全一致。
    """
    norm_a = _normalize_company_name(doc_a_name, "doc_a_name")
    norm_b = _normalize_company_name(doc_b_name, "doc_b_name")

    issues: list[str] = []
    name_matched = norm_a == norm_b

    if not name_matched:
        if norm_a in norm_b or norm_b in norm_a:
            issues.append("两份文档的公司法定名称不一致（疑似存在简称或漏字），须与注册证书及商业登记证逐字一致。")
        else:
            issues.append("两份文档的公司法定名称不一致，存在主体不符风险。")

    br_checked = br_a is not None or br_b is not None
    br_matched: bool | None = None
    parsed_a: tuple[bool, str, str] | None = None
    parsed_b: tuple[bool, str, str] | None = None

    if br_a is not None:
        parsed_a = _parse_and_validate_br(br_a, "br_a")
        if not parsed_a[0]:
            issues.append("文档 A 的商业登记证号格式无效（香港商业登记证主体号码须为 8 位数字）。")

    if br_b is not None:
        parsed_b = _parse_and_validate_br(br_b, "br_b")
        if not parsed_b[0]:
            issues.append("文档 B 的商业登记证号格式无效（香港商业登记证主体号码须为 8 位数字）。")

    if parsed_a is not None and parsed_b is not None:
        if parsed_a[0] and parsed_b[0]:
            # 若双方均为纯 8 位或同格式则直接比对；若一方为 8 位主体号、另一方含同主体完整后缀但分行不同也会精准比对
            if len(parsed_a[1]) == 8 or len(parsed_b[1]) == 8:
                br_matched = parsed_a[2] == parsed_b[2]
            else:
                br_matched = parsed_a[1] == parsed_b[1]
            if not br_matched:
                issues.append("两份文档的商业登记证号（BR）不一致，违反香港商业开户主体一致性红线。")
        else:
            br_matched = False

    passed = len(issues) == 0
    risk_level: RiskLevel = "low" if passed else "high"
    rule_ids = [] if passed else ["HK-COMM-01"]
    summary = (
        "公司法定名称与商业登记证核对一致，符合香港商业开户主体核验要求。"
        if passed
        else f"公司主体身份核对未通过（共发现 {len(issues)} 项高风险问题），触发 HK-COMM-01 红线。"
    )

    # 严格遵守日志零敏感明文原则：不记录公司名或 BR 原文
    logger.info(
        "公司主体核对完成 passed=%s risk_level=%s name_matched=%s br_checked=%s issues_count=%d",
        passed,
        risk_level,
        name_matched,
        br_checked,
        len(issues),
    )

    return _build_result(
        passed=passed,
        risk_level=risk_level,
        rule_ids=rule_ids,
        issues=issues,
        summary=summary,
        extra={
            "name_matched": name_matched,
            "br_matched": br_matched,
        },
    )


def verify_currency_and_amounts(
    items: list[dict[str, Any]],
    declared_total: float | None = None,
    expected_currency: str | None = None,
) -> dict[str, Any]:
    """校验合同/单据分项金额的币种标准性与 `Decimal` 精确汇总一致性。

    核对规则（对应 `HK-COMM-02`）：
    1. 每条金额必须明确声明标准币种代码（如 `HKD`、`CNY`、`CNH`、`USD`）；若出现 `"元"`、`"$"`、`None`/空字符串等模糊写法，标高风险。
    2. 若多条金额混用多种不同币种，或与 `expected_currency` 不符，标高风险。
    3. 若提供 `declared_total`，使用 `Decimal` 精确累加分项金额并与声明总额比对（容差 `0.01`），超出容差标高风险。
    """
    if not isinstance(items, list) or len(items) == 0:
        raise DeterministicCheckError("参数 'items' 必须为非空的金额条目列表")

    norm_expected_ccy: str | None = None
    if expected_currency is not None:
        if isinstance(expected_currency, bool) or not isinstance(expected_currency, str):
            raise DeterministicCheckError("参数 'expected_currency' 必须为字符串或 None")
        norm_expected_ccy = expected_currency.strip().upper()
        if not norm_expected_ccy or norm_expected_ccy not in STANDARD_CURRENCY_CODES:
            raise DeterministicCheckError(
                "参数 'expected_currency' 必须为有效的标准币种代码（如 HKD、CNY、CNH、USD）"
            )

    declared_dec: Decimal | None = None
    if declared_total is not None:
        declared_dec = _to_non_negative_decimal(declared_total, "declared_total", allow_zero=True)

    issues: list[str] = []
    valid_currencies_seen: list[str] = []
    ambiguous_indices: list[int] = []
    calculated_sum = Decimal("0")

    for idx, entry in enumerate(items, start=1):
        if not isinstance(entry, dict):
            raise DeterministicCheckError(f"items 第 {idx} 项必须为字典对象")
        if "amount" not in entry:
            raise DeterministicCheckError(f"items 第 {idx} 项缺少必填字段 'amount'")

        item_amount = _to_non_negative_decimal(entry["amount"], f"items[{idx - 1}].amount", allow_zero=True)
        calculated_sum += item_amount

        raw_ccy = entry.get("currency")
        if raw_ccy is not None and (isinstance(raw_ccy, bool) or not isinstance(raw_ccy, str)):
            raise DeterministicCheckError(f"items 第 {idx} 项 'currency' 必须为字符串或 None")

        cleaned_ccy = raw_ccy.strip().upper() if isinstance(raw_ccy, str) else ""
        if not cleaned_ccy or cleaned_ccy not in STANDARD_CURRENCY_CODES:
            ambiguous_indices.append(idx)
        else:
            if cleaned_ccy not in valid_currencies_seen:
                valid_currencies_seen.append(cleaned_ccy)

    if ambiguous_indices:
        joined_idx = "、".join(str(i) for i in ambiguous_indices)
        issues.append(
            f"第 {joined_idx} 项币种标识缺失或使用了模糊非标写法（如“元”或“$”），须明确标注 HKD/CNY/CNH/USD 等标准代码。"
        )

    if len(valid_currencies_seen) > 1:
        issues.append(
            f"分项金额存在多币种混用（{', '.join(valid_currencies_seen)}），未按单一结算币种独立汇总核对。"
        )

    if norm_expected_ccy is not None:
        mismatched_ccys = [c for c in valid_currencies_seen if c != norm_expected_ccy]
        if mismatched_ccys:
            issues.append(
                f"实际分项币种（{', '.join(mismatched_ccys)}）与约定结算币种（{norm_expected_ccy}）不一致。"
            )

    amount_diff: Decimal | None = None
    total_matched: bool | None = None
    if declared_dec is not None:
        amount_diff = abs(calculated_sum - declared_dec)
        total_matched = amount_diff <= Decimal("0.01")
        if not total_matched:
            issues.append(
                f"分项精确汇总金额（{calculated_sum:.2f}）与合同声明总额（{declared_dec:.2f}）不一致，差额 {amount_diff:.2f} 超出 0.01 容差。"
            )

    passed = len(issues) == 0
    risk_level: RiskLevel = "low" if passed else "high"
    rule_ids = [] if passed else ["HK-COMM-02"]
    summary = (
        f"币种代码明确且金额精确核对通过（共 {len(items)} 项，汇总 {calculated_sum:.2f}）。"
        if passed
        else f"币种与金额核对未通过（共发现 {len(issues)} 项高风险异常），触发 HK-COMM-02 红线。"
    )

    logger.info(
        "币种与金额核对完成 items_count=%d has_declared_total=%s passed=%s risk_level=%s issues_count=%d",
        len(items),
        declared_dec is not None,
        passed,
        risk_level,
        len(issues),
    )

    return _build_result(
        passed=passed,
        risk_level=risk_level,
        rule_ids=rule_ids,
        issues=issues,
        summary=summary,
        extra={
            "calculated_total": float(calculated_sum.quantize(Decimal("0.01"))),
            "declared_total": float(declared_dec.quantize(Decimal("0.01"))) if declared_dec is not None else None,
            "total_matched": total_matched,
            "detected_currencies": valid_currencies_seen,
        },
    )


def verify_employment_468_and_mpf(
    weekly_hours: list[float],
    employed_days: int = 0,
    has_mpf_clause: bool = True,
) -> dict[str, Any]:
    """按香港 2026《雇佣条例》「468」连续性合约新规与强积金（eMPF）首 60 日供款红线执行确定性核查。

    核对规则：
    1. `HK-EO-468`：在任意连续 4 周滑动窗口内，若每周工时均 `>= 17` 小时，或连续 4 周累计工时 `>= 68` 小时，
       即构成法定「连续性合约」（`is_continuous_contract=True`），触发高风险合规提示以防合同非法排除法定雇佣权益。
    2. `HK-MPF-EMPF`：若受雇天数 `employed_days >= 60` 且合同未包含强积金供款条款（`has_mpf_clause=False`），
       触发高风险强积金违规预警（须于受雇首 60 日内登记并通过积金易 eMPF 平台供款）。
    """
    if not isinstance(weekly_hours, (list, tuple)) or len(weekly_hours) == 0:
        raise DeterministicCheckError("参数 'weekly_hours' 必须为非空的每周工时列表")

    if isinstance(employed_days, bool) or not isinstance(employed_days, int) or employed_days < 0:
        raise DeterministicCheckError("参数 'employed_days' 必须为非负整数")

    if not isinstance(has_mpf_clause, bool):
        raise DeterministicCheckError("参数 'has_mpf_clause' 必须为布尔值")

    hours_dec: list[Decimal] = []
    for idx, raw_h in enumerate(weekly_hours, start=1):
        h_dec = _to_non_negative_decimal(raw_h, f"weekly_hours[{idx - 1}]", allow_zero=True)
        if h_dec > Decimal("168"):
            raise DeterministicCheckError(f"第 {idx} 周工时不能超过单周上限 168 小时")
        hours_dec.append(h_dec)

    is_continuous_contract = False
    triggered_by_weekly_17 = False
    triggered_by_4week_68 = False
    max_4week_hours = Decimal("0")

    if len(hours_dec) >= 4:
        for start_idx in range(len(hours_dec) - 3):
            window = hours_dec[start_idx : start_idx + 4]
            window_sum = sum(window, Decimal("0"))
            if window_sum > max_4week_hours:
                max_4week_hours = window_sum

            if all(w >= Decimal("17") for w in window):
                triggered_by_weekly_17 = True
                is_continuous_contract = True
            if window_sum >= Decimal("68"):
                triggered_by_4week_68 = True
                is_continuous_contract = True
    else:
        max_4week_hours = sum(hours_dec, Decimal("0"))

    issues: list[str] = []
    rule_ids: list[str] = []

    if is_continuous_contract:
        rule_ids.append("HK-EO-468")
        trigger_desc = (
            "连续 4 周每周满 17 小时（且 4 周累计满 68 小时）"
            if triggered_by_weekly_17
            else f"连续 4 周累计工时达 {max_4week_hours} 小时（>= 68 小时门槛）"
        )
        issues.append(
            f"已触发香港 2026《雇佣条例》「468」连续性合约标准（{trigger_desc}），雇员依法享有法定假日薪酬、有薪年假及疾病津贴等权益，严禁通过合约条款排除或拆散工时规避。"
        )

    mpf_violation = employed_days >= 60 and not has_mpf_clause
    if mpf_violation:
        rule_ids.append("HK-MPF-EMPF")
        issues.append(
            f"雇员受雇已达 {employed_days} 天（>= 60 日门槛）但合约缺失强积金条款，违反《强制性公积金计划条例》首 60 日登记及通过积金易（eMPF）平台准时供款红线。"
        )

    passed = len(issues) == 0
    risk_level: RiskLevel = "low" if passed else "high"
    summary = (
        "工时未触发「468」连续性合约门槛且强积金安排合规。"
        if passed
        else f"雇佣合规核查检出 {len(issues)} 项高风险法定红线（{', '.join(rule_ids)}）。"
    )

    logger.info(
        "雇佣468与eMPF核查完成 weeks_count=%d is_continuous=%s mpf_violation=%s passed=%s risk_level=%s",
        len(hours_dec),
        is_continuous_contract,
        mpf_violation,
        passed,
        risk_level,
    )

    return _build_result(
        passed=passed,
        risk_level=risk_level,
        rule_ids=rule_ids,
        issues=issues,
        summary=summary,
        extra={
            "is_continuous_contract": is_continuous_contract,
            "max_4week_hours": float(max_4week_hours.quantize(Decimal("0.01"))),
            "mpf_required_violation": mpf_violation,
        },
    )


def verify_penalty_cap(
    penalty_rate_pct: float | None = None,
    contract_amount: float | None = None,
    penalty_amount: float | None = None,
) -> dict[str, Any]:
    """评估跨境商事合同违约金比例是否超出香港普通法与跨境商业审查红线。

    分级标准：
    - `<= 10%`         : `passed=True,  risk_level="low"`（常规合理预估损失区间）
    - `> 10% 且 <= 20%`: `passed=False, risk_level="medium"`（偏高预警，建议补充真实损失预估依据）
    - `> 20%`          : `passed=False, risk_level="high"`（高风险，香港普通法下极易被认定为惩罚性违约金 Penalty Clause 而无效）
    """
    has_rate = penalty_rate_pct is not None
    has_pair = contract_amount is not None and penalty_amount is not None
    has_partial_pair = (contract_amount is not None) ^ (penalty_amount is not None)

    if has_partial_pair and not has_rate:
        raise DeterministicCheckError(
            "通过金额计算违约金比例时，必须同时提供 'contract_amount' 与 'penalty_amount'"
        )
    if not has_rate and not has_pair:
        raise DeterministicCheckError(
            "必须提供 'penalty_rate_pct'，或同时提供 'contract_amount' 与 'penalty_amount'"
        )

    rate_dec: Decimal | None = None
    if has_rate:
        rate_dec = _to_non_negative_decimal(penalty_rate_pct, "penalty_rate_pct", allow_zero=True)

    computed_dec: Decimal | None = None
    if contract_amount is not None:
        contract_dec = _to_non_negative_decimal(contract_amount, "contract_amount", allow_zero=False)
    else:
        contract_dec = None

    if penalty_amount is not None:
        penalty_dec = _to_non_negative_decimal(penalty_amount, "penalty_amount", allow_zero=True)
    else:
        penalty_dec = None

    if contract_dec is not None and penalty_dec is not None:
        computed_dec = (penalty_dec / contract_dec) * Decimal("100")

    issues: list[str] = []
    rate_mismatch = False

    if rate_dec is not None and computed_dec is not None:
        if abs(rate_dec - computed_dec) > Decimal("0.1"):
            rate_mismatch = True
            issues.append(
                f"声明违约金比例（{rate_dec:.2f}%）与按金额折算比例（{computed_dec:.2f}%）不一致，请核对违约金计算基数。"
            )
        effective_pct = max(rate_dec, computed_dec)
    elif rate_dec is not None:
        effective_pct = rate_dec
    else:
        assert computed_dec is not None
        effective_pct = computed_dec

    rounded_pct = float(effective_pct.quantize(Decimal("0.01")))

    if effective_pct > Decimal("20"):
        risk_level: RiskLevel = "high"
        passed = False
        rule_ids = ["HK-PENALTY-CAP"]
        issues.append(
            f"违约金比例高达 {effective_pct:.2f}%（超过 20% 高风险红线），在香港普通法下极易被法院认定为不可强制执行的惩罚性条款（Penalty Clause）。"
        )
        summary = f"违约金比例（{effective_pct:.2f}%）超过 20% 上限红线，判定为高风险。"
    elif effective_pct > Decimal("10"):
        risk_level = "medium"
        passed = False
        rule_ids = ["HK-PENALTY-CAP"]
        issues.append(
            f"违约金比例为 {effective_pct:.2f}%（处于 10%~20% 中风险区间），建议补充违约真实损失预估测算依据并交法务复核。"
        )
        summary = f"违约金比例（{effective_pct:.2f}%）高于 10% 常规标准，判定为中风险，建议人工复核。"
    elif rate_mismatch:
        risk_level = "medium"
        passed = False
        rule_ids = ["HK-PENALTY-CAP"]
        summary = "违约金比例虽未超 10%，但声明百分比与金额折算值存在矛盾，需人工复核。"
    else:
        risk_level = "low"
        passed = True
        rule_ids = []
        summary = f"违约金比例（{effective_pct:.2f}%）不超过 10% 安全阈值，校验通过。"

    logger.info(
        "违约金上限评估完成 effective_pct=%.2f passed=%s risk_level=%s issues_count=%d",
        rounded_pct,
        passed,
        risk_level,
        len(issues),
    )

    return _build_result(
        passed=passed,
        risk_level=risk_level,
        rule_ids=rule_ids,
        issues=issues,
        summary=summary,
        extra={
            "effective_penalty_rate_pct": rounded_pct,
        },
    )
