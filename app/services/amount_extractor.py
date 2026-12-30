"""文本型 PDF 合同总金额与分期付款纯确定性提取及 Decimal 核算模块（零额外 Token 成本）。

设计原则与安全红线：
1. 纯 Python 标准库确定性提取（`decimal.Decimal` + `re` + `unicodedata`），零外部依赖、零大模型调用、零额外 Token 成本。
2. 前置严格隐私脱敏：若调用方尚未执行香港本地 PII 脱敏（`already_redacted=False`），模块内部在提取前强制先调用
   `HongKongPIIGuard.redact` 完成可逆脱敏，所有返回的 `quote`、`summary`、`issues` 与日志均严禁包含任何原始 PII 明文。
3. 严格区分总金额（含段末“合计/总计”）与首期/分期/尾款，自动过滤违约金、赔偿上限、履约保证金等非对价分期项，防止重复计入。
4. 仅当「总金额 + 各期付款金额」字段齐备、原文片段可精确定位且结算币种单一明确时，直接调用现有 MCP 工具
   `verify_currency_and_amounts` 执行 `Decimal` 精确加总核对：
   - 存在差额：报明分期合计、多付/少付方向及精确差额，附原文切片与 `[start, end]` 偏移，严禁擅自改写合同金额条款；
   - 合计一致：明确声明“仅合同总金额与各期付款金额此项合计一致，不代表或宣称整份合同无其他合规风险”。
5. 凡信息不足、存在“另议/待定/TBD”、多币种混用（分币种独立列示小计，严禁跨币种直接相加）、复杂多列表格无法可靠配对
   或原文无法精确定位时，统一明确标记为「待人工复核」（`manual_review_required=True`），严禁静默通过或将未定项补 0。
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import logging
import re
from typing import Any, Literal
import unicodedata

from app.mcp_server import call_tool
from app.services.deterministic_tools import STANDARD_CURRENCY_CODES
from app.services.pii_guard import HongKongPIIGuard

logger = logging.getLogger(__name__)

ExtractionStatus = Literal["matched", "mismatch", "manual_review_required"]
InstallmentRole = Literal["first", "installment", "final"]

_TWO_PLACES = Decimal("0.01")
_TEN_THOUSAND = Decimal("10000")
_HUNDRED_MILLION = Decimal("100000000")

# 已脱敏占位符区间（提取数字时必须跳过，防止误读 [BANK_ACC_1] 等编号）
_PII_PLACEHOLDER_RE = re.compile(r"\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\]")

# ==================== 1. 币种识别与标准化映射 ====================

_CURRENCY_DISPLAY_CN: dict[str, str] = {
    "HKD": "港币",
    "USD": "美元",
    "CNY": "人民币",
    "CNH": "离岸人民币",
    "RMB": "人民币(RMB)",
    "EUR": "欧元",
    "GBP": "英镑",
    "MOP": "澳门元",
    "SGD": "新加坡元",
    "JPY": "日元",
    "AUD": "澳元",
    "CAD": "加元",
    "CHF": "瑞士法郎",
    "TWD": "新台币",
    "NZD": "新西兰元",
}

# 前置或后置明确币种词元（按长度优先排列，确保 HK$/US$/离岸人民币 优先于裸 $/人民币）
_CURRENCY_PREFIX_PATTERNS: tuple[tuple[re.Pattern[str], str | None], ...] = (
    (re.compile(r"^(?:HKD|HK\$|HK＄|港币|港幣|港元|Hong\s+Kong\s+Dollars?|HK\s+Dollars?)(?![A-Za-z])", re.IGNORECASE), "HKD"),
    (
        re.compile(
            r"^(?:USD|US\$|US＄|美元|美金|United\s+States\s+Dollars?|U\.?S\.?\s*Dollars?)(?![A-Za-z])",
            re.IGNORECASE,
        ),
        "USD",
    ),
    (re.compile(r"^(?:CNH|离岸人民币|離岸人民幣)(?![A-Za-z])", re.IGNORECASE), "CNH"),
    (re.compile(r"^(?:CNY|人民币|人民幣)(?![A-Za-z])", re.IGNORECASE), "CNY"),
    (re.compile(r"^(?:RMB)(?![A-Za-z])", re.IGNORECASE), "RMB"),
    (re.compile(r"^(?:EUR|€|欧元|歐元|Euros?)(?![A-Za-z])", re.IGNORECASE), "EUR"),
    (re.compile(r"^(?:GBP|£|英镑|英鎊|British\s+Pounds?)(?![A-Za-z])", re.IGNORECASE), "GBP"),
    (re.compile(r"^(?:MOP|澳门元|澳門元|澳门币|澳門幣)(?![A-Za-z])", re.IGNORECASE), "MOP"),
    (re.compile(r"^(?:SGD|S\$|新加坡元|新币|新幣)(?![A-Za-z])", re.IGNORECASE), "SGD"),
    (re.compile(r"^(?:AUD|A\$|澳元|澳币|澳幣)(?![A-Za-z])", re.IGNORECASE), "AUD"),
    (re.compile(r"^(?:CAD|C\$|加元|加币|加幣)(?![A-Za-z])", re.IGNORECASE), "CAD"),
    (re.compile(r"^(?:JPY|日元|日圓|日币|日幣)(?![A-Za-z])", re.IGNORECASE), "JPY"),
    (re.compile(r"^(?:CHF|瑞士法郎|瑞郎)(?![A-Za-z])", re.IGNORECASE), "CHF"),
    # 裸 $ / ＄（无 HK/US/S/A/C 前缀）属于歧义币种，标记为 None 以触发待人工复核
    (re.compile(r"^(?:\$|＄)"), None),
)

_CURRENCY_SUFFIX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:港币|港幣|港元|HKD|Hong\s+Kong\s+Dollars?|HK\s+Dollars?)(?![A-Za-z])", re.IGNORECASE), "HKD"),
    (
        re.compile(
            r"^(?:美元|美金|USD|United\s+States\s+Dollars?|U\.?S\.?\s*Dollars?)(?![A-Za-z])",
            re.IGNORECASE,
        ),
        "USD",
    ),
    (re.compile(r"^(?:离岸人民币|離岸人民幣|CNH)(?![A-Za-z])", re.IGNORECASE), "CNH"),
    (re.compile(r"^(?:人民币|人民幣|CNY)(?![A-Za-z])", re.IGNORECASE), "CNY"),
    (re.compile(r"^(?:RMB)(?![A-Za-z])", re.IGNORECASE), "RMB"),
    (re.compile(r"^(?:欧元|歐元|EUR|Euros?)(?![A-Za-z])", re.IGNORECASE), "EUR"),
    (re.compile(r"^(?:英镑|英鎊|GBP|British\s+Pounds?)(?![A-Za-z])", re.IGNORECASE), "GBP"),
    (re.compile(r"^(?:澳门元|澳門元|MOP)(?![A-Za-z])", re.IGNORECASE), "MOP"),
    (re.compile(r"^(?:新加坡元|新币|新幣|SGD)(?![A-Za-z])", re.IGNORECASE), "SGD"),
    (re.compile(r"^(?:澳元|AUD)(?![A-Za-z])", re.IGNORECASE), "AUD"),
    (re.compile(r"^(?:加元|CAD)(?![A-Za-z])", re.IGNORECASE), "CAD"),
    (re.compile(r"^(?:日元|日圓|JPY)(?![A-Za-z])", re.IGNORECASE), "JPY"),
    (re.compile(r"^(?:瑞士法郎|瑞郎|CHF)(?![A-Za-z])", re.IGNORECASE), "CHF"),
)

# ==================== 2. 中文数字与阿拉伯金额解析 ====================

_CN_DIGITS: dict[str, int] = {
    "零": 0,
    "〇": 0,
    "一": 1,
    "壹": 1,
    "二": 2,
    "贰": 2,
    "貳": 2,
    "两": 2,
    "兩": 2,
    "三": 3,
    "叁": 3,
    "參": 3,
    "四": 4,
    "肆": 4,
    "五": 5,
    "伍": 5,
    "六": 6,
    "陆": 6,
    "陸": 6,
    "七": 7,
    "柒": 7,
    "八": 8,
    "捌": 8,
    "九": 9,
    "玖": 9,
}

_CN_SMALL_UNITS: dict[str, int] = {
    "十": 10,
    "拾": 10,
    "百": 100,
    "佰": 100,
    "千": 1000,
    "仟": 1000,
}

_CN_BIG_UNITS: dict[str, int] = {
    "万": 10_000,
    "萬": 10_000,
    "亿": 100_000_000,
    "億": 100_000_000,
}

_CN_NUM_CHARS = "零〇一壹二贰貳两兩三叁參四肆五伍六陆陸七柒八捌九玖十拾百佰千仟万萬亿億"

# 比例引用剔除正则（防止“占合同总金额的30%”把分期条款误判为总金额条款）
_PCT_OF_TOTAL_NOISE_RE = re.compile(
    r"(?:占|相當於|相当于|按|为|為)?\s*(?:本)?(?:合同|协议|協議|合约|合約)?\s*"
    r"(?:总金额|總金額|总额|總額|总价款|總價款|总价|總價|总费用|總費用)\s*(?:的|之)?\s*\d+(?:\.\d+)?\s*%"
    r"|\b\d+(?:\.\d+)?\s*%\s+of\s+(?:the\s+)?(?:total|aggregate|contract)\s*"
    r"(?:contract\s+)?(?:amount|price|fee|fees|value|sum|consideration)?\b",
    re.IGNORECASE,
)

# 非付款对价条款排除词（违约金、赔偿上限、滞纳金、履约保证金/押金等）
_EXCLUDED_NON_PAYMENT_CLAUSE_RE = re.compile(
    r"(?:违约金|違約金|罚息|罰息|滞纳金|滯納金|逾期利息|赔偿责任|賠償責任|赔偿上限|賠償上限|"
    r"责任上限|責任上限|最高赔偿|最高賠償|罚款|罰款|履约保证金|履約保證金|质量保证金|質量保證金|押金|"
    r"\bliquidated\s+damages\b|\bpenalty\b|\bindemnit(?:y|ies)\b|\bliability\s+cap\b|"
    r"\bmaximum\s+(?:aggregate\s+)?liability\b|\bcapped\s+at\b|\blate\s+fee\b|\bsecurity\s+deposit\b|"
    r"\bperformance\s+bond\b)",
    re.IGNORECASE,
)

# “另议 / 待定 / TBD”未定金额标记正则
_TBD_MARKER_RE = re.compile(
    r"(?:另行协商(?:确定)?|另行協商(?:確定)?|另行商议|另行商議|另行约定|另行約定|另议|另議|"
    r"待商定|待确认|待確認|待核算|待定|未定|面议|面議|暂未确定|暫未確定|"
    r"视验收情况而定|視驗收情況而定|视情况而定|視情況而定|按实结算|按實結算|据实结算|據實結算|"
    r"\bT\.?B\.?D\.?\b|\bT\.?B\.?A\.?\b|"
    r"\bto\s+be\s+(?:agreed|determined|confirmed|negotiated|decided|discussed|finali[sz]ed)\b|"
    r"\bsubject\s+to\s+(?:further\s+)?(?:negotiation|agreement)\b)",
    re.IGNORECASE,
)

# ==================== 3. 总金额 / 首期 / 分期 / 尾款 / 汇总 角色识别正则 ====================

_SUMMARY_TOTAL_ROLE_RE = re.compile(
    r"(?:以上(?:各期|三期|两期|四期)?(?:款项)?(?:合计|總計|总计|共计|共計)|"
    r"(?:分期|各期)?(?:合计|總計|总计|共计|共計)(?:金额|金額|为|為)?|"
    r"\b(?:in\s+total|grand\s+total|total(?:l?ing)|sum\s+of\s+install?ments)\b)",
    re.IGNORECASE,
)

_DECLARED_TOTAL_ROLE_RE = re.compile(
    r"(?:(?:本)?(?:合同|协议|協議|合约|合約|项目|項目|服务|服務)?\s*"
    r"(?:总金额|總金額|总价款|總價款|总价|總價|总额|總額|总费用|總費用|服务费总额|服務費總額|费用总额|費用總額|暂估总额|暫估總額)|"
    r"\b(?:total\s+(?:contract\s+)?(?:amount|price|fee|fees|value|sum|consideration|service\s+fee)|"
    r"contract\s+(?:total|sum|price|amount|value)|"
    r"aggregate\s+(?:contract\s+)?(?:amount|fee|fees|price|sum|value)|"
    r"overall\s+(?:contract\s+)?(?:amount|fee|price))\b)",
    re.IGNORECASE,
)

_FINAL_INSTALLMENT_ROLE_RE = re.compile(
    r"(?:尾款|尾期(?:款|付款|费用)?|末期(?:款|付款)?|余款|餘款|结算尾款|結算尾款|"
    r"最后一期(?:款|付款)?|最後一期(?:款|付款)?|最后一笔(?:款|付款)?|最後一筆(?:款|付款)?|"
    r"\b(?:final\s+(?:install?ment|payment|tranche|settlement|milestone)|"
    r"balance\s+payment|remaining\s+balance|closing\s+payment|tail\s+payment|"
    r"last\s+(?:install?ment|payment))\b)",
    re.IGNORECASE,
)

_FIRST_INSTALLMENT_ROLE_RE = re.compile(
    r"(?:首期(?:款|付款|开发费|服務費|服务费|费用)?|首笔(?:款|付款)?|首付款|头期款|頭期款|预付款|預付款|"
    r"第\s*[一壹1]\s*(?:期|笔|筆|阶段|階段)(?:款|付款|费用)?|阶段\s*[一壹1]|階段\s*[一壹1]|"
    r"\b(?:(?:first|1st|initial)\s+(?:install?ment|payment|tranche|milestone|phase|stage)|"
    r"(?:install?ment|tranche|phase|stage|payment)\s*(?:no\.?\s*|#\s*)?1\b|"
    r"down\s+payment|advance\s+payment|upfront\s+payment)\b)",
    re.IGNORECASE,
)

_MID_INSTALLMENT_ROLE_RE = re.compile(
    r"(?:第\s*(?:[二贰貳三叁參四肆五伍六陆陸七柒八捌九玖十拾]|[2-9]\d*)\s*(?:期|笔|筆|阶段|階段)(?:款|付款|费用)?|"
    r"(?:阶段|階段)\s*(?:[二贰貳三叁參四肆五伍六陆陸七柒八捌九玖十拾]|[2-9]\d*)|"
    r"中期(?:款|付款|验收款|驗收款)?|进度款|進度款|阶段(?:验收)?款|階段(?:驗收)?款|"
    r"(?:款项|款項|项目|項目)\s*[一二三四五六七八九十\d]+|"
    r"\b(?:(?:second|2nd|third|3rd|fourth|4th|fifth|5th|[6-9]th)\s+(?:install?ment|payment|tranche|milestone|phase|stage)|"
    r"(?:install?ment|tranche|phase|stage|payment)\s*(?:no\.?\s*|#\s*)?[2-9]\d*\b|"
    r"milestone\s*(?:no\.?\s*)?[1-9]\d*\b|"
    r"interim\s+payment|progress\s+payment)\b)",
    re.IGNORECASE,
)

_GENERIC_PAYMENT_ITEM_CUE_RE = re.compile(
    r"(?:[\(（\[【]\s*(?:[1-9]|10|[一二三四五六七八九十]|[a-zA-Z])[\)）\]】]|"
    r"支付|付款|结算|結算|费用|費用|服务费|服務費|开发费|開發費|部署费|部署費|授权费|授權費|采购|採購|"
    r"\b(?:fee|payment|payable|charge|license|service|install?ment)\b)",
    re.IGNORECASE,
)

# 紧凑列举式分期表达（例如：“分三期支付：30/40/35 万” / “三期分别为 30万、40万、35万” / “3 installments of 300,000 / 400,000 / 350,000”）
_DECLARED_COUNT_CN_MAP: dict[str, int] = {
    "两": 2,
    "兩": 2,
    "二": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
    "十": 10,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
}

_DECLARED_INSTALLMENT_COUNT_RE = re.compile(
    r"(?:分\s*(?:为|為)?\s*(?P<cn_cnt>[两兩二三四五六七八九十]|\d+)\s*期"
    r"|(?<!第)(?P<cn_cnt2>[两兩二三四五六七八九十]|\d+)\s*期\s*(?:分别为|分別為|依次为|依次為|付款|支付|金额|金額)"
    r"|\b(?:in\s+)?(?P<en_cnt>two|three|four|five|six|\d+)\s*(?:\(\d+\)\s*)?install?ments?\b)",
    re.IGNORECASE,
)

_COMPACT_ENUM_CLAUSE_RE = re.compile(
    r"(?:(?:分\s*(?:为|為)?\s*(?:[两兩二三四五六七八九十]|\d+)\s*期"
    r"|(?<!第)(?:[两兩二三四五六七八九十]|\d+)\s*期)"
    r"[^。；;\n]{0,28}?"
    r"(?:分别为|分別為|依次为|依次為|各期(?:金额)?(?:为|為)|:|：|\s+)"
    r"|\b(?:in\s+)?(?:two|three|four|five|six|\d+)\s*(?:\(\d+\)\s*)?install?ments?\s*(?:of|:)\s*)",
    re.IGNORECASE,
)

# 新角色子句起始锚点：仅当逗号/冒号后紧跟新角色标题时才在单句内部切分子句
_SUBCLAUSE_NEW_ROLE_START_RE = re.compile(
    r"^\s*(?:[\(（\[【]?\s*(?:[1-9]|10|[一二三四五六七八九十]|[a-zA-Z]|[ivxIVX]+)[\)）\]】.、\s]+)?"
    r"(?:"
    r"(?:本)?(?:合同|协议|協議|合约|合約)?(?:总金额|總金額|总价款|總價款|总价|總價|总额|總額)"
    r"|首期|首笔|首付款|头期款|頭期款|预付款|預付款"
    r"|第\s*(?:[一壹二贰貳三叁參四肆五伍六陆陸七柒八捌九玖十拾]|\d+)\s*(?:期|笔|筆)"
    r"|中期|进度款|進度款|尾款|尾期|末期|余款|餘款|最后一期|最後一期"
    r"|以上(?:各期|三期|两期|四期)?(?:款项)?(?:合计|總計|总计|共计|共計)|(?:合计|總計|总计|共计|共計)"
    r"|(?:分\s*(?:[两兩二三四五六七八九十]|\d+)\s*期|(?:[两兩二三四五六七八九十]|\d+)\s*期\s*(?:分别为|分別為|\d))"
    r"|(?:total\s+(?:contract\s+)?(?:amount|price|fee|value|sum)|contract\s+total)"
    r"|(?:(?:first|1st|second|2nd|third|3rd|fourth|4th|fifth|5th|final|initial|last|balance)\s+(?:install?ment|payment|tranche))"
    r"|(?:install?ment\s*(?:no\.?\s*|#\s*)?\d+)"
    r"|(?:(?:payable\s+)?in\s+(?:two|three|four|five|six|\d+)\s*(?:\(\d+\)\s*)?install?ments?\s*(?:of|:))"
    r")",
    re.IGNORECASE,
)

# 复杂表格排版检测正则（多管道符分隔的同列多个金额，或含税/不含税/税额并列行）
_COMPLEX_TABLE_TAX_COLS_RE = re.compile(
    r"(?:含税[^。\n]{0,20}不含税|不含税[^。\n]{0,20}税额|\btax[-\s]inclusive\b[^.\n]{0,25}\btax[-\s]exclusive\b)",
    re.IGNORECASE,
)

# 金额主体词元匹配正则（覆盖“港币 100 万元”“100 万港币”“HKD 1,000,000.00”“港币壹佰万元整”“$300,000”“30万元”等）
_CURRENCY_HEAD_UNION = (
    r"(?:HKD|HK\$|HK＄|港币|港幣|港元|Hong\s+Kong\s+Dollars?|HK\s+Dollars?|"
    r"USD|US\$|US＄|美元|美金|United\s+States\s+Dollars?|U\.?S\.?\s*Dollars?|"
    r"CNH|离岸人民币|離岸人民幣|CNY|人民币|人民幣|RMB|"
    r"EUR|€|欧元|歐元|Euros?|GBP|£|英镑|英鎊|MOP|澳门元|澳門元|"
    r"SGD|S\$|新加坡元|新币|新幣|AUD|A\$|澳元|CAD|C\$|加元|JPY|日元|日圓|CHF|瑞郎|\$|＄)"
)
_CURRENCY_TAIL_UNION = (
    r"(?:港币|港幣|港元|HKD|Hong\s+Kong\s+Dollars?|HK\s+Dollars?|"
    r"美元|美金|USD|United\s+States\s+Dollars?|U\.?S\.?\s*Dollars?|"
    r"离岸人民币|離岸人民幣|CNH|人民币|人民幣|CNY|RMB|"
    r"欧元|歐元|EUR|Euros?|英镑|英鎊|GBP|澳门元|澳門元|MOP|"
    r"新加坡元|新币|新幣|SGD|澳元|AUD|加元|CAD|日元|日圓|JPY|瑞士法郎|瑞郎|CHF)"
)

_NUMBER_BODY_UNION = (
    r"(?:"
    r"\d{1,3}(?:,\d{3})+(?:\.\d+)?"
    r"|\d+(?:\.\d+)?"
    r"|[" + _CN_NUM_CHARS + r"]{2,}"
    r")"
)

_MONEY_MENTION_RE = re.compile(
    r"(?:"
    # 分支 A：前置币种 + 数字 + 可选量级（万/亿/million）+ 可选元整 + 可选后置币种复述
    r"(?P<a_pre>" + _CURRENCY_HEAD_UNION + r")\s*"
    r"(?P<a_num>" + _NUMBER_BODY_UNION + r")\s*"
    r"(?P<a_mag>万|萬|亿|億|million)?\s*"
    r"(?:元|圓)?(?:整|正)?\s*"
    r"(?P<a_post>" + _CURRENCY_TAIL_UNION + r")?"
    r"|"
    # 分支 B：无前置币种 + 数字 +（必带量级+币种，或量级+元，或元/币种后缀）
    r"(?P<b_num>" + _NUMBER_BODY_UNION + r")\s*"
    r"(?:"
    r"(?P<b_mag1>万|萬|亿|億|million)\s*(?:元|圓)?(?:整|正)?\s*(?P<b_post1>" + _CURRENCY_TAIL_UNION + r")"
    r"|(?P<b_mag2>万|萬|亿|億)\s*(?P<b_yuan2>元|圓)?(?:整|正)?"
    r"|(?P<b_yuan3>元|圓)(?:整|正)?\s*(?P<b_post3>" + _CURRENCY_TAIL_UNION + r")?"
    r"|\s*(?P<b_post4>" + _CURRENCY_TAIL_UNION + r")"
    r")"
    r")",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _ParsedMoneyToken:
    """单次识别出的金额词元结构。"""

    amount: Decimal
    currency: str | None
    is_ambiguous_currency: bool
    raw_text: str
    start: int
    end: int


@dataclass(frozen=True)
class _ClauseSpan:
    """带原文精确字符区间的条款或子句切片。"""

    start: int
    end: int
    text: str


# ==================== 底层金额解析纯函数 ====================


def _parse_chinese_number(cn_str: str) -> Decimal | None:
    """将中文大写/小写数字字符串（如 `壹佰零伍万`、`三十五`、`十万`）精确转换为 `Decimal`。"""
    cleaned = cn_str.strip()
    if not cleaned:
        return None

    total = Decimal("0")
    section = Decimal("0")
    current_digit: int | None = None
    saw_valid_char = False

    for ch in cleaned:
        if ch in _CN_DIGITS:
            current_digit = _CN_DIGITS[ch]
            saw_valid_char = True
        elif ch in _CN_SMALL_UNITS:
            unit_val = _CN_SMALL_UNITS[ch]
            digit_val = 1 if current_digit is None else current_digit
            section += Decimal(digit_val * unit_val)
            current_digit = None
            saw_valid_char = True
        elif ch in _CN_BIG_UNITS:
            big_val = Decimal(_CN_BIG_UNITS[ch])
            if current_digit is not None:
                section += Decimal(current_digit)
                current_digit = None
            if section == Decimal("0"):
                section = Decimal("1")
            total += section * big_val
            section = Decimal("0")
            saw_valid_char = True
        else:
            return None

    if not saw_valid_char:
        return None

    if current_digit is not None:
        section += Decimal(current_digit)

    result = total + section
    return result if result >= Decimal("0") else None


def _parse_number_and_magnitude(raw_num: str, raw_mag: str | None) -> Decimal | None:
    """解析数字主体与可选量级词（万/亿/million），返回精确 `Decimal`。"""
    num_clean = unicodedata.normalize("NFKC", raw_num).replace(",", "").strip()
    if not num_clean:
        return None

    base_dec: Decimal | None = None
    if re.fullmatch(r"\d+(?:\.\d+)?", num_clean):
        try:
            base_dec = Decimal(num_clean)
        except InvalidOperation:
            return None
    else:
        base_dec = _parse_chinese_number(raw_num)

    if base_dec is None or not base_dec.is_finite() or base_dec < Decimal("0"):
        return None

    mag = (raw_mag or "").strip().lower()
    if mag in {"万", "萬"}:
        # 若中文数字自身已含“万/萬”（例如 `_NUMBER_BODY_UNION` 已吞入“壹佰万”），防止重复乘 10000
        if any(u in raw_num for u in ("万", "萬", "亿", "億")):
            return base_dec
        return base_dec * _TEN_THOUSAND
    if mag in {"亿", "億"}:
        if any(u in raw_num for u in ("亿", "億")):
            return base_dec
        return base_dec * _HUNDRED_MILLION
    if mag == "million":
        return base_dec * Decimal("1000000")
    return base_dec


def _resolve_currency_code(prefix_raw: str | None, suffix_raw: str | None) -> tuple[str | None, bool]:
    """从前置/后置币种文本解析标准 ISO 4217 币种代码；返回 `(iso_code, is_ambiguous_symbol)`。"""
    pre = (prefix_raw or "").strip()
    suf = (suffix_raw or "").strip()

    pre_code: str | None = None
    pre_ambiguous = False
    if pre:
        for pat, mapped in _CURRENCY_PREFIX_PATTERNS:
            if pat.match(pre):
                if mapped is None:
                    pre_ambiguous = True
                else:
                    pre_code = mapped
                break

    suf_code: str | None = None
    if suf:
        for pat, mapped in _CURRENCY_SUFFIX_PATTERNS:
            if pat.match(suf):
                suf_code = mapped
                break

    if pre_code and suf_code and pre_code != suf_code:
        # 同一词元前后币种冲突（如 USD 100 港币）
        return (None, True)

    resolved = pre_code or suf_code
    if resolved is not None:
        return (resolved, False)
    return (None, pre_ambiguous)


def _format_decimal_str(val: Decimal) -> str:
    """将 `Decimal` 量化为两位小数字符串。"""
    return f"{val.quantize(_TWO_PLACES):.2f}"


def _format_decimal_float(val: Decimal) -> float:
    """将 `Decimal` 量化为两位小数浮点数（仅用于 JSON 序列化展示，所有算术均在 Decimal 完成）。"""
    return float(val.quantize(_TWO_PLACES))


def _format_human_amount(val: Decimal, currency: str | None) -> str:
    """构造兼顾精确千分位与中文“万”可读性的金额展示字符串。"""
    q = val.quantize(_TWO_PLACES)
    ccy_prefix = f"{currency} " if currency else ""
    comma_str = f"{ccy_prefix}{q:,.2f}"
    if q >= _TEN_THOUSAND and (q % _TEN_THOUSAND) == Decimal("0"):
        wan_int = int(q // _TEN_THOUSAND)
        cn_ccy = _CURRENCY_DISPLAY_CN.get(currency or "", "")
        return f"{comma_str}（{wan_int} 万{cn_ccy}）"
    return comma_str


# ==================== 条款切分与金额词元抽取 ====================


def _overlaps_spans(start: int, end: int, forbidden: list[tuple[int, int]]) -> bool:
    """检查候选字符区间是否与已脱敏占位符或百分比噪音区间重叠。"""
    return any(start < f_end and end > f_start for f_start, f_end in forbidden)


def _extract_money_tokens_in_span(
    full_text: str,
    span_start: int,
    span_end: int,
    pii_spans: list[tuple[int, int]],
) -> list[_ParsedMoneyToken]:
    """在指定原文切片 `[span_start, span_end]` 内提取全部金额词元。"""
    segment = full_text[span_start:span_end]
    tokens: list[_ParsedMoneyToken] = []

    for m in _MONEY_MENTION_RE.finditer(segment):
        abs_start = span_start + m.start()
        abs_end = span_start + m.end()
        if _overlaps_spans(abs_start, abs_end, pii_spans):
            continue

        # 排除紧随 `%` 的百分比数字（如 30%）或紧邻日期/条款量词的误匹配
        char_after = full_text[abs_end] if abs_end < len(full_text) else ""
        if char_after == "%":
            continue

        if m.group("a_num") is not None:
            raw_pre = m.group("a_pre")
            raw_num = m.group("a_num")
            raw_mag = m.group("a_mag")
            raw_post = m.group("a_post")
            # 若前置为英文纯字母币种（如 HKD）且未写空格紧贴字母排除，但正则已约束边界
            ccy, is_ambig = _resolve_currency_code(raw_pre, raw_post)
            dec_val = _parse_number_and_magnitude(raw_num, raw_mag)
        else:
            raw_num = m.group("b_num")
            raw_mag = m.group("b_mag1") or m.group("b_mag2")
            raw_post = m.group("b_post1") or m.group("b_post3") or m.group("b_post4")
            has_yuan = bool(m.group("b_yuan2") or m.group("b_yuan3"))
            # 纯中文“第X期/分三期/三期”保护：若无币种、无“元”且紧邻前字为“第/分”或后字为“期/条/日/天/年/月/周/人”，跳过
            before_ch = full_text[abs_start - 1] if abs_start > 0 else ""
            if not raw_post and not has_yuan:
                if before_ch in "第分共" or char_after in "期条條日天年月周週人个個次页頁":
                    continue
            ccy, is_ambig = _resolve_currency_code(None, raw_post)
            dec_val = _parse_number_and_magnitude(raw_num, raw_mag)

        if dec_val is None or dec_val <= Decimal("0"):
            continue

        tokens.append(
            _ParsedMoneyToken(
                amount=dec_val,
                currency=ccy,
                is_ambiguous_currency=is_ambig,
                raw_text=full_text[abs_start:abs_end].strip(),
                start=abs_start,
                end=abs_end,
            )
        )

    return tokens


def _paren_contains_installment_schedule(inner_text: str) -> bool:
    """判断括号内部是否属于内联分期付款清单（如 `(Installment 1: HKD 200,000; Installment 2: HKD 300,000)`）。"""
    has_role = bool(
        _FIRST_INSTALLMENT_ROLE_RE.search(inner_text)
        or _MID_INSTALLMENT_ROLE_RE.search(inner_text)
        or _FINAL_INSTALLMENT_ROLE_RE.search(inner_text)
    )
    if not has_role:
        return False
    has_money_or_tbd = bool(_MONEY_MENTION_RE.search(inner_text) or _TBD_MARKER_RE.search(inner_text))
    return has_money_or_tbd


def _split_into_clause_spans(text: str) -> list[_ClauseSpan]:
    """将脱敏文本切分为保留精确 `[start, end]` 坐标的语义子句列表。

    切分策略：
    1. 先将包含内联分期计划的括号（如 `Total Fee: HKD 500,000 (Installment 1: ...; Installment 2: ...)`）在括号边界拆开，
       而普通双语/大小写金额复述括号（如 `港币 100 万元（HKD 1,000,000.00）`）保持完整不拆散；
    2. 按换行与句末强标点（`。`、`；`、`;`、`！`、`？`）切分主句；
    3. 在同一主句内，仅当冒号或逗号（括号外且非千分位逗号）右侧紧跟新的角色引导词（如 `第一期`、`第二期`、`尾款`）时才继续切分子句。
    """
    # 第 1 步：标记需要作为子句边界拆开的内联分期括号位置
    forced_breaks: set[int] = set()
    paren_stack: list[tuple[int, str]] = []
    pairs = {"(": ")", "（": "）"}
    closing_to_opening = {")": "(", "）": "（"}

    for idx, ch in enumerate(text):
        if ch in pairs:
            paren_stack.append((idx, ch))
        elif ch in closing_to_opening and paren_stack:
            open_idx, _ = paren_stack.pop()
            inner = text[open_idx + 1 : idx]
            if _paren_contains_installment_schedule(inner):
                forced_breaks.add(open_idx)
                forced_breaks.add(idx)

    # 第 2 步：按换行、句号/分号及内联分期括号边界生成一级主句区间
    primary_spans: list[tuple[int, int]] = []
    seg_start = 0
    for idx, ch in enumerate(text):
        if idx in forced_breaks:
            if idx > seg_start:
                primary_spans.append((seg_start, idx))
            seg_start = idx + 1
        elif ch in "\n\r。；;！？":
            end_pos = idx + (1 if ch in "。；;！？" else 0)
            if end_pos > seg_start:
                primary_spans.append((seg_start, end_pos))
            seg_start = idx + 1
        elif ch == "." and idx + 1 < len(text) and text[idx + 1].isspace():
            # 英文句点（排除 3.1 条款编号或 1,000.00 小数点）
            prev_ch = text[idx - 1] if idx > 0 else ""
            if not (prev_ch.isdigit() and idx >= 2 and (text[idx - 2].isspace() or idx == 1)):
                primary_spans.append((seg_start, idx + 1))
                seg_start = idx + 1

    if seg_start < len(text):
        primary_spans.append((seg_start, len(text)))

    # 第 3 步：在一级主句内按“括号外逗号/冒号 + 右侧出现新角色词”做细粒度子句切分
    final_spans: list[_ClauseSpan] = []
    for p_start, p_end in primary_spans:
        sub_cursor = p_start
        depth = 0
        for pos in range(p_start, p_end):
            ch = text[pos]
            if ch in "(（[【":
                depth += 1
            elif ch in ")）]】" and depth > 0:
                depth -= 1
            elif depth == 0 and ch in "，,：:":
                # 排除数字千分位逗号（如 1,000,000）
                if ch == "," and pos > p_start and pos + 1 < p_end and text[pos - 1].isdigit() and text[pos + 1].isdigit():
                    continue
                right_slice = text[pos + 1 : p_end]
                left_slice = text[sub_cursor:pos]
                # 仅当左侧已包含角色或金额信息，且右侧以新的角色引导词开头时才切开
                if (
                    right_slice.strip()
                    and _SUBCLAUSE_NEW_ROLE_START_RE.match(right_slice)
                    and (
                        _DECLARED_TOTAL_ROLE_RE.search(left_slice)
                        or _FIRST_INSTALLMENT_ROLE_RE.search(left_slice)
                        or _MID_INSTALLMENT_ROLE_RE.search(left_slice)
                        or _FINAL_INSTALLMENT_ROLE_RE.search(left_slice)
                        or _MONEY_MENTION_RE.search(left_slice)
                    )
                ):
                    _append_trimmed_span(text, sub_cursor, pos, final_spans)
                    sub_cursor = pos + 1

        _append_trimmed_span(text, sub_cursor, p_end, final_spans)

    return final_spans


def _append_trimmed_span(text: str, raw_s: int, raw_e: int, out: list[_ClauseSpan]) -> None:
    """去除首尾空白后记录非空 `_ClauseSpan`，严格保证 `text[s:e] == span.text`。"""
    s, e = raw_s, raw_e
    while s < e and text[s].isspace():
        s += 1
    while e > s and text[e - 1].isspace():
        e -= 1
    if e > s:
        out.append(_ClauseSpan(start=s, end=e, text=text[s:e]))


def _classify_clause_role(
    clause_text: str,
) -> tuple[Literal["excluded", "summary_total", "total", "first", "installment", "final", "compact_enum", "none"], str]:
    """判定单条子句在合同付款结构中的语义角色及可读标签。"""
    if _EXCLUDED_NON_PAYMENT_CLAUSE_RE.search(clause_text):
        # 特例保护：若整句仅仅是“总额...（不含违约金）”，需区分；但若主体是违约金/保证金条款则一律排除
        if not _FIRST_INSTALLMENT_ROLE_RE.search(clause_text) and not _FINAL_INSTALLMENT_ROLE_RE.search(clause_text):
            return ("excluded", "excluded")

    # 剥离“占合同总金额 30%”比例修饰语后再检测总金额角色，避免误把分期句判为总额
    cleaned_for_total = _PCT_OF_TOTAL_NOISE_RE.sub("", clause_text)

    # 优先检测明确的分期角色（首期 / 中间各期 / 尾款）
    final_m = _FINAL_INSTALLMENT_ROLE_RE.search(clause_text)
    first_m = _FIRST_INSTALLMENT_ROLE_RE.search(clause_text)
    mid_m = _MID_INSTALLMENT_ROLE_RE.search(clause_text)

    # 若同一紧凑子句无独立分期标签但属于“分三期：30/40/35 万”或“3 installments of 300,000 / 400,000 / 350,000”
    if not (final_m or first_m or mid_m) and _COMPACT_ENUM_CLAUSE_RE.search(cleaned_for_total):
        # 若该子句前半段没有“总金额/Total”，直接判为紧凑分期列举
        if not _DECLARED_TOTAL_ROLE_RE.search(cleaned_for_total):
            return ("compact_enum", "分期列举")

    # 若子句包含“第三期（尾款）”则归为 final（尾款）
    if final_m is not None:
        return ("final", final_m.group(0).strip())
    if first_m is not None:
        return ("first", first_m.group(0).strip())
    if mid_m is not None:
        return ("installment", mid_m.group(0).strip())

    if _SUMMARY_TOTAL_ROLE_RE.search(cleaned_for_total):
        return ("summary_total", "合计/总计")

    total_m = _DECLARED_TOTAL_ROLE_RE.search(cleaned_for_total)
    if total_m is not None:
        return ("total", total_m.group(0).strip())

    return ("none", "")


def _extract_compact_enum_items(
    full_text: str,
    span: _ClauseSpan,
    fallback_currency: str | None,
    pii_spans: list[tuple[int, int]],
) -> list[dict[str, Any]] | None:
    """解析紧凑列举式分期子句（如 `三期 30/40/35 万`、`分别为 30万、40万、35万港币`、`3 installments: 300,000 / 400,000 / 350,000`）。"""
    m_hdr = _COMPACT_ENUM_CLAUSE_RE.search(span.text)
    if m_hdr is None:
        return None

    body_offset = span.start + m_hdr.end()
    body_text = full_text[body_offset : span.end]
    if not body_text.strip():
        return None

    # 先检查是否存在共享的尾部量级（如 `30/40/35 万港币` 或 `30 / 40 / 35 万`）及首尾共享币种
    shared_pre_ccy: str | None = None
    for pat, mapped in _CURRENCY_PREFIX_PATTERNS:
        pm = pat.match(body_text.lstrip())
        if pm and mapped:
            shared_pre_ccy = mapped
            break

    shared_suf_ccy: str | None = None
    stripped_body = body_text.rstrip(" 。；;，,.")
    for pat, mapped in _CURRENCY_SUFFIX_PATTERNS:
        # 检查尾部是否以币种收尾
        for tail_len in range(min(24, len(stripped_body)), 1, -1):
            cand_tail = stripped_body[-tail_len:].lstrip()
            if pat.fullmatch(cand_tail):
                shared_suf_ccy = mapped
                break
        if shared_suf_ccy:
            break

    shared_tail_mag: str | None = None
    mag_tail_match = re.search(
        r"(?P<mag>万|萬|亿|億|million)\s*(?:元|圓)?(?:整|正)?\s*(?:" + _CURRENCY_TAIL_UNION + r")?\s*[。；;，,.]*$",
        body_text,
        re.IGNORECASE,
    )
    if mag_tail_match:
        shared_tail_mag = mag_tail_match.group("mag")

    # 若整个紧凑子句里已经能用标准金额词元提取出 >=2 笔金额，且不存在裸前缀数字（如 30/40/35万 中前两项未带“万”）
    slash_or_delim_nums = list(
        re.finditer(
            r"(?P<pre>" + _CURRENCY_HEAD_UNION + r")?\s*"
            r"(?P<num>\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*"
            r"(?P<mag>万|萬|亿|億|million)?\s*(?:元|圓)?(?:整|正)?\s*"
            r"(?P<post>" + _CURRENCY_TAIL_UNION + r")?",
            body_text,
            re.IGNORECASE,
        )
    )
    valid_matches = []
    for nm in slash_or_delim_nums:
        abs_s = body_offset + nm.start()
        abs_e = body_offset + nm.end()
        if _overlaps_spans(abs_s, abs_e, pii_spans):
            continue
        after_c = full_text[abs_e] if abs_e < len(full_text) else ""
        if after_c == "%":
            continue
        valid_matches.append(nm)

    if len(valid_matches) < 2:
        return None

    items: list[dict[str, Any]] = []
    total_cnt = len(valid_matches)
    for idx, nm in enumerate(valid_matches, start=1):
        eff_mag = nm.group("mag") or shared_tail_mag
        dec_val = _parse_number_and_magnitude(nm.group("num"), eff_mag)
        if dec_val is None or dec_val <= Decimal("0"):
            return None

        tok_ccy, tok_ambig = _resolve_currency_code(nm.group("pre"), nm.group("post"))
        inferred = False
        if tok_ambig:
            eff_ccy = None
        elif tok_ccy is not None:
            eff_ccy = tok_ccy
        elif shared_pre_ccy or shared_suf_ccy:
            eff_ccy = shared_pre_ccy or shared_suf_ccy
        elif fallback_currency is not None:
            eff_ccy = fallback_currency
            inferred = True
        else:
            eff_ccy = None

        role: InstallmentRole = "first" if idx == 1 else ("final" if idx == total_cnt else "installment")
        label = "首期" if idx == 1 else ("尾款" if idx == total_cnt else f"第{idx}期")
        abs_s = body_offset + nm.start()
        abs_e = body_offset + nm.end()
        items.append(
            {
                "role": role,
                "label": label,
                "amount_dec": dec_val,
                "currency": eff_ccy,
                "currency_inferred": inferred,
                "is_ambiguous_currency": tok_ambig,
                "is_tbd": False,
                "raw_text": full_text[abs_s:abs_e].strip(),
                "quote": span.text,
                "start": span.start,
                "end": span.end,
            }
        )
    return items


def _deduplicate_clause_money_tokens(
    tokens: list[_ParsedMoneyToken],
) -> tuple[_ParsedMoneyToken | None, str | None]:
    """消解同一条款内的大小写或括号双语金额复述（如 `港币 100 万元（HKD 1,000,000.00）`）。

    - 若多个金额词元数值完全相等（容差 0.01）且币种兼容，合并为单笔金额（优先保留带明确标准 ISO 币种的词元）；
    - 若同一子句出现两个不等的金额（例如复杂表格单行含税/不含税多列，或大小写金额矛盾），返回冲突错误码交人工复核。
    """
    if not tokens:
        return (None, None)
    if len(tokens) == 1:
        return (tokens[0], None)

    primary = tokens[0]
    chosen_ccy = primary.currency
    any_ambig = primary.is_ambiguous_currency

    for other in tokens[1:]:
        if abs(other.amount - primary.amount) > _TWO_PLACES:
            return (None, "conflicting_dual_amount")
        if chosen_ccy and other.currency and chosen_ccy != other.currency:
            return (None, "conflicting_dual_amount")
        if chosen_ccy is None and other.currency is not None:
            chosen_ccy = other.currency
        if other.is_ambiguous_currency and chosen_ccy is None:
            any_ambig = True

    merged = _ParsedMoneyToken(
        amount=primary.amount,
        currency=chosen_ccy,
        is_ambiguous_currency=any_ambig and (chosen_ccy is None),
        raw_text=primary.raw_text,
        start=primary.start,
        end=primary.end,
    )
    return (merged, None)


def _detect_declared_installment_count(text: str) -> int | None:
    """提取原文显式声明的分期总期数（如 `分三期支付` -> `3`，`in three (3) installments` -> `3`）。"""
    m = _DECLARED_INSTALLMENT_COUNT_RE.search(text)
    if m is None:
        return None
    raw = (m.group("cn_cnt") or m.group("cn_cnt2") or m.group("en_cnt") or "").strip().lower()
    if not raw:
        return None
    if raw.isdigit():
        val = int(raw)
        return val if 1 <= val <= 36 else None
    return _DECLARED_COUNT_CN_MAP.get(raw)


def _has_complex_table_signal(text: str) -> bool:
    """检测是否存在多列管道表格或含税/不含税并列复杂金额表特征（不做复杂表格重构，触发时转待人工复核）。"""
    if _COMPLEX_TABLE_TAX_COLS_RE.search(text):
        return True
    table_like_lines = 0
    for line in text.splitlines():
        if line.count("|") >= 3 or line.count("\t") >= 3:
            table_like_lines += 1
    return table_like_lines >= 2


def _verify_quote_anchored(redacted_text: str, quote: str, start: Any, end: Any) -> bool:
    """确定性校验提取出的原文切片是否 100% 精确锚定在已脱敏文本上。"""
    return (
        bool(quote)
        and isinstance(start, int)
        and isinstance(end, int)
        and not isinstance(start, bool)
        and not isinstance(end, bool)
        and 0 <= start < end <= len(redacted_text)
        and redacted_text[start:end] == quote
    )


# ==================== 核心对外入口：提取 + MCP Decimal 核算 ====================


def extract_and_verify_pdf_amounts(
    text: str,
    *,
    already_redacted: bool = False,
    pii_guard: HongKongPIIGuard | None = None,
) -> dict[str, Any]:
    """从文本型 PDF 提取总金额、币种、各期付款金额及原文锚点，并在条件齐备时调度 MCP Decimal 工具核算。

    参数：
    - `text`: PDF 解析得到的文本（若 `already_redacted=False`，内部将强制先执行 `HongKongPIIGuard.redact` 脱敏）。
    - `already_redacted`: 调用方是否已完成 `HongKongPIIGuard.redact` 脱敏（`review_file` 流水线中在脱敏后传入 `True` 以保持偏移一致）。
    - `pii_guard`: 可选复用已初始化的 `HongKongPIIGuard` 实例。
    """
    if text is None or not isinstance(text, str) or not text.strip():
        return _build_manual_review_output(
            reason_code="insufficient_amount_fields",
            reason_msg="PDF 提取文本为空或无有效字符，无法提取合同金额与分期条款，转待人工复核。",
            declared_total=None,
            installments=[],
            evidence_quotes=[],
        )

    if already_redacted:
        safe_text = text
    else:
        active_guard = pii_guard if pii_guard is not None else HongKongPIIGuard()
        safe_text, _, _ = active_guard.redact(text)

    pii_spans = [(m.start(), m.end()) for m in _PII_PLACEHOLDER_RE.finditer(safe_text)]
    is_complex_table = _has_complex_table_signal(safe_text)
    declared_expected_count = _detect_declared_installment_count(safe_text)
    clause_spans = _split_into_clause_spans(safe_text)

    declared_totals_found: list[dict[str, Any]] = []
    summary_totals_found: list[dict[str, Any]] = []
    raw_installments: list[dict[str, Any]] = []
    has_conflicting_dual_amount = False

    # 第一遍扫描：提取声明总金额与显式带角色标签的分期条目（含“另议/TBD”未定项）
    pending_compact_spans: list[_ClauseSpan] = []
    generic_payment_spans: list[_ClauseSpan] = []

    for span in clause_spans:
        role, label = _classify_clause_role(span.text)
        if role == "excluded":
            continue

        if role == "compact_enum":
            pending_compact_spans.append(span)
            continue

        if role == "none":
            if _GENERIC_PAYMENT_ITEM_CUE_RE.search(span.text):
                generic_payment_spans.append(span)
            continue

        # 检查同一子句前半段是否声明了总额、后半段紧跟紧凑列举（如“总额 100 万港币，三期 30/40/35 万”）
        if role == "total" and _COMPACT_ENUM_CLAUSE_RE.search(span.text):
            enum_m = _COMPACT_ENUM_CLAUSE_RE.search(span.text)
            assert enum_m is not None
            head_end = span.start + enum_m.start()
            if head_end > span.start:
                head_span = _ClauseSpan(start=span.start, end=head_end, text=safe_text[span.start:head_end])
                tail_span = _ClauseSpan(start=head_end, end=span.end, text=safe_text[head_end : span.end])
                _process_total_or_installment_span(
                    safe_text=safe_text,
                    span=head_span,
                    role="total",
                    label=label,
                    pii_spans=pii_spans,
                    declared_totals_found=declared_totals_found,
                    summary_totals_found=summary_totals_found,
                    raw_installments=raw_installments,
                    conflict_flag_holder=[has_conflicting_dual_amount],
                )
                pending_compact_spans.append(tail_span)
                continue

        if role in {"total", "summary_total", "first", "installment", "final"}:
            conflict_box = [has_conflicting_dual_amount]
            _process_total_or_installment_span(
                safe_text=safe_text,
                span=span,
                role=role,
                label=label,
                pii_spans=pii_spans,
                declared_totals_found=declared_totals_found,
                summary_totals_found=summary_totals_found,
                raw_installments=raw_installments,
                conflict_flag_holder=conflict_box,
            )
            has_conflicting_dual_amount = conflict_box[0]

    # 汇总去重声明总额（合并段首“合同总金额”与段末“合计/总计”，防止总计被重复计入分期，并拦截前后矛盾总额）
    primary_total, conflicting_totals = _consolidate_declared_totals(
        declared_totals_found, summary_totals_found
    )

    # 第二遍：处理紧凑列举分期（如 `三期 30/40/35 万` 或 `3 installments of 300,000 / 400,000 / 350,000`）
    fallback_ccy_for_enum = (
        primary_total["currency"]
        if (primary_total is not None and not primary_total["is_tbd"] and primary_total.get("currency"))
        else None
    )
    if not raw_installments and pending_compact_spans:
        for c_span in pending_compact_spans:
            enum_items = _extract_compact_enum_items(
                full_text=safe_text,
                span=c_span,
                fallback_currency=fallback_ccy_for_enum,
                pii_spans=pii_spans,
            )
            if enum_items:
                raw_installments.extend(enum_items)

    # 第三遍兜底：针对未写“首期/第X期”但按（1）（2）（3）或分项列出多笔付款/费用的条款（如两笔港币费用 + 一笔美元费用）
    if not raw_installments and generic_payment_spans:
        candidate_generic_items: list[dict[str, Any]] = []
        conflict_box = [has_conflicting_dual_amount]
        for idx_g, g_span in enumerate(generic_payment_spans, start=1):
            g_role: InstallmentRole = (
                "first"
                if idx_g == 1
                else ("final" if idx_g == len(generic_payment_spans) else "installment")
            )
            _process_total_or_installment_span(
                safe_text=safe_text,
                span=g_span,
                role=g_role,
                label=f"分项款项{idx_g}",
                pii_spans=pii_spans,
                declared_totals_found=[],
                summary_totals_found=[],
                raw_installments=candidate_generic_items,
                conflict_flag_holder=conflict_box,
            )
        has_conflicting_dual_amount = conflict_box[0]
        if len(candidate_generic_items) >= 2:
            raw_installments.extend(candidate_generic_items)

    # 若单笔分期未重复写币种（如“总额 100 万港币：第一期 30 万元，第二期 40 万元，尾款 35 万元”），
    # 仅当非裸 $ 歧义符号、全文无第二种外币且声明总额具有唯一明确 ISO 币种时，安全继承声明总额币种
    explicit_ccys_in_doc: list[str] = []
    if primary_total and primary_total.get("currency"):
        explicit_ccys_in_doc.append(primary_total["currency"])
    for inst in raw_installments:
        if inst.get("currency") and inst["currency"] not in explicit_ccys_in_doc:
            explicit_ccys_in_doc.append(inst["currency"])

    can_inherit_single_ccy = (
        len(explicit_ccys_in_doc) == 1
        and primary_total is not None
        and primary_total.get("currency") == explicit_ccys_in_doc[0]
    )
    if can_inherit_single_ccy:
        inherited_ccy = explicit_ccys_in_doc[0]
        for inst in raw_installments:
            if (
                not inst["is_tbd"]
                and inst["currency"] is None
                and not inst.get("is_ambiguous_currency", False)
            ):
                inst["currency"] = inherited_ccy
                inst["currency_inferred"] = True

    # 为分期条目赋予连续序号并序列化为对外结构（严禁对 is_tbd=True 的条目填 0！）
    serialized_installments: list[dict[str, Any]] = []
    for idx, inst in enumerate(raw_installments, start=1):
        amt_dec: Decimal | None = inst["amount_dec"]
        serialized_installments.append(
            {
                "index": idx,
                "role": inst["role"],
                "label": inst["label"],
                "amount": _format_decimal_float(amt_dec) if amt_dec is not None else None,
                "amount_decimal": _format_decimal_str(amt_dec) if amt_dec is not None else None,
                "currency": inst["currency"],
                "currency_inferred": bool(inst.get("currency_inferred", False)),
                "is_ambiguous_currency": bool(inst.get("is_ambiguous_currency", False)),
                "is_tbd": bool(inst["is_tbd"]),
                "raw_text": inst["raw_text"],
                "quote": inst["quote"],
                "start": inst["start"],
                "end": inst["end"],
            }
        )

    serialized_total: dict[str, Any] | None = None
    if primary_total is not None:
        t_dec: Decimal | None = primary_total["amount_dec"]
        serialized_total = {
            "amount": _format_decimal_float(t_dec) if t_dec is not None else None,
            "amount_decimal": _format_decimal_str(t_dec) if t_dec is not None else None,
            "currency": primary_total["currency"],
            "is_ambiguous_currency": bool(primary_total.get("is_ambiguous_currency", False)),
            "is_tbd": bool(primary_total["is_tbd"]),
            "raw_text": primary_total["raw_text"],
            "quote": primary_total["quote"],
            "start": primary_total["start"],
            "end": primary_total["end"],
        }

    evidence_quotes = _collect_unique_evidence_quotes(serialized_total, serialized_installments)

    # 汇总检测到的全部有效 ISO 币种与分币种独立小计（供 T05 混合币种分币种列示）
    detected_currencies, currency_breakdown = _compute_per_currency_breakdown(
        serialized_total, serialized_installments
    )

    # ==================== 逐道门禁判定（不满足条件一律转待人工复核，绝不静默放行或补 0） ====================

    # 门禁 1：复杂多列表格或同一条款内多重不等金额冲突
    if is_complex_table or has_conflicting_dual_amount:
        return _build_manual_review_output(
            reason_code="complex_table_or_ambiguous_layout",
            reason_msg=(
                "检测到复杂多列金额表格或同一期次内存在多个不等金额（如含税/不含税并列或大小写不一致），"
                "不做复杂表格重构猜测，统一标记为待人工复核。"
            ),
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    if conflicting_totals:
        return _build_manual_review_output(
            reason_code="conflicting_dual_amount",
            reason_msg="文档中识别到多个互不一致的合同声明总金额，无法唯一确定核算基准，转待人工复核。",
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # 门禁 2：存在“另议 / 待定 / TBD”未定金额条款（T03：严禁把尾款当 0）
    has_tbd_total = bool(serialized_total and serialized_total["is_tbd"])
    tbd_installments = [item for item in serialized_installments if item["is_tbd"]]
    if has_tbd_total or tbd_installments:
        tbd_labels = [item["label"] or f"第{item['index']}期" for item in tbd_installments]
        if has_tbd_total:
            tbd_labels.insert(0, "合同总金额")
        joined_labels = "、".join(tbd_labels)
        return _build_manual_review_output(
            reason_code="tbd_or_negotiable",
            reason_msg=(
                f"付款条款中「{joined_labels}」存在未确定表述（如“另议/待定/TBD”），"
                "严禁将未定款项当作 0 补齐核算，已转待人工复核。"
            ),
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # 门禁 3：多币种混用拦截（T05：两笔港币 + 一笔美元 → 分币种列示，禁止直接相加，提示待复核）
    if len(detected_currencies) > 1:
        per_ccy_desc = "；".join(
            f"{entry['currency']} 共 {entry['item_count']} 笔（小计 {entry['currency']} {entry['subtotal']:,.2f}）"
            for entry in currency_breakdown
        )
        if not per_ccy_desc:
            per_ccy_desc = ", ".join(detected_currencies)
        return _build_manual_review_output(
            reason_code="mixed_currency",
            reason_msg=(
                f"检测到多币种混用（{', '.join(detected_currencies)}）：{per_ccy_desc}。"
                "不同币种严禁直接相加汇总，已按币种独立列示并转待人工复核。"
            ),
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # 门禁 4：检查总金额与分期明细是否齐备，以及是否与正文显式声明的“分X期”期数一致
    if serialized_total is None or serialized_total["amount"] is None or len(serialized_installments) == 0:
        return _build_manual_review_output(
            reason_code="insufficient_amount_fields",
            reason_msg=(
                "未能从提取文本中同时识别出完整的「合同声明总金额」与「分期付款明细」"
                "（信息不足或属非标准排版），严禁静默放行，已标记为待人工复核。"
            ),
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    if declared_expected_count is not None and len(serialized_installments) != declared_expected_count:
        return _build_manual_review_output(
            reason_code="installment_count_mismatch",
            reason_msg=(
                f"合同正文声明分 {declared_expected_count} 期支付，但仅可靠识别到 {len(serialized_installments)} 期金额，"
                "疑似存在缺漏或复杂版式未完全提取，已转待人工复核。"
            ),
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # 门禁 5：检查所有提取项的币种是否均为明确标准 ISO 代码（拦截裸“元”/裸“$”模糊币种）
    total_ccy = serialized_total["currency"]
    has_missing_or_ambig_ccy = (
        not total_ccy
        or total_ccy not in STANDARD_CURRENCY_CODES
        or serialized_total.get("is_ambiguous_currency", False)
        or any(
            not item["currency"]
            or item["currency"] not in STANDARD_CURRENCY_CODES
            or item.get("is_ambiguous_currency", False)
            for item in serialized_installments
        )
    )
    if has_missing_or_ambig_ccy:
        return _build_manual_review_output(
            reason_code="ambiguous_currency",
            reason_msg="总金额或分期付款币种标识缺失/使用了模糊符号（如裸“元”或裸“$”），须明确标准币种代码，转待人工复核。",
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # 门禁 6：严格校验每一条原文 quote 与 [start, end] 在脱敏文本中 100% 精确定位
    anchors_ok = _verify_quote_anchored(
        safe_text,
        serialized_total["quote"],
        serialized_total["start"],
        serialized_total["end"],
    ) and all(
        _verify_quote_anchored(safe_text, item["quote"], item["start"], item["end"])
        for item in serialized_installments
    )
    if not anchors_ok:
        return _build_manual_review_output(
            reason_code="unanchored_quote",
            reason_msg="部分提取金额无法在脱敏原文中精确定位字符区间，已转待人工复核。",
            declared_total=serialized_total,
            installments=serialized_installments,
            evidence_quotes=evidence_quotes,
            detected_currencies=detected_currencies,
            currency_breakdown=currency_breakdown,
        )

    # ==================== 字段齐备、锚点有效且币种单一明确：直接调用现有 MCP Decimal 工具核算 ====================
    assert total_ccy is not None
    mcp_items = [
        {"currency": item["currency"], "amount": item["amount"]}
        for item in serialized_installments
    ]
    mcp_args = {
        "items": mcp_items,
        "declared_total": serialized_total["amount"],
        "expected_currency": total_ccy,
    }
    mcp_result = call_tool("verify_currency_and_amounts", mcp_args)

    decl_dec = Decimal(serialized_total["amount_decimal"])
    calc_dec = sum(
        (Decimal(item["amount_decimal"]) for item in serialized_installments),
        Decimal("0"),
    )
    signed_diff = (calc_dec - decl_dec).quantize(_TWO_PLACES)
    abs_diff = abs(signed_diff).quantize(_TWO_PLACES)

    if bool(mcp_result.get("passed", False)) and abs_diff <= _TWO_PLACES:
        direction: Literal["overpayment", "underpayment", "matched"] = "matched"
        status: ExtractionStatus = "matched"
        manual_review = False
        review_label = "仅此项合计一致"
        scope_notice = (
            "仅核验合同声明总金额与各期付款金额此项加总一致，不代表或宣称整份合同无其他法律与合规风险。"
        )
        summary = (
            f"经 MCP Decimal 工具精确核算，合同声明总金额（{_format_human_amount(decl_dec, total_ccy)}）"
            f"与 {len(serialized_installments)} 期付款汇总金额（{_format_human_amount(calc_dec, total_ccy)}）"
            f"仅此项合计一致（差额 0.00）。{scope_notice}"
        )
        issues: list[str] = []
        reason_code = "amount_matched"
    else:
        status = "mismatch"
        manual_review = True
        review_label = "金额存在差额（待人工复核）"
        reason_code = "amount_mismatch"
        if signed_diff > Decimal("0"):
            direction = "overpayment"
            diff_label_cn = f"多付 {_format_human_amount(abs_diff, total_ccy)}"
        else:
            direction = "underpayment"
            diff_label_cn = f"少付 {_format_human_amount(abs_diff, total_ccy)}"

        scope_notice = (
            "系统仅输出确定性算术核验差额并附原文定位，严禁自动改写合同金额条款，须由商务与法务人工复核确认。"
        )
        summary = (
            f"经 MCP Decimal 工具精确核算，{len(serialized_installments)} 期付款合计为 "
            f"{_format_human_amount(calc_dec, total_ccy)}，与合同声明总金额 "
            f"{_format_human_amount(decl_dec, total_ccy)} 不一致（{diff_label_cn}）。{scope_notice}"
        )
        issues = list(mcp_result.get("issues") or [])
        issues.append(f"分期付款算术核验结论：分期合计较声明总额{diff_label_cn}，不改写合同原文，转待人工复核。")

    logger.info(
        "PDF金额与分期确定性提取完成 status=%s reason=%s mcp_called=True installments=%d currencies=%s manual_review=%s",
        status,
        reason_code,
        len(serialized_installments),
        detected_currencies,
        manual_review,
    )

    return {
        "triggered": True,
        "status": status,
        "review_status_label": review_label,
        "manual_review_required": manual_review,
        "reason_code": reason_code,
        "declared_total": serialized_total,
        "installments": serialized_installments,
        "detected_currencies": detected_currencies,
        "currency_breakdown": currency_breakdown,
        "calculated_total": _format_decimal_float(calc_dec),
        "calculated_total_decimal": _format_decimal_str(calc_dec),
        "signed_difference": _format_decimal_float(signed_diff),
        "signed_difference_decimal": _format_decimal_str(signed_diff),
        "abs_difference": _format_decimal_float(abs_diff),
        "abs_difference_decimal": _format_decimal_str(abs_diff),
        "difference_direction": direction,
        "mcp_called": True,
        "mcp_tool_name": "verify_currency_and_amounts",
        "mcp_result": mcp_result,
        "evidence_quotes": evidence_quotes,
        "contract_rewrite_policy": "no_contract_rewrite",
        "scope_notice": scope_notice,
        "summary": summary,
        "issues": issues,
    }


def build_blocked_amount_extraction_result() -> dict[str, Any]:
    """当文档已被第一道提示词注入防线高危拦截时，返回安全的短路占位结果，严禁执行下游解析。"""
    return _build_manual_review_output(
        reason_code="blocked_by_injection_guard",
        reason_msg="文档触发高危提示词注入拦截，金额与分期提取已同步执行短路保护并转待人工复核。",
        declared_total=None,
        installments=[],
        evidence_quotes=[],
    )


def build_findings_from_amount_extraction(
    amount_extraction: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """将 PDF 金额提取检出的差额或待人工复核结论转化为供 `ComplianceVerifier` 复核的候选风险项。

    - 当 `status == "matched"`（仅此项合计一致）时返回空列表 `[]`，不增加任何误报；
    - 当 `status` 为 `"mismatch"` 或 `"manual_review_required"` 时生成 `HK-COMM-02` 高风险候选卡，
      驱动 `ComplianceVerifier` 锚定原文、触发 HITL 人工审批熔断（严禁静默通过），且建议话术严格遵循“不改写合同”。
    """
    if not amount_extraction or not isinstance(amount_extraction, dict):
        return []
    if not amount_extraction.get("triggered"):
        return []

    status = amount_extraction.get("status")
    if status == "matched" and not amount_extraction.get("manual_review_required", False):
        return []

    reason_code = str(amount_extraction.get("reason_code") or "")
    if reason_code == "blocked_by_injection_guard":
        return []

    evidence_quotes: list[dict[str, Any]] = list(amount_extraction.get("evidence_quotes") or [])
    primary_quote = ""
    primary_start: int | None = None
    primary_end: int | None = None

    if evidence_quotes:
        # 差额或未定尾款优先锚定最关键的触发句（如尾款另议句、异种币种句或首条总金额句）
        chosen_ev = _pick_primary_evidence_quote(amount_extraction, evidence_quotes)
        primary_quote = str(chosen_ev.get("quote") or "")
        primary_start = chosen_ev.get("start")
        primary_end = chosen_ev.get("end")

    quote_snippets = " ｜ ".join(
        f"[{ev.get('label') or ev.get('role')}] 「{ev.get('quote')}」"
        for ev in evidence_quotes[:5]
        if ev.get("quote")
    )

    if status == "mismatch":
        title = "合同声明总金额与各期付款精确汇总存在差额（分期汇总不一致，待人工复核）"
        clause_topic = "amount_sum_mismatch"
        desc_parts = [str(amount_extraction.get("summary") or "")]
        if quote_snippets:
            desc_parts.append(f"定位原文证据：{quote_snippets}")
        description = " ".join(p for p in desc_parts if p)
        suggestion = (
            "请商务与法务人员对照原始报价单核实合同总价及各期付款金额的真实交易合意；"
            "本系统仅提供确定性算术差额核验与原文定位，不自动改写合同金额条款。"
        )
    elif reason_code == "tbd_or_negotiable":
        title = "合同分期或尾款金额存在“另议/待定”未定项（分期汇总不一致风险，待人工复核）"
        clause_topic = "amount_tbd_manual_review"
        desc_parts = [str(amount_extraction.get("summary") or "")]
        if quote_snippets:
            desc_parts.append(f"定位原文证据：{quote_snippets}")
        description = " ".join(p for p in desc_parts if p)
        suggestion = (
            "请转交法务与财务人员人工复核未定款项（严禁将“另议/TBD”款项按 0 补齐放行）；"
            "须由签约双方明确具体结算金额后再行提交核验。"
        )
    elif reason_code == "mixed_currency":
        title = "合同收付款条款存在多币种混用（分期汇总不一致风险，禁止直接相加，待人工复核）"
        clause_topic = "amount_mixed_currency_review"
        desc_parts = [str(amount_extraction.get("summary") or "")]
        if quote_snippets:
            desc_parts.append(f"定位原文证据：{quote_snippets}")
        description = " ".join(p for p in desc_parts if p)
        suggestion = (
            "请转交财务与法务人员按分币种清单人工复核结算币种及汇率折算基准；"
            "不同币种金额严禁直接相加汇总，系统不擅自折算或改写合同条款。"
        )
    else:
        title = "PDF 合同金额与分期付款明细待人工复核（分期汇总不一致核验信息不足）"
        clause_topic = "amount_manual_review"
        desc_parts = [str(amount_extraction.get("summary") or "")]
        if quote_snippets:
            desc_parts.append(f"已识别片段：{quote_snippets}")
        description = " ".join(p for p in desc_parts if p)
        suggestion = (
            "当前 PDF 未能可靠提取完整的「单一币种声明总额 + 全部各期付款金额」，"
            "严禁静默自动放行，请由法务与财务人员对照原件人工复核。"
        )

    finding_type = "risky_clause" if primary_quote and primary_start is not None else "missing_clause"
    return [
        {
            "finding_id": "AMT-01",
            "finding_type": finding_type,
            "clause_topic": clause_topic,
            "title": title,
            "severity": "high",
            "rule_id": "HK-COMM-02",
            "quote": primary_quote,
            "start": primary_start,
            "end": primary_end,
            "description": description,
            "suggestion": suggestion,
            "confidence": 0.98,
        }
    ]


# ==================== 内部组装与汇总辅助函数 ====================


def _process_total_or_installment_span(
    *,
    safe_text: str,
    span: _ClauseSpan,
    role: str,
    label: str,
    pii_spans: list[tuple[int, int]],
    declared_totals_found: list[dict[str, Any]],
    summary_totals_found: list[dict[str, Any]],
    raw_installments: list[dict[str, Any]],
    conflict_flag_holder: list[bool],
) -> None:
    """从单条已分类角色子句中提取金额词元或“另议/TBD”标记并归入对应桶。"""
    # 在提取金额前遮蔽“占总额30%”区间，确保百分比不会干扰
    pct_noise_spans = [
        (span.start + m.start(), span.start + m.end())
        for m in _PCT_OF_TOTAL_NOISE_RE.finditer(span.text)
    ]
    blocked_spans = pii_spans + pct_noise_spans

    money_tokens = _extract_money_tokens_in_span(safe_text, span.start, span.end, blocked_spans)
    tbd_match = _TBD_MARKER_RE.search(span.text)

    if not money_tokens and tbd_match is not None:
        entry = {
            "role": "final" if role == "final" else ("first" if role == "first" else "installment"),
            "label": label,
            "amount_dec": None,
            "currency": None,
            "currency_inferred": False,
            "is_ambiguous_currency": False,
            "is_tbd": True,
            "raw_text": tbd_match.group(0).strip(),
            "quote": span.text,
            "start": span.start,
            "end": span.end,
        }
        if role == "total":
            declared_totals_found.append(entry)
        elif role == "summary_total":
            summary_totals_found.append(entry)
        else:
            raw_installments.append(entry)
        return

    if not money_tokens:
        return

    merged_token, err_code = _deduplicate_clause_money_tokens(money_tokens)
    if err_code == "conflicting_dual_amount" or merged_token is None:
        conflict_flag_holder[0] = True
        return

    # 若同一子句既有具体金额又写“另议/TBD”，亦视为未定金额转待人工复核
    if tbd_match is not None:
        entry = {
            "role": "final" if role == "final" else ("first" if role == "first" else "installment"),
            "label": label,
            "amount_dec": None,
            "currency": merged_token.currency,
            "currency_inferred": False,
            "is_ambiguous_currency": merged_token.is_ambiguous_currency,
            "is_tbd": True,
            "raw_text": tbd_match.group(0).strip(),
            "quote": span.text,
            "start": span.start,
            "end": span.end,
        }
    else:
        entry = {
            "role": role,
            "label": label,
            "amount_dec": merged_token.amount,
            "currency": merged_token.currency,
            "currency_inferred": False,
            "is_ambiguous_currency": merged_token.is_ambiguous_currency,
            "is_tbd": False,
            "raw_text": merged_token.raw_text,
            "quote": span.text,
            "start": span.start,
            "end": span.end,
        }

    if role == "total":
        declared_totals_found.append(entry)
    elif role == "summary_total":
        summary_totals_found.append(entry)
    else:
        raw_installments.append(entry)


def _consolidate_declared_totals(
    declared_totals: list[dict[str, Any]],
    summary_totals: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, bool]:
    """合并段首“合同总金额”与段末“合计/总计”，既防止总计被计入分期，又检测多处总额是否矛盾。"""
    candidates = list(declared_totals) if declared_totals else list(summary_totals)
    if not candidates:
        return (None, False)

    primary = dict(candidates[0])
    all_totals = list(declared_totals) + list(summary_totals)

    for other in all_totals[1:]:
        if primary["is_tbd"] or other["is_tbd"]:
            if other["is_tbd"]:
                primary = dict(other)
            continue
        p_amt: Decimal = primary["amount_dec"]
        o_amt: Decimal = other["amount_dec"]
        if abs(p_amt - o_amt) > _TWO_PLACES:
            return (primary, True)
        if primary.get("currency") and other.get("currency") and primary["currency"] != other["currency"]:
            return (primary, True)
        if not primary.get("currency") and other.get("currency"):
            primary["currency"] = other["currency"]

    return (primary, False)


def _collect_unique_evidence_quotes(
    declared_total: dict[str, Any] | None,
    installments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """收集去重后的原文定位证据切片列表（按文档出现顺序排列）。"""
    quotes: list[dict[str, Any]] = []
    seen_spans: set[tuple[int, int]] = set()

    if declared_total is not None and isinstance(declared_total.get("start"), int):
        key = (declared_total["start"], declared_total["end"])
        seen_spans.add(key)
        quotes.append(
            {
                "role": "total",
                "label": "合同声明总额",
                "quote": declared_total["quote"],
                "start": declared_total["start"],
                "end": declared_total["end"],
            }
        )

    for item in installments:
        if not isinstance(item.get("start"), int):
            continue
        key = (item["start"], item["end"])
        if key in seen_spans:
            continue
        seen_spans.add(key)
        quotes.append(
            {
                "role": item["role"],
                "label": item["label"] or f"第{item['index']}期",
                "quote": item["quote"],
                "start": item["start"],
                "end": item["end"],
            }
        )

    quotes.sort(key=lambda q: q["start"])
    return quotes


def _compute_per_currency_breakdown(
    declared_total: dict[str, Any] | None,
    installments: list[dict[str, Any]],
) -> tuple[list[str], list[dict[str, Any]]]:
    """按币种独立统计各期付款条目与 `Decimal` 小计（严禁将不同币种相加，亦不将声明总额混入分期小计）。"""
    detected_ccys: list[str] = []
    if declared_total and declared_total.get("currency") in STANDARD_CURRENCY_CODES:
        detected_ccys.append(declared_total["currency"])

    buckets_order: list[str] = []
    buckets_sum: dict[str, Decimal] = {}
    buckets_items: dict[str, list[dict[str, Any]]] = {}

    for item in installments:
        ccy = item.get("currency")
        if ccy and ccy in STANDARD_CURRENCY_CODES:
            if ccy not in detected_ccys:
                detected_ccys.append(ccy)
            if item["amount_decimal"] is not None and not item["is_tbd"]:
                if ccy not in buckets_sum:
                    buckets_order.append(ccy)
                    buckets_sum[ccy] = Decimal("0")
                    buckets_items[ccy] = []
                buckets_sum[ccy] += Decimal(item["amount_decimal"])
                buckets_items[ccy].append(
                    {
                        "index": item["index"],
                        "role": item["role"],
                        "label": item["label"],
                        "amount": item["amount"],
                        "amount_decimal": item["amount_decimal"],
                        "quote": item["quote"],
                        "start": item["start"],
                        "end": item["end"],
                    }
                )

    breakdown = [
        {
            "currency": ccy,
            "item_count": len(buckets_items[ccy]),
            "subtotal": _format_decimal_float(buckets_sum[ccy]),
            "subtotal_decimal": _format_decimal_str(buckets_sum[ccy]),
            "items": buckets_items[ccy],
        }
        for ccy in buckets_order
    ]
    return (detected_ccys, breakdown)


def _pick_primary_evidence_quote(
    amount_extraction: dict[str, Any],
    evidence_quotes: list[dict[str, Any]],
) -> dict[str, Any]:
    """为候选风险卡挑选最具代表性的可点击高亮原文锚点（如“另议”分期句或异种币种分期句）。"""
    reason_code = str(amount_extraction.get("reason_code") or "")
    installments: list[dict[str, Any]] = list(amount_extraction.get("installments") or [])
    declared_total = amount_extraction.get("declared_total")

    if reason_code == "tbd_or_negotiable":
        for inst in installments:
            if inst.get("is_tbd") and inst.get("quote"):
                return {
                    "role": inst["role"],
                    "label": inst.get("label") or "",
                    "quote": inst["quote"],
                    "start": inst["start"],
                    "end": inst["end"],
                }

    if reason_code == "mixed_currency" and installments:
        base_ccy = (declared_total or {}).get("currency") or installments[0].get("currency")
        for inst in installments:
            if inst.get("currency") and inst.get("currency") != base_ccy and inst.get("quote"):
                return {
                    "role": inst["role"],
                    "label": inst.get("label") or "",
                    "quote": inst["quote"],
                    "start": inst["start"],
                    "end": inst["end"],
                }

    return evidence_quotes[0]


def _build_manual_review_output(
    *,
    reason_code: str,
    reason_msg: str,
    declared_total: dict[str, Any] | None,
    installments: list[dict[str, Any]],
    evidence_quotes: list[dict[str, Any]],
    detected_currencies: list[str] | None = None,
    currency_breakdown: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """统一构造「待人工复核」确定性输出结构（严禁静默通过、严禁补 0、严禁跨币种相加）。"""
    ccys = detected_currencies if detected_currencies is not None else []
    breakdown = currency_breakdown if currency_breakdown is not None else []

    logger.info(
        "PDF金额与分期确定性提取转人工复核 status=manual_review_required reason=%s mcp_called=False installments=%d currencies=%s",
        reason_code,
        len(installments),
        ccys,
    )

    return {
        "triggered": True,
        "status": "manual_review_required",
        "review_status_label": "待人工复核",
        "manual_review_required": True,
        "reason_code": reason_code,
        "declared_total": declared_total,
        "installments": installments,
        "detected_currencies": ccys,
        "currency_breakdown": breakdown,
        "calculated_total": None,
        "calculated_total_decimal": None,
        "signed_difference": None,
        "signed_difference_decimal": None,
        "abs_difference": None,
        "abs_difference_decimal": None,
        "difference_direction": None,
        "mcp_called": False,
        "mcp_tool_name": None,
        "mcp_result": None,
        "evidence_quotes": evidence_quotes,
        "contract_rewrite_policy": "no_contract_rewrite",
        "scope_notice": "当前 PDF 金额与分期条款未满足全自动核算放行条件，已明确标记为待人工复核，严禁静默通过或补 0。",
        "summary": f"【待人工复核】{reason_msg}",
        "issues": [reason_msg],
    }
