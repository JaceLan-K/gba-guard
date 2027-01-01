"""香港本地可逆隐私脱敏（PII）服务模块。

支持自动识别并在本地内存中可逆替换以下 5 类敏感实体：
- HKID      : 香港身份证号码（如 A123456(3)、AB123456（A）、A1234563）
- HK_PHONE  : 香港电话/手机号（如 +852 9123 4567、(+852) 6123-4567 及带语境的 8 位号码）
- HK_BR     : 香港商业登记证号（如 12345678-000-01-24-A、38492011-000 及带语境的 8 位登记号）
- BANK_ACC  : 香港及跨境银行账号（如 808-123456-838、012-875-12345678、6222 0212 3456 7890 123）
- EMAIL     : 电子邮箱地址（兼容中英紧邻混排与纯数字前缀邮箱）

安全约束：日志仅输出实体类型统计数量与会话 ID，严禁打印任何原始敏感明文或 token_map 内容。
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hmac
import logging
import re
import secrets
import threading
from typing import Any
import uuid

logger = logging.getLogger(__name__)

ENTITY_TYPES: tuple[str, ...] = ("HKID", "HK_PHONE", "HK_BR", "BANK_ACC", "EMAIL")


class PIIGuardError(ValueError):
    """PII 脱敏或还原输入异常，供上层捕获并转为 400 错误响应。"""


@dataclass(frozen=True)
class _CandidateSpan:
    """单次扫描识别出的候选敏感实体区间。"""

    start: int
    end: int
    priority: int
    entity_type: str
    raw_value: str


# 1. 邮箱正则：使用 ASCII 边界零宽断言替代 \b，避免中文紧邻邮箱时漏判
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"(?P<val>"
    r"[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?"
    r"@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,18}"
    r")"
    r"(?![A-Za-z0-9_-])"
)

# 2. 香港商业登记证号（BR）正则
# 2a. 完整 16 位商业登记证号：8位主体-3位分行-2位月-2位年-1位校验码
_HK_BR_FULL_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<val>\d{8}-\d{3}-\d{2}-\d{2}-[0-9A-Za-z])"
    r"(?![A-Za-z0-9-])"
)
# 2b. 11 位主体+分行代码格式（如 38492011-000 / 38492011-001）
_HK_BR_BRANCH_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<val>\d{8}-0\d{2})"
    r"(?![A-Za-z0-9-])"
)
# 2c. 带繁/简/英商业登记语境的 8 位或带连字符登记证号
_HK_BR_CTX_RE = re.compile(
    r"(?:商业登记证(?:号码|号)?|商業登記證(?:號碼|號)?|商业登记(?:号码|号)|商業登記(?:號碼|號)|"
    r"BR\s*(?:No\.?|Number|#)|BRN|Business\s+Registration(?:\s+(?:No\.?|Number|Cert\.?))?)"
    r"\s*[:：#\-]?\s*"
    r"(?P<val>\d{8}(?:-\d{3}(?:-\d{2}-\d{2}-[0-9A-Za-z])?)?)"
    r"(?![A-Za-z0-9-])",
    re.IGNORECASE,
)

# 3. 香港身份证号码（HKID）正则
# 3a. 带半角/全角括号校验位（兼容测试用虚拟校验位与大小写字母）
_HKID_PAREN_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<val>[A-Za-z]{1,2}\s?\d{6}\s*[\(（][0-9Aa][\)）])"
    r"(?![A-Za-z0-9])"
)
# 3b. 带繁/简/英身份证语境的无括号格式
_HKID_CTX_RE = re.compile(
    r"(?:香港(?:永久性)?居民身份证|香港(?:永久性)?居民身份證|"
    r"身份证(?:号码|号)?|身份證(?:號碼|號)?|證件號碼|证件号码|"
    r"HKID(?:\s*(?:No\.?|Number|Card))?|Hong\s+Kong\s+ID(?:\s+Card)?)"
    r"\s*[:：#\-]?\s*"
    r"(?P<val>[A-Za-z]{1,2}\d{6}[0-9Aa])"
    r"(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
# 3c. 无括号无语境的独立大写 HKID（需额外通过 Mod-11 校验和验证，防止误伤单号）
_HKID_BARE_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<val>[A-Z]{1,2}\d{6}[0-9A])"
    r"(?![A-Za-z0-9-])"
)
_EXCLUDED_DOC_PREFIXES: frozenset[str] = frozenset(
    {"PO", "SO", "DO", "NO", "ID", "SN", "OR", "PR", "IV", "TX"}
)

# 4. 香港电话/手机号（HK_PHONE）正则
# 4a. 带 +852 / 00852 / (+852) / (852) / 852 区号前缀
_HK_PHONE_INTL_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?P<val>"
    r"(?:\+852|00852|[\(（]\+?852[\)）]|(?<![+-])852(?=[\s-]))"
    r"[\s-]*"
    r"[2-9]\d{3}[\s-]?\d{4}"
    r")"
    r"(?!(?:\d|-\d|@))"
)
# 4b. 带电话/手机语境的本地 8 位香港号码
_HK_PHONE_CTX_RE = re.compile(
    r"(?:(?:联络|聯絡|联系|聯繫)?(?:电话|電話|手机|手機)(?:号码|號碼)?|"
    r"Tel(?:ephone)?|Phone(?:\s*No\.?)?|Mobile(?:\s*No\.?)?|WhatsApp|Fax|传真|傳真)"
    r"\s*[:：#\-]?\s*"
    r"(?P<val>[2-9]\d{3}[\s-]?\d{4})"
    r"(?!(?:\d|-\d|@))",
    re.IGNORECASE,
)

# 5. 香港及跨境银行账号（BANK_ACC）正则
# 5a. 带银行账户/户口语境的 9~22 位账号
_BANK_CTX_RE = re.compile(
    r"(?:(?:银行|銀行|收款|付款|开户|開戶|公司|结算|結算)?(?:账号|賬號|账户|賬戶|户口|戶口|卡号|卡號)(?:号码|號碼)?|"
    r"(?:Bank\s+)?Account(?:\s*(?:No\.?|Number|#))?|A/C(?:\s*No\.?)?|Acct(?:\s*No\.?)?)"
    r"\s*[:：#]?\s*"
    r"(?P<val>\d{3,6}(?:[\s-]\d{1,9}){1,4}|\d{9,22})"
    r"(?!(?:\d|-\d|@))",
    re.IGNORECASE,
)
# 5b. 香港常见分段银行账号（汇丰/恒生 3-6-3、含行号 3-3-6-3、中银 3-3-8 / 3-3-1-6-1、银联 4-4-4-4 等）
_BANK_FORMATTED_RE = re.compile(
    r"(?<![A-Za-z0-9-])"
    r"(?P<val>"
    r"\d{3}-\d{3}-\d{6}-\d{3}"
    r"|\d{3}-\d{6}-\d{3}"
    r"|\d{3}-\d{3}-\d-\d{6}-\d"
    r"|\d{3}-\d-\d{6}-\d"
    r"|\d{3}-\d{3}-\d{7,9}"
    r"|\d{4}(?:-\d{4}){3}(?:-\d{1,3})?"
    r"|\d{4}(?: \d{4}){3}(?: \d{1,3})?"
    r")"
    r"(?![A-Za-z0-9@-])"
)
# 5c. 连续 12~19 位纯数字银行账号（排除金额、订单号与时间戳）
_BANK_PLAIN_RE = re.compile(
    r"(?<![A-Za-z0-9.,$¥￥-])"
    r"(?P<val>\d{12,19})"
    r"(?![A-Za-z0-9.,%@/-])"
)

# 非敏感业务编号前缀语境（用于避免把纯数字订单号、合同编号、流水号误判为银行账号或登记号）
_NON_PII_ID_CONTEXT_RE = re.compile(
    r"(?:订单|訂單|单号|單號|编号|編號|合同|协议|協議|发票|發票|流水|参考|參考|运单|運單|快递|快遞|序号|序號|"
    r"Order|Invoice|Contract|Agreement|Ref(?:erence)?|Serial|Seq|Tracking|Transaction|TXN)"
    r"(?:\s*(?:No\.?|Number|ID|Code|号|號|编号|編號))?"
    r"\s*[:：#\-]?\s*$",
    re.IGNORECASE,
)

# 还原占位符正则：单次扫描还原，杜绝二次替换冲突
_PLACEHOLDER_RE = re.compile(r"\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\]")


def _looks_like_yyyymmdd(eight_digits: str) -> bool:
    """判断 8 位数字是否形如 19xx/20xx 年的公历日期（YYYYMMDD），用于降低误伤率。"""
    if len(eight_digits) != 8 or not eight_digits.isdigit():
        return False
    year = int(eight_digits[:4])
    month = int(eight_digits[4:6])
    day = int(eight_digits[6:8])
    return 1970 <= year <= 2099 and 1 <= month <= 12 and 1 <= day <= 31


def _has_non_pii_id_context(text: str, match_start: int, window: int = 24) -> bool:
    """检查候选数字前方紧邻文本是否为订单号、合同编号等非隐私标识语境。"""
    prefix = text[max(0, match_start - window) : match_start]
    return bool(_NON_PII_ID_CONTEXT_RE.search(prefix))


def _is_valid_hkid_checksum(raw_hkid: str) -> bool:
    """校验无括号香港身份证号码是否符合官方 Mod-11 校验规则。"""
    cleaned = raw_hkid.strip().upper()
    m = re.fullmatch(r"([A-Z]{1,2})(\d{6})([0-9A])", cleaned)
    if not m:
        return False
    letters, digits, check_char = m.groups()
    if len(letters) == 1:
        total = 36 * 9 + (ord(letters[0]) - 55) * 8
    else:
        total = (ord(letters[0]) - 55) * 9 + (ord(letters[1]) - 55) * 8

    for idx, ch in enumerate(digits):
        total += int(ch) * (7 - idx)

    check_val = 10 if check_char == "A" else int(check_char)
    total += check_val
    return total % 11 == 0


class HongKongPIIGuard:
    """香港本地可逆隐私脱敏器：支持单文档一致性占位替换与无损内存还原。"""

    def redact(self, text: str) -> tuple[str, dict[str, str], dict[str, int]]:
        """对输入文本执行可逆 PII 脱敏，返回 `(redacted_text, token_map, summary)`。

        - `redacted_text`: 替换后的脱敏文本（如 `[HKID_1]`）
        - `token_map`: 占位符到原始明文的内存映射字典（如 `{"[HKID_1]": "A123456(3)"}`）
        - `summary`: 各敏感实体类型的命中脱敏次数统计
        """
        if text is None or not isinstance(text, str) or not text.strip():
            logger.warning("PII 脱敏被拒绝：输入文本为空")
            raise PIIGuardError("待脱敏文本不能为空")

        candidates = self._collect_candidates(text)
        accepted_spans = self._resolve_overlaps(candidates)

        token_map: dict[str, str] = {}
        value_to_token: dict[tuple[str, str], str] = {}
        type_token_seq: dict[str, int] = {etype: 0 for etype in ENTITY_TYPES}
        summary: dict[str, int] = {etype: 0 for etype in ENTITY_TYPES}

        if not accepted_spans:
            logger.info("PII 脱敏完成：未检测到敏感实体 char_count=%d", len(text))
            return text, token_map, summary

        # 按原文顺序拼接脱敏结果，确保同一明文在同一文档内复用相同占位符
        output_parts: list[str] = []
        cursor = 0
        for span in accepted_spans:
            output_parts.append(text[cursor : span.start])
            cache_key = (span.entity_type, span.raw_value)
            placeholder = value_to_token.get(cache_key)
            if placeholder is None:
                type_token_seq[span.entity_type] += 1
                placeholder = f"[{span.entity_type}_{type_token_seq[span.entity_type]}]"
                value_to_token[cache_key] = placeholder
                token_map[placeholder] = span.raw_value

            output_parts.append(placeholder)
            summary[span.entity_type] += 1
            cursor = span.end

        output_parts.append(text[cursor:])
        redacted_text = "".join(output_parts)

        # 日志仅记录统计数字，严禁输出原文或 token_map
        logger.info(
            "PII 脱敏完成 char_count=%d unique_entities=%d summary=%s",
            len(text),
            len(token_map),
            summary,
        )
        return redacted_text, token_map, summary

    def restore(self, text: str, token_map: dict[str, str]) -> str:
        """根据内存中的 `token_map` 将脱敏文本中的占位符无损还原为原始文本。"""
        if text is None or not isinstance(text, str):
            raise PIIGuardError("待还原文本必须为字符串")
        if not text or not token_map:
            return text

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            return token_map.get(token, token)

        restored = _PLACEHOLDER_RE.sub(_replace, text)
        logger.info("PII 内存还原完成 token_count=%d", len(token_map))
        return restored

    def _collect_candidates(self, text: str) -> list[_CandidateSpan]:
        """在原文上集中扫描 5 类敏感实体的候选区间。"""
        spans: list[_CandidateSpan] = []

        # 1. EMAIL（优先级最高，防止数字前缀邮箱被电话或银行账号截断）
        for m in _EMAIL_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 1, "EMAIL", m.group("val"))
            )

        # 2. HK_BR（香港商业登记证号）
        for m in _HK_BR_FULL_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 2, "HK_BR", m.group("val"))
            )
        for m in _HK_BR_CTX_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 2, "HK_BR", m.group("val"))
            )
        for m in _HK_BR_BRANCH_RE.finditer(text):
            val = m.group("val")
            if _looks_like_yyyymmdd(val[:8]) or _has_non_pii_id_context(text, m.start("val")):
                continue
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 2, "HK_BR", val)
            )

        # 3. HKID（香港身份证号）
        for m in _HKID_PAREN_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 3, "HKID", m.group("val"))
            )
        for m in _HKID_CTX_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 3, "HKID", m.group("val"))
            )
        for m in _HKID_BARE_RE.finditer(text):
            val = m.group("val")
            letters = re.match(r"[A-Z]{1,2}", val)
            if letters and letters.group(0) in _EXCLUDED_DOC_PREFIXES:
                continue
            if _has_non_pii_id_context(text, m.start("val")):
                continue
            if not _is_valid_hkid_checksum(val):
                continue
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 3, "HKID", val)
            )

        # 4. HK_PHONE（+852 及带语境的香港电话/手机号）
        for m in _HK_PHONE_INTL_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 4, "HK_PHONE", m.group("val"))
            )
        for m in _HK_PHONE_CTX_RE.finditer(text):
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 4, "HK_PHONE", m.group("val"))
            )

        # 5. BANK_ACC（香港及跨境银行账号）
        for m in _BANK_CTX_RE.finditer(text):
            val = m.group("val")
            digit_count = sum(ch.isdigit() for ch in val)
            if 9 <= digit_count <= 22:
                spans.append(
                    _CandidateSpan(m.start("val"), m.end("val"), 5, "BANK_ACC", val)
                )
        for m in _BANK_FORMATTED_RE.finditer(text):
            if _has_non_pii_id_context(text, m.start("val")):
                continue
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 5, "BANK_ACC", m.group("val"))
            )
        for m in _BANK_PLAIN_RE.finditer(text):
            val = m.group("val")
            if _has_non_pii_id_context(text, m.start("val")):
                continue
            # 排除形如 202612240001 或 20261224115030 的日期型单号与时间戳
            if len(val) <= 16 and _looks_like_yyyymmdd(val[:8]):
                continue
            spans.append(
                _CandidateSpan(m.start("val"), m.end("val"), 5, "BANK_ACC", val)
            )

        return spans

    @staticmethod
    def _resolve_overlaps(candidates: list[_CandidateSpan]) -> list[_CandidateSpan]:
        """消解重叠候选区间：优先保留匹配更长、优先级更高、起始更靠前的实体，并按文档位置排序。"""
        if not candidates:
            return []

        ranked = sorted(
            candidates,
            key=lambda s: (-(s.end - s.start), s.priority, s.start),
        )
        accepted: list[_CandidateSpan] = []
        for cand in ranked:
            if any(cand.start < acc.end and cand.end > acc.start for acc in accepted):
                continue
            accepted.append(cand)

        accepted.sort(key=lambda s: s.start)
        return accepted


class InMemoryPIIVault:
    """线程安全的纯内存脱敏映射表仓库（LRU 淘汰，绝不落盘），供后续流程按 session_id 还原原文。

    符合香港私隐专员公署（PCPD）2026 年 8 月《代理式人工智能指引》第 5.2 节关于
    会话短期记忆与脱敏映射表即时安全销毁的合规要求。
    """

    def __init__(self, max_sessions: int = 256) -> None:
        self._max_sessions = max(1, max_sessions)
        self._max_token_records = max(self._max_sessions * 4, 1024)
        self._store: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._tokens: OrderedDict[str, str] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _validate_session_id(session_id: str) -> str:
        """校验 `session_id` 非空且为合法字符串；为空或类型非法时抛出 `PIIGuardError`（`ValueError` 子类）。"""
        if session_id is None or not isinstance(session_id, str) or not session_id.strip():
            logger.warning("PII 内存仓库操作被拒绝：session_id 为空或类型非法")
            raise PIIGuardError("session_id 不能为空")
        return session_id.strip()

    def save_with_token(self, token_map: dict[str, str]) -> tuple[str, str]:
        """将单次请求的 `token_map` 存入内存，生成随机 `vault_token` 绑定到 `session_id`（仅存内存，不落盘），返回 `(session_id, vault_token)`。"""
        session_id = uuid.uuid4().hex
        vault_token = secrets.token_urlsafe(32)
        with self._lock:
            self._store[session_id] = dict(token_map)
            self._store.move_to_end(session_id)
            self._tokens[session_id] = vault_token
            self._tokens.move_to_end(session_id)
            while len(self._store) > self._max_sessions:
                evicted_id, evicted_map = self._store.popitem(last=False)
                evicted_map.clear()
                logger.debug("PII 内存会话已触发容量淘汰 session_id=%s", evicted_id)
            while len(self._tokens) > self._max_token_records:
                self._tokens.popitem(last=False)

        logger.info(
            "PII 映射表已存入内存 session_id=%s unique_entities=%d",
            session_id,
            len(token_map),
        )
        return session_id, vault_token

    def save(self, token_map: dict[str, str]) -> str:
        """将单次请求的 `token_map` 存入内存并返回 `session_id`（内部同步生成并绑定内存态 `vault_token`）。"""
        session_id, _ = self.save_with_token(token_map)
        return session_id

    def verify_vault_token(self, session_id: str, candidate_token: str | None) -> bool:
        """使用 `hmac.compare_digest` 常量时间校验 `X-Vault-Token` 是否与该 `session_id` 匹配。"""
        if not isinstance(session_id, str) or not session_id.strip():
            return False
        if candidate_token is None or not isinstance(candidate_token, str) or not candidate_token:
            return False

        clean_id = session_id.strip()
        with self._lock:
            expected = self._tokens.get(clean_id)
            if expected is not None:
                self._tokens.move_to_end(clean_id)

        if expected is None:
            hmac.compare_digest(candidate_token.encode("utf-8"), b"\x00" * 43)
            return False
        return hmac.compare_digest(
            candidate_token.encode("utf-8"),
            expected.encode("utf-8"),
        )

    def get(self, session_id: str) -> dict[str, str] | None:
        """按 `session_id` 线程安全地读取映射表快照；若会话不存在或已销毁则返回 `None`。"""
        clean_id = self._validate_session_id(session_id)
        with self._lock:
            token_map = self._store.get(clean_id)
            if token_map is None:
                return None
            self._store.move_to_end(clean_id)
            return dict(token_map)

    def has_session(self, session_id: str) -> bool:
        """查询指定 `session_id` 当前是否仍驻留在内存中（不打印且不暴露任何敏感明文）。"""
        clean_id = self._validate_session_id(session_id)
        with self._lock:
            return clean_id in self._store

    def session_count(self) -> int:
        """返回当前内存中活跃的脱敏会话总数，供前端状态栏与合规审计展示。"""
        with self._lock:
            return len(self._store)

    def delete(self, session_id: str) -> dict[str, Any]:
        """线程安全地从内存中一键彻底销毁指定 `session_id` 的脱敏映射表（幂等安全）。

        返回结构：`{"session_id": str, "deleted": bool, "purged_token_count": int}`。
        安全约束：日志仅记录 `session_id` 与清除的 token 数量，绝不输出任何原始敏感明文。
        """
        clean_id = self._validate_session_id(session_id)
        with self._lock:
            token_map = self._store.pop(clean_id, None)
            if token_map is None:
                logger.info(
                    "PII 内存会话销毁请求（会话不存在或已销毁） session_id=%s deleted=False purged_token_count=0",
                    clean_id,
                )
                return {
                    "session_id": clean_id,
                    "deleted": False,
                    "purged_token_count": 0,
                }

            purged_count = len(token_map)
            token_map.clear()
            remaining = len(self._store)

        logger.info(
            "PII 内存会话已一键销毁 session_id=%s deleted=True purged_token_count=%d active_sessions=%d",
            clean_id,
            purged_count,
            remaining,
        )
        return {
            "session_id": clean_id,
            "deleted": True,
            "purged_token_count": purged_count,
        }

    def restore(
        self,
        session_id: str,
        redacted_text: str,
        guard: HongKongPIIGuard | None = None,
    ) -> str:
        """按 `session_id` 从内存中取出映射表并还原文本。"""
        clean_id = self._validate_session_id(session_id)
        with self._lock:
            token_map = self._store.get(clean_id)
            if token_map is None:
                raise PIIGuardError(f"未找到或已过期的脱敏会话: {clean_id}")
            self._store.move_to_end(clean_id)
            snapshot = dict(token_map)

        active_guard = guard or HongKongPIIGuard()
        return active_guard.restore(redacted_text, snapshot)
