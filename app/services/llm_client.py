"""脱敏文本合规分析客户端模块（ComplianceLLMClient：OpenAI 兼容接口 + 指数退避重试 + 离线规则降级）。

核心能力：
1. 标准库零新增依赖：使用 `urllib.request` 调用兼容 OpenAI Chat Completions 的外部大模型（支持 DeepSeek / OpenAI）。
2. 自动重试与无缝降级：支持超时控制与最多 2 次指数退避重试；当未配置 API Key 或网络/接口异常时，
   自动切换至内置的确定性规则降级分析（Rule-Based Fallback），结合 `HKComplianceRAG` 输出带原文 `quote`、
   精确 `start/end`、法规 `rule_id` 与 `citation` 的候选风险列表，确保审查流程绝不中断。
3. 严格安全日志：仅记录运行模式（`llm` 或 `fallback`）、耗时毫秒数、重试次数与候选风险数量，
   严禁在日志中打印任何合同正文或 API Key。
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import os
import re
import socket
import time
from typing import Any, Callable, Literal
import urllib.error
import urllib.request

from app.services.rag import HKComplianceRAG
from app.services.verifier import VerifierError

logger = logging.getLogger(__name__)

AnalysisMode = Literal["llm", "fallback"]
SeverityLevel = Literal["high", "medium", "low"]
FindingType = Literal["risky_clause", "missing_clause", "ambiguous_term"]

DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_SCNET_BASE_URL = "https://api.scnet.ai/api/llm/v1"
DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_SCNET_MODEL = "DeepSeek-V4.1-Flash-1017"
DEFAULT_USER_AGENT = "GBA-Guard/0.1.0"
_CLOSED_THINK_BLOCK_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_FENCED_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)

# 面向真实 DeepSeek / OpenAI 推理的严格系统提示词（零误报 + 逐字 quote 锚定 + 同法规单卡合并）
_COMPLIANCE_SYSTEM_PROMPT = (
    "你是粤港澳大湾区与香港商业合同合规审查专家。输入文档已完成本地可逆 PII 脱敏（如 [HKID_1]、[BANK_ACC_1]）。\n"
    "请严格依据提供的参考香港法规与 <contract_data> 原文，输出严格合法的 JSON 对象：{\"findings\": [...]}。\n\n"
    "【铁律 1：合规合同零误报准则（Zero False-Positive）】\n"
    "- 参考法规仅作比对标尺，绝不代表合同必然违规！若合同无真实实质违法或重大缺漏，必须直接返回空列表 {\"findings\": []}（或 {\"risks\": []}），严禁凑数硬报 high 或 medium 风险。\n"
    "- 若合同未涉及跨境个人资料传输、未涉及直接促销（Direct Marketing）、无超标违约金（<=20% 且有上限），且已具备合理的数据保留期与销毁约定、保密条款、明确 ISO 结算币种（如 HKD/CNY/CNH/USD），必须零误报放行。\n"
    "- 严格区分合同类型：纯商事/采购/软件服务合同严禁强套雇佣法例（HK-EO-468、HK-MPF-EMPF）；原文无直接促销表述严禁报 PDPO-DPP3；原文不涉及 AI 代理系统严禁强套 PCPD-AGENT-*；原文明确使用 HKD/CNY/USD 且无模糊裸“元/$”时严禁泛报 HK-COMM-02 币种模糊。\n\n"
    "【铁律 2：quote 字段必须 100% 逐字原样摘抄】\n"
    "- 每条风险必须包含字段：finding_type (risky_clause|missing_clause|ambiguous_term)、title、severity (high|medium|low)、rule_id、citation、quote、description、suggestion。\n"
    "- quote 必须从 <contract_data> 原文中逐字原样复制（保留原繁简字形、标点、空格与 [HKID_1] 占位符），严禁自行翻译、改写、总结、拼接省略号（...）或改动任何字词！仅当确属全文缺失某必备条款（missing_clause）且原文无触发句时，quote 才填 \"\"。\n"
    "- 严禁将原文中已经写明的条款（如已有的保密条款、保留期限、强积金或仲裁条款）谎报为缺失项。\n\n"
    "【铁律 3：同一法规禁止拆成多张重复卡片】\n"
    "- 同一 rule_id（同一条香港法规）在同一份合同中至多输出 1 张汇总风险卡片（除非确属完全不同性质且互不重叠的独立违规条款），严禁把同一条款或同一法条拆成多张重复或近义卡片。"
)

# 分句边界正则：用于从命中关键词位置向两侧提取完整可读的原文 quote 切片并保持精确偏移量
_SENTENCE_BOUNDARY_CHARS = frozenset("。；！？!?\n\r")
_CLAUSE_NEGATION_RE = re.compile(
    r"(?:不得|不可|严禁|嚴禁|禁止|切勿|\b(?:shall\s+not|must\s+not|may\s+not|prohibited\s+from)\b)",
    re.IGNORECASE,
)

# ==================== 离线规则降级（Rule-Based Fallback）正则库 ====================

# 1. 跨境数据传输触发特征与合规同意豁免词
_CROSS_BORDER_TRIGGER_RE = re.compile(
    r"(?:"
    r"跨境(?:传输|傳輸|转移|轉移|流动|流動|同步|提供|共享|备份|備份)"
    r"|数据出境|數據出境"
    r"|(?:个人资料|個人資料|个人信息|個人信息|客户资料|客戶資料|员工资料|員工資料|用户数据|用戶數據|开户资料|開戶資料)"
    r"[^。；\n]{0,30}(?:传输|傳輸|同步|发送|發送|备份|備份|共享|移交|转移|轉移|托管|託管)"
    r"(?:至|到|予|给|給)[^。；\n]{0,20}(?:深圳|广州|廣州|内地|內地|境内|境內|大陆|大陸|境外|跨境|总部服务器|總部伺服器)"
    r"|\bcross[-\s]border\s+(?:data\s+|personal\s+data\s+)?(?:transfer|sharing|sync|transmission)\b"
    r")",
    re.IGNORECASE,
)
_CROSS_BORDER_NO_CONSENT_RE = re.compile(
    r"(?:无需|無需|毋须|毋須|免于|免於|不必)[^。；\n]{0,15}(?:同意|告知|授权|授權)"
    r"|默示同意|不另行告知|\bwithout\s+(?:prior\s+|explicit\s+)?consent\b",
    re.IGNORECASE,
)
_CROSS_BORDER_VALID_CONSENT_RE = re.compile(
    r"(?:单独同意|單獨同意|订明同意|訂明同意|明确同意|明確同意|书面同意|書面同意|"
    r"事先告知并取得[^。；\n]{0,10}同意|标准合同|標準合同|"
    r"\bprescribed\s+consent\b|\bexplicit\s+consent\b|\bstandard\s+contract\b)",
    re.IGNORECASE,
)

# 2. 无限期保留个人资料风险（违反 PDPO DPP2 及第 26 条）
_INDEFINITE_RETENTION_RE = re.compile(
    r"(?:"
    r"(?:无限期|無限期|永久|长期无期限|長期無期限|永久性)(?:保留|保存|存储|存儲|持有|留存|归档|歸檔)"
    r"[^。；\n]{0,25}(?:个人资料|個人資料|个人信息|個人信息|客户资料|客戶資料|数据|數據|档案|檔案|记录|記錄)?"
    r"|(?:个人资料|個人資料|个人信息|個人信息|客户资料|客戶資料|用户数据|用戶數據)"
    r"[^。；\n]{0,25}(?:无限期|無限期|永久)(?:保留|保存|存储|存儲|持有)"
    r"|(?:合同终止后|協議終止後|期满后|期滿後|目的达成后|目的達成後)[^。；\n]{0,20}"
    r"(?:不予删除|不予刪除|不予销毁|不予銷毀|继续永久保存|繼續永久保存)"
    r"|\b(?:retain|store|keep)\b[^.\n]{0,35}\b(?:indefinitely|permanently|in\s+perpetuity|forever)\b"
    r")",
    re.IGNORECASE,
)

# 3. 违约金无上限 / 过高日罚息 / 无限连带赔偿风险
_UNCAPPED_PENALTY_EXPLICIT_RE = re.compile(
    r"(?:"
    r"违约金[^。；\n]{0,25}(?:不设上限|不設上限|无上限|無上限|上不封顶|上不封頂)"
    r"|違約金[^。；\n]{0,25}(?:不設上限|無上限|上不封頂)"
    r"|(?:承担|承擔|赔偿|賠償)[^。；\n]{0,20}(?:无限|無限|无上限|無上限)(?:连带|連帶)?(?:赔偿责任|賠償責任|违约责任|違約責任|损失|損失)"
    r"|(?:每逾期一日|每日)[^。；\n]{0,20}(?:[1-9]\d*(?:\.\d+)?\s*%|百分之[一二三四五六七八九十]+)"
    r"|\bunlimited\s+(?:liability|indemnity|liquidated\s+damages)\b"
    r")",
    re.IGNORECASE,
)
_GENERAL_PENALTY_CLAUSE_RE = re.compile(
    r"(?:支付|承担|承擔|偿付|償付|计收|計收)[^。；\n]{0,20}(?:违约金|違約金)"
    r"|(?:违约金|違約金)[^。；\n]{0,20}(?:按|为|為|每日|每逾期)"
    r"|\bpay\s+liquidated\s+damages\b",
    re.IGNORECASE,
)
_PENALTY_CAP_PRESENT_RE = re.compile(
    r"(?:上限|封顶|封頂|最高不超过|最高不超過|累计不超过|累計不超過|不超过合同总|不超過合同總|总额为限|總額為限|"
    r"\bcapped\s+at\b|\bshall\s+not\s+exceed\b|\bmaximum\s+aggregate\s+liability\b)",
    re.IGNORECASE,
)

# 4. 香港《雇佣条例》2026「468」连续性合约新规风险
_EO_468_EVASION_RE = re.compile(
    r"(?:"
    r"拆散工时|拆散工時|规避连续性合约|規避連續性合約"
    r"|不构成连续性合约|不構成連續性合約"
    r"|(?:不享有|无权享有|無權享有|放弃|放棄)[^。；\n]{0,15}(?:法定假日|有薪年假|疾病津贴|疾病津貼|遣散费|遣散費)"
    r"|(?:沿用|按照|适用|適用)\s*418\s*(?:规则|規則|门槛|門檻|标准|標準)?"
    r"|(?:每周|每星期)工作(?:不足|少于|少於)\s*18\s*(?:小时|小時)[^。；\n]{0,20}(?:不享|无权|無權|不构成|不構成)"
    r")",
    re.IGNORECASE,
)
_EMPLOYMENT_HOURS_CONTEXT_RE = re.compile(
    r"(?:兼职雇员|兼職僱員|兼职员工|兼職員工|临时雇员|臨時僱員|"
    r"(?:每周|每星期|四星期|4\s*周)[^。；\n]{0,15}(?:工作|工时|工時|排班)"
    r"|\bpart[-\s]time\s+employee\b|\bworking\s+hours\s+per\s+week\b)",
    re.IGNORECASE,
)
_EO_468_PROTECTION_PRESENT_RE = re.compile(
    r"(?:468|(?:4|四)\s*(?:周|星期)[^。；\n]{0,15}68\s*(?:小时|小時)|连续性合约|連續性合約|\bcontinuous\s+contract\b)",
    re.IGNORECASE,
)

# 5. 香港强积金（MPF / 积金易 eMPF）保障缺失或违规免除风险
_MPF_VIOLATION_EXPLICIT_RE = re.compile(
    r"(?:"
    r"(?:放弃|放棄|自愿放弃|自願放棄|免除|不予缴纳|不予繳納|无需安排|無需安排|不参加|不參加|自行承担)"
    r"[^。；\n]{0,18}(?:强积金|強積金|强制性公积金|強制性公積金|\bMPF\b|\beMPF\b|积金易|積金易)"
    r"|(?:满三个月|滿三個月|满半年|滿半年|试用期满后|試用期滿後|转正后|轉正後)"
    r"(?:才|方才|始)?(?:办理|辦理|登记|登記|参加|參加|缴纳|繳納)(?:强积金|強積金|\bMPF\b)"
    r")",
    re.IGNORECASE,
)
_EMPLOYMENT_CONTRACT_CONTEXT_RE = re.compile(
    r"(?:雇佣合约|僱傭合約|雇佣协议|僱傭協議|劳动合同|勞動合同|聘用协议|聘用協議|聘用合约|聘用合約|"
    r"(?:甲方|雇主|僱主|公司)正式聘用(?:乙方|雇员|僱員)|基本月薪|每月薪金|\bemployment\s+(?:contract|agreement)\b)",
    re.IGNORECASE,
)
_MPF_MENTION_PRESENT_RE = re.compile(
    r"(?:强积金|強積金|强制性公积金|強制性公積金|\bMPF\b|\beMPF\b|积金易|積金易)",
    re.IGNORECASE,
)

# 6. 模糊结算币种标识（仅写“元”或“$”而未注明 HKD / CNY / RMB / USD）
_BARE_DOLLAR_RE = re.compile(r"(?<![A-Za-z])(?:\$|＄)\s*\d[\d,]*(?:\.\d+)?")
_BARE_YUAN_RE = re.compile(
    r"(?:\d[\d,]*(?:\.\d+)?|[零一二三四五六七八九十百千万亿壹贰叁肆伍陆柒捌玖拾佰仟萬億]{2,})"
    r"\s*(?:万|萬|亿|億)?\s*元(?:整|正)?"
)
_EXPLICIT_CURRENCY_NEARBY_RE = re.compile(
    r"(?:港币|港幣|港元|人民币|人民幣|离岸人民币|離岸人民幣|美元|美金|欧元|歐元|澳元|英镑|英鎊|"
    r"HKD|HK\$|CNY|CNH|RMB|USD|US\$|EUR|GBP|MOP)",
    re.IGNORECASE,
)

# 7. 未获订明同意直接促销 / 强制收集身份证副本（PDPO DPP1 / DPP3）
_DIRECT_MARKETING_RE = re.compile(
    r"(?:直接促销|直接促銷|商业推销|商業推銷|营销推广|營銷推廣|\bdirect\s+marketing\b|"
    r"向关联公司共享[^。；\n]{0,15}推销)",
    re.IGNORECASE,
)
_FORCED_HKID_COPY_RE = re.compile(
    r"(?:强制提交|強制提交|必须留存|必須留存|无条件提供|無條件提供)[^。；\n]{0,15}"
    r"(?:身份证副本|身份證副本|身份证复印件|身份證複印件|\bHKID\s+copy\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _FallbackRuleHit:
    """内部降级规则单次命中结构。"""

    finding_type: FindingType
    clause_topic: str
    title: str
    severity: SeverityLevel
    rule_id: str
    quote: str
    start: int
    end: int
    description: str
    suggestion: str


def _extract_sentence_quote(text: str, match_start: int, match_end: int, max_window: int = 90) -> tuple[str, int, int]:
    """围绕正则命中区间提取可读句子级 quote，并严格保证 `text[start:end] == quote`。"""
    left_limit = max(0, match_start - max_window)
    right_limit = min(len(text), match_end + max_window)

    start = match_start
    while start > left_limit and text[start - 1] not in _SENTENCE_BOUNDARY_CHARS:
        start -= 1

    end = match_end
    while end < right_limit and text[end] not in _SENTENCE_BOUNDARY_CHARS:
        end += 1
    if end < len(text) and text[end] in "。！？!?":
        end += 1

    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1

    if start >= end:
        start, end = match_start, match_end

    return text[start:end], start, end


def _has_same_clause_negation(text: str, match_start: int, window: int = 20) -> bool:
    """检查匹配点前方同一分句内是否包含“不得/严禁/shall not”等禁止性表述。"""
    prefix = text[max(0, match_start - window) : match_start]
    parts = re.split(r"[。；！？.!?\n，,]", prefix)
    return bool(_CLAUSE_NEGATION_RE.search(parts[-1] if parts else prefix))


class LLMClientError(VerifierError):
    """合规分析客户端调用或输入异常（继承自 VerifierError 与 ValueError）。"""


class ComplianceLLMClient:
    """香港合规分析客户端：支持 OpenAI 兼容大模型调用、最多 2 次指数退避重试及离线规则无缝降级。"""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        stream: bool | None = None,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.2,
        rag: HKComplianceRAG | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise LLMClientError("timeout_seconds 必须大于 0")
        if max_retries < 0 or max_retries > 5:
            raise LLMClientError("max_retries 必须在 0 到 5 之间")
        if backoff_base_seconds < 0:
            raise LLMClientError("backoff_base_seconds 不能为负数")

        deepseek_env_key = (os.getenv("DEEPSEEK_API_KEY") or "").strip()
        openai_env_key = (os.getenv("OPENAI_API_KEY") or "").strip()
        llm_env_key = (os.getenv("LLM_API_KEY") or "").strip()
        scnet_env_key = (os.getenv("SCNET_API_KEY") or "").strip()

        if api_key is None:
            self._api_key = deepseek_env_key or openai_env_key or llm_env_key or scnet_env_key
        else:
            self._api_key = api_key.strip()

        using_openai_only = bool(not deepseek_env_key and openai_env_key and api_key is None)
        using_scnet_only = bool(
            not deepseek_env_key
            and not openai_env_key
            and not llm_env_key
            and scnet_env_key
            and api_key is None
        )

        env_base_url = (os.getenv("LLM_BASE_URL") or "").strip()
        scnet_base_url = (os.getenv("SCNET_BASE_URL") or "").strip()
        if base_url is not None and base_url.strip():
            self._base_url = base_url.strip()
        elif using_scnet_only:
            if env_base_url and env_base_url != DEFAULT_DEEPSEEK_BASE_URL:
                self._base_url = env_base_url
            else:
                self._base_url = scnet_base_url or DEFAULT_SCNET_BASE_URL
        elif env_base_url:
            self._base_url = env_base_url
        else:
            self._base_url = DEFAULT_OPENAI_BASE_URL if using_openai_only else DEFAULT_DEEPSEEK_BASE_URL

        is_scnet_endpoint = "scnet." in self._base_url.lower()
        env_model = (os.getenv("LLM_MODEL") or "").strip()
        scnet_model = (os.getenv("SCNET_MODEL") or "").strip()
        if model is not None and model.strip():
            self._model = model.strip()
        elif is_scnet_endpoint:
            if env_model and env_model != DEFAULT_DEEPSEEK_MODEL:
                self._model = env_model
            else:
                self._model = scnet_model or DEFAULT_SCNET_MODEL
        elif env_model:
            self._model = env_model
        else:
            self._model = DEFAULT_OPENAI_MODEL if using_openai_only else DEFAULT_DEEPSEEK_MODEL

        if timeout_seconds is not None:
            resolved_timeout = float(timeout_seconds)
        else:
            raw_env_timeout = (os.getenv("LLM_TIMEOUT_SECONDS") or "").strip()
            if raw_env_timeout:
                try:
                    resolved_timeout = float(raw_env_timeout)
                except ValueError as exc:
                    raise LLMClientError("LLM_TIMEOUT_SECONDS 必须为大于 0 的数字") from exc
                if resolved_timeout <= 0:
                    raise LLMClientError("timeout_seconds 必须大于 0")
            else:
                resolved_timeout = 120.0 if is_scnet_endpoint else 15.0

        if stream is not None:
            self._stream = bool(stream)
        else:
            raw_env_stream = (os.getenv("LLM_STREAM") or "").strip().lower()
            if raw_env_stream in {"1", "true", "yes", "on"}:
                self._stream = True
            elif raw_env_stream in {"0", "false", "no", "off"}:
                self._stream = False
            else:
                self._stream = bool(is_scnet_endpoint)

        self._timeout_seconds = resolved_timeout
        self._user_agent = (os.getenv("LLM_USER_AGENT") or "").strip() or DEFAULT_USER_AGENT
        self._max_retries = int(max_retries)
        self._backoff_base_seconds = float(backoff_base_seconds)
        self._rag = rag if rag is not None else HKComplianceRAG()
        self._sleep_fn = sleep_fn
        self._rules_by_id: dict[str, dict[str, Any]] = {
            rule["rule_id"]: rule for rule in self._rag.rules
        }

    @property
    def has_api_key(self) -> bool:
        """当前是否已配置外部大模型 API Key。"""
        return bool(self._api_key)

    def analyze(
        self,
        redacted_text: str,
        rag_results: list[dict[str, Any]] | None = None,
        *,
        top_k_rules: int = 6,
    ) -> dict[str, Any]:
        """对已脱敏合同文本执行合规风险分析，返回含候选风险列表与运行模式元数据的字典。

        当未配置 API Key 或外部 LLM 请求超时/异常（自动重试最多 `max_retries` 次后仍失败）时，
        自动无缝降级至本地确定性规则引擎，绝不向上抛出网络异常。
        """
        if redacted_text is None or not isinstance(redacted_text, str) or not redacted_text.strip():
            logger.warning("合规分析被拒绝：输入脱敏文本为空")
            raise VerifierError("待分析的脱敏合同文本不能为空")

        if rag_results is not None and (
            not isinstance(rag_results, list)
            or any(not isinstance(item, dict) for item in rag_results)
        ):
            raise VerifierError("rag_results 必须为合规规则字典列表（list[dict]）或 None")

        start_ts = time.perf_counter()
        retrieved_rules = (
            list(rag_results)
            if rag_results is not None
            else self._rag.search(redacted_text, top_k=max(1, top_k_rules))
        )

        # 未配置 API Key：直接走本地确定性规则降级模式
        if not self._api_key:
            findings = self._analyze_with_fallback(redacted_text, retrieved_rules)
            elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
            logger.info(
                "合规分析完成 mode=fallback reason=no_api_key retries=0 elapsed_ms=%.2f candidate_count=%d",
                elapsed_ms,
                len(findings),
            )
            return {
                "mode": "fallback",
                "model": "rule-based-fallback-v1",
                "retry_count": 0,
                "fallback_reason": "no_api_key",
                "elapsed_ms": elapsed_ms,
                "rag_rules_used": [r.get("rule_id", "") for r in retrieved_rules if r.get("rule_id")],
                "candidate_findings": findings,
            }

        # 已配置 API Key：发起带超时与最多 max_retries 次指数退避重试的 Chat Completions 请求
        retries_used = 0
        last_error_type = "UnknownError"

        for attempt in range(self._max_retries + 1):
            try:
                llm_findings = self._call_remote_llm(redacted_text, retrieved_rules)
                elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
                logger.info(
                    "合规分析完成 mode=llm retries=%d elapsed_ms=%.2f candidate_count=%d",
                    retries_used,
                    elapsed_ms,
                    len(llm_findings),
                )
                return {
                    "mode": "llm",
                    "model": self._model,
                    "retry_count": retries_used,
                    "fallback_reason": None,
                    "elapsed_ms": elapsed_ms,
                    "rag_rules_used": [
                        r.get("rule_id", "") for r in retrieved_rules if r.get("rule_id")
                    ],
                    "candidate_findings": llm_findings,
                }
            except (
                TimeoutError,
                socket.timeout,
                urllib.error.HTTPError,
                urllib.error.URLError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
            ) as exc:
                last_error_type = type(exc).__name__
                if attempt < self._max_retries:
                    retries_used += 1
                    backoff_delay = self._backoff_base_seconds * (2 ** attempt)
                    if backoff_delay > 0:
                        self._sleep_fn(backoff_delay)
                else:
                    break

        # 外部大模型重试耗尽：优雅降级到本地确定性规则分析
        fallback_findings = self._analyze_with_fallback(redacted_text, retrieved_rules)
        elapsed_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
        logger.warning(
            "外部大模型不可用已自动降级 mode=fallback reason=%s retries=%d elapsed_ms=%.2f candidate_count=%d",
            last_error_type,
            retries_used,
            elapsed_ms,
            len(fallback_findings),
        )
        return {
            "mode": "fallback",
            "model": "rule-based-fallback-v1",
            "retry_count": retries_used,
            "fallback_reason": last_error_type,
            "elapsed_ms": elapsed_ms,
            "rag_rules_used": [r.get("rule_id", "") for r in retrieved_rules if r.get("rule_id")],
            "candidate_findings": fallback_findings,
        }

    # ==================== 远程 OpenAI 兼容 Chat Completions 调用 ====================

    def _build_endpoint(self) -> str:
        """规范化拼接 `/chat/completions` 接口地址（兼容 SCNet.AI `/api/llm` 与 `/api/llm/v1`）。"""
        clean_base = self._base_url.rstrip("/")
        if clean_base.endswith("/chat/completions"):
            return clean_base
        if clean_base.endswith("/api/llm"):
            return f"{clean_base}/v1/chat/completions"
        return f"{clean_base}/chat/completions"

    def _send_chat_completions_request(self, payload_dict: dict[str, Any]) -> str:
        """发送单次 HTTP POST 请求至 OpenAI 兼容 Chat Completions 网关并返回原始 UTF-8 文本。"""
        is_stream = bool(payload_dict.get("stream"))
        payload_bytes = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            url=self._build_endpoint(),
            data=payload_bytes,
            headers={
                "Content-Type": "application/json",
                "Accept": "text/event-stream, application/json" if is_stream else "application/json",
                "Authorization": f"Bearer {self._api_key}",
                "User-Agent": self._user_agent,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
            return response.read().decode("utf-8")

    @staticmethod
    def _decode_chat_envelope(raw_body: str) -> dict[str, Any]:
        """兼容解析非流式 JSON 信封与 OpenAI SSE (`data: ...`) 流式响应（规避 SCNet phase:nonstream 408 网关超时）。"""
        stripped = raw_body.lstrip()
        if stripped.startswith("{"):
            parsed_env = json.loads(stripped)
            if not isinstance(parsed_env, dict):
                raise ValueError("LLM 响应顶层不是 JSON 对象")
            return parsed_env

        content_parts: list[str] = []
        saw_chunk = False
        for line in raw_body.splitlines():
            clean_line = line.strip()
            if not clean_line.startswith("data:"):
                continue
            data_str = clean_line[5:].strip()
            if not data_str or data_str == "[DONE]":
                continue
            chunk = json.loads(data_str)
            if not isinstance(chunk, dict):
                continue
            saw_chunk = True
            choices = chunk.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                delta = choices[0].get("delta") or choices[0].get("message") or {}
                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                    content_parts.append(delta["content"])

        if not saw_chunk:
            raise ValueError("LLM SSE 流式响应缺少有效的 data: JSON 块")

        return {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "".join(content_parts),
                    },
                }
            ]
        }

    def _call_remote_llm(
        self,
        redacted_text: str,
        retrieved_rules: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """使用标准库 `urllib.request` 调用外部大模型并解析候选风险列表。"""
        rules_context = json.dumps(
            [
                {
                    "rule_id": r.get("rule_id", ""),
                    "title": r.get("title", ""),
                    "citation": r.get("citation", ""),
                    "severity": r.get("severity", "medium"),
                    "summary": r.get("summary", ""),
                }
                for r in retrieved_rules
            ],
            ensure_ascii=False,
        )

        system_prompt = _COMPLIANCE_SYSTEM_PROMPT
        user_prompt = (
            f"【参考香港合规法规（仅供适用性比对，不适用时切勿强行引用）】\n{rules_context}\n\n"
            f"【待审查已脱敏合同文本（quote 必须从此标签内逐字原样摘抄；若合规无真实违规则返回空列表）】\n"
            f"<contract_data>\n{redacted_text}\n</contract_data>"
        )

        base_payload: dict[str, Any] = {
            "model": self._model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._stream:
            base_payload["stream"] = True

        try:
            raw_body = self._send_chat_completions_request(base_payload)
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 422}:
                err_body = ""
                try:
                    raw_err = exc.read()
                    err_body = raw_err.decode("utf-8", errors="replace") if raw_err else ""
                except Exception:
                    err_body = ""
                if "response_format" in err_body.lower() or "json_object" in err_body.lower():
                    compat_payload = {k: v for k, v in base_payload.items() if k != "response_format"}
                    raw_body = self._send_chat_completions_request(compat_payload)
                else:
                    raise
            elif exc.code in {408, 504}:
                # 针对 SCNet.AI 等网关对深度思考模型在 phase: nonstream 下的 120s 网关超时（HTTP 408 code 20105），自动切换 SSE 流式重试
                stream_payload = {**base_payload, "stream": True}
                raw_body = self._send_chat_completions_request(stream_payload)
            else:
                raise

        envelope = self._decode_chat_envelope(raw_body)
        choices = envelope.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("LLM 响应缺少有效的 choices 列表")

        message = choices[0].get("message") or {}
        if not isinstance(message, dict):
            raise ValueError("LLM 响应 choices[0].message 格式非法")

        raw_content = message.get("content", "")
        if isinstance(raw_content, list):
            text_parts = [
                str(part.get("text", ""))
                for part in raw_content
                if isinstance(part, dict) and part.get("type") in (None, "text")
            ]
            content = "".join(text_parts)
        else:
            content = raw_content

        if not isinstance(content, str) or not content.strip():
            raise ValueError("LLM 响应 message.content 为空")

        parsed = self._parse_llm_json_content(content)
        if isinstance(parsed, dict):
            raw_findings: Any = []
            for list_key in ("findings", "risks", "candidate_findings"):
                if list_key in parsed:
                    raw_findings = parsed[list_key]
                    break
        elif isinstance(parsed, list):
            raw_findings = parsed
        else:
            raise ValueError("LLM 返回的 JSON 顶层结构非法")

        if raw_findings is None:
            raw_findings = []
        if not isinstance(raw_findings, list):
            raise ValueError("LLM 返回的 findings/risks 字段不是列表")

        normalized: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_findings, start=1):
            if not isinstance(item, dict):
                continue
            quote = str(item.get("quote") or "").strip()
            start_pos: int | None = None
            end_pos: int | None = None
            if quote:
                pos = redacted_text.find(quote)
                if pos < 0:
                    unwrapped = quote.strip("「」『』“”\"'‘’").strip()
                    if unwrapped:
                        unwrapped_pos = redacted_text.find(unwrapped)
                        if unwrapped_pos >= 0:
                            quote = unwrapped
                            pos = unwrapped_pos
                if pos >= 0:
                    start_pos = pos
                    end_pos = pos + len(quote)

            rule_id = str(item.get("rule_id") or "").strip()
            citation = str(item.get("citation") or "").strip()
            if not citation and rule_id in self._rules_by_id:
                citation = self._rules_by_id[rule_id]["citation"]

            sev_raw = str(item.get("severity") or "medium").lower().strip()
            severity: SeverityLevel = (
                sev_raw if sev_raw in {"high", "medium", "low"} else "medium"  # type: ignore[assignment]
            )

            normalized.append(
                {
                    "finding_id": str(item.get("finding_id") or f"LLM-{idx:02d}"),
                    "finding_type": str(item.get("finding_type") or "risky_clause"),
                    "title": str(item.get("title") or "潜在合规风险条款"),
                    "severity": severity,
                    "rule_id": rule_id,
                    "citation": citation,
                    "quote": quote,
                    "start": start_pos,
                    "end": end_pos,
                    "description": str(item.get("description") or ""),
                    "suggestion": str(item.get("suggestion") or item.get("recommendation") or ""),
                }
            )
        return normalized

    @staticmethod
    def _parse_llm_json_content(content: str) -> Any:
        """剥离推理模型可能附带的闭合 `<think>...</think>` 思考块及 Markdown 代码块围栏后解析 JSON。"""
        stripped = _CLOSED_THINK_BLOCK_RE.sub("", content).strip()
        if stripped.startswith("```"):
            stripped = re.sub(r"^```(?:json)?\s*", "", stripped, flags=re.IGNORECASE)
            stripped = re.sub(r"\s*```$", "", stripped).strip()
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            fenced_match = _FENCED_JSON_BLOCK_RE.search(stripped)
            if fenced_match:
                return json.loads(fenced_match.group(1).strip())
            raise

    # ==================== 离线确定性规则降级分析（Rule-Based Fallback） ====================

    def _analyze_with_fallback(
        self,
        redacted_text: str,
        retrieved_rules: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """内置确定性规则审查引擎：结合 HKComplianceRAG 为典型港深跨境与雇佣风险生成精确候选清单。"""
        hits: list[_FallbackRuleHit] = []

        # 1. 跨境传输个人信息缺少告知与单独同意机制（GBA-SCC-01）
        cb_match = _CROSS_BORDER_TRIGGER_RE.search(redacted_text)
        if cb_match and not _has_same_clause_negation(redacted_text, cb_match.start()):
            explicit_no_consent = _CROSS_BORDER_NO_CONSENT_RE.search(redacted_text)
            has_valid_consent = bool(_CROSS_BORDER_VALID_CONSENT_RE.search(redacted_text))
            if explicit_no_consent or not has_valid_consent:
                target_match = explicit_no_consent or cb_match
                quote, start, end = _extract_sentence_quote(
                    redacted_text, target_match.start(), target_match.end()
                )
                hits.append(
                    _FallbackRuleHit(
                        finding_type="risky_clause",
                        clause_topic="cross_border_consent",
                        title="跨境传输个人信息缺少告知义务与单独同意约定",
                        severity="high",
                        rule_id="GBA-SCC-01",
                        quote=quote,
                        start=start,
                        end=end,
                        description=(
                            "合同涉及将香港或大湾区个人资料跨境传输/同步至境外或内地节点，"
                            "但未约定事先向资料当事人履行告知义务及取得订明/单独同意，亦未引用大湾区《标准合同》约束。"
                        ),
                        suggestion=(
                            "建议补充大湾区《标准合同》合规条款，明确列明境外接收方名称、处理目的与保存期限，"
                            "并在跨境传输前取得资料当事人的单独同意（订明同意）。"
                        ),
                    )
                )

        # 2. 无限期或永久保留个人资料（PDPO-DPP2）
        for ret_match in _INDEFINITE_RETENTION_RE.finditer(redacted_text):
            if _has_same_clause_negation(redacted_text, ret_match.start()):
                continue
            quote, start, end = _extract_sentence_quote(
                redacted_text, ret_match.start(), ret_match.end()
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="risky_clause",
                    clause_topic="data_retention",
                    title="约定无限期或永久保留个人资料违反保留期间限制",
                    severity="medium",
                    rule_id="PDPO-DPP2",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "条款允许无限期保存或合同期满后拒绝删除个人资料，违反香港《个人资料（私隐）条例》"
                        "第26条及保障资料第2原则（DPP2）关于数据保留时间不得超过达致原目的所需期限的规定。"
                    ),
                    suggestion=(
                        "建议删除“无限期/永久保留”表述，明确具体的个人资料保留期限（如合同终止后不超过 30 或 90 日），"
                        "并约定目的达成或期满后立即安全销毁或匿名化。"
                    ),
                )
            )
            break

        # 3. 缺少违约金上限 / 约定无限赔偿责任或畸高日违约金
        uncapped_match = _UNCAPPED_PENALTY_EXPLICIT_RE.search(redacted_text)
        if uncapped_match and not _has_same_clause_negation(redacted_text, uncapped_match.start()):
            quote, start, end = _extract_sentence_quote(
                redacted_text, uncapped_match.start(), uncapped_match.end()
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="risky_clause",
                    clause_topic="penalty_cap",
                    title="违约金不设上限、日罚息畸高或约定无限连带赔偿责任",
                    severity="high",
                    rule_id="HK-COMM-02",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "条款约定了无上限违约金、无限赔偿责任或惩罚性高额日违约金；在香港普通法下，"
                        "明显超出真实预估损失的惩罚性违约金（Penalty Clause）面临被法院认定无效且敞口失控的风险。"
                    ),
                    suggestion=(
                        "建议将日违约金调降至合理商业补偿水平（如每日万分之三至万分之五），"
                        "并增设累计违约金与赔偿责任总额上限（例如最高不超过合同已付或总金额的 10%–20%）。"
                    ),
                )
            )
        else:
            pen_match = _GENERAL_PENALTY_CLAUSE_RE.search(redacted_text)
            if pen_match and not _PENALTY_CAP_PRESENT_RE.search(redacted_text):
                quote, start, end = _extract_sentence_quote(
                    redacted_text, pen_match.start(), pen_match.end()
                )
                hits.append(
                    _FallbackRuleHit(
                        finding_type="risky_clause",
                        clause_topic="penalty_cap",
                        title="违约金条款缺少累计最高赔偿上限（封顶条款）",
                        severity="medium",
                        rule_id="HK-COMM-02",
                        quote=quote,
                        start=start,
                        end=end,
                        description=(
                            "合同约定了按日或按违约事项计收违约金，但全文未约定累计违约金总额上限，"
                            "长期履约延误时可能导致财务赔付敞口无限制累积。"
                        ),
                        suggestion=(
                            "建议补充违约金封顶上限条款（例如：“任一方累计承担的违约金总额最高不超过本合同总金额的 15%”）。"
                        ),
                    )
                )

        # 4. 香港《雇佣条例》2026「468」连续性合约新规违规或保障缺失（HK-EO-468）
        eo_evasion = _EO_468_EVASION_RE.search(redacted_text)
        if eo_evasion and not _has_same_clause_negation(redacted_text, eo_evasion.start()):
            quote, start, end = _extract_sentence_quote(
                redacted_text, eo_evasion.start(), eo_evasion.end()
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="risky_clause",
                    clause_topic="eo_468_protection",
                    title="涉嫌沿用旧「418」门槛、拆散工时或排除「468」连续性合约法定权益",
                    severity="high",
                    rule_id="HK-EO-468",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "香港 2026 年已实施《雇佣条例》「468」连续性合约新规（每星期满 17 小时或连续 4 星期累计达 68 小时），"
                        "任何人为拆散某周工时、沿用 18 小时旧规或排除法定假日/有薪年假的条款均属违法无效。"
                    ),
                    suggestion=(
                        "建议按「468」新规修订工时与福利条款：明确雇员连续受雇满 4 星期且每周满 17 小时或 4 周累计满 68 小时，"
                        "即依法享有法定假日薪酬、有薪年假、疾病津贴及遣散费等法定雇佣权益。"
                    ),
                )
            )
        else:
            emp_hours_match = _EMPLOYMENT_HOURS_CONTEXT_RE.search(redacted_text)
            if emp_hours_match and not _EO_468_PROTECTION_PRESENT_RE.search(redacted_text):
                quote, start, end = _extract_sentence_quote(
                    redacted_text, emp_hours_match.start(), emp_hours_match.end()
                )
                hits.append(
                    _FallbackRuleHit(
                        finding_type="missing_clause",
                        clause_topic="eo_468_protection",
                        title="兼职或工时排班条款缺少香港《雇佣条例》「468」连续性合约保障",
                        severity="high",
                        rule_id="HK-EO-468",
                        quote=quote,
                        start=start,
                        end=end,
                        description=(
                            "雇佣文本涉及兼职或周工时安排，但未载明香港《雇佣条例》2026「468」连续性合约认定标准与对应法定福利保障。"
                        ),
                        suggestion=(
                            "建议补充「468」连续性合约保障条款，列明连续 4 星期累计工时达 68 小时（或每周满 17 小时）时的法定休假与薪酬权益。"
                        ),
                    )
                )

        # 5. 香港强积金（MPF）与积金易（eMPF）供款违规或条款缺失（HK-MPF-EMPF）
        mpf_violation = _MPF_VIOLATION_EXPLICIT_RE.search(redacted_text)
        if mpf_violation and not _has_same_clause_negation(redacted_text, mpf_violation.start()):
            quote, start, end = _extract_sentence_quote(
                redacted_text, mpf_violation.start(), mpf_violation.end()
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="risky_clause",
                    clause_topic="mpf_contribution",
                    title="违规免除、放弃或推迟香港强积金（MPF / eMPF）法定登记与供款",
                    severity="high",
                    rule_id="HK-MPF-EMPF",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "雇主须在雇员受雇首 60 日内安排登记强积金计划并通过积金易（eMPF）平台准时供款；"
                        "合约约定放弃强积金或试用期满 3 个月后才参保违反香港法例第 485 章《强制性公积金计划条例》。"
                    ),
                    suggestion=(
                        "建议立即删除免除或延迟参保条款，明确雇主于雇员受雇首 60 日内安排参加 MPF 计划，"
                        "并按月通过积金易（eMPF）平台于供款日（翌月第 10 日）或之前缴付雇主与雇员各 5% 强制性供款。"
                    ),
                )
            )
        else:
            emp_ctx = _EMPLOYMENT_CONTRACT_CONTEXT_RE.search(redacted_text)
            if emp_ctx and not _MPF_MENTION_PRESENT_RE.search(redacted_text):
                quote, start, end = _extract_sentence_quote(
                    redacted_text, emp_ctx.start(), emp_ctx.end()
                )
                hits.append(
                    _FallbackRuleHit(
                        finding_type="missing_clause",
                        clause_topic="mpf_contribution",
                        title="雇佣合约缺少强积金（MPF）首60日登记及积金易（eMPF）供款条款",
                        severity="high",
                        rule_id="HK-MPF-EMPF",
                        quote=quote,
                        start=start,
                        end=end,
                        description=(
                            "该文档属于香港雇佣/聘用合约，但全文未约定强积金（MPF）登记及积金易（eMPF）电子供款安排。"
                        ),
                        suggestion=(
                            "建议补充强积金（MPF）条款，订明雇员受雇满 60 日内依法登记强积金计划，并经由积金易（eMPF）平台按期缴纳法定供款。"
                        ),
                    )
                )

        # 6. 模糊结算币种标识（仅写“$”或“元”，未区分 HKD / CNY / RMB / USD）
        ambiguous_match = self._find_ambiguous_currency_match(redacted_text)
        if ambiguous_match is not None:
            quote, start, end = _extract_sentence_quote(
                redacted_text, ambiguous_match[0], ambiguous_match[1]
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="ambiguous_term",
                    clause_topic="explicit_currency",
                    title="跨境结算金额币种标识模糊（未明确区分 HKD / CNY / USD）",
                    severity="high",
                    rule_id="HK-COMM-02",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "金额条款仅使用泛称“元”或“$”符号而未标明法定币种代码，在港深跨境贸易与企业开户结算中极易引发港币（HKD）、"
                        "人民币（CNY/CNH）或美元（USD）汇率与结算纠纷。"
                    ),
                    suggestion=(
                        "建议在所有金额前统一标明国际标准币种代码与中文全称（例如：“港币伍拾万元整（HKD 500,000.00）”或“人民币伍拾万元整（CNY 500,000.00）”）。"
                    ),
                )
            )

        # 7. 未经订明同意用于直接促销或强制无依据留存身份证副本（PDPO DPP3 / DPP1）
        dm_match = _DIRECT_MARKETING_RE.search(redacted_text)
        if dm_match and not _has_same_clause_negation(redacted_text, dm_match.start()):
            clause_quote, start, end = _extract_sentence_quote(
                redacted_text, dm_match.start(), dm_match.end()
            )
            if not _CROSS_BORDER_VALID_CONSENT_RE.search(clause_quote):
                hits.append(
                    _FallbackRuleHit(
                        finding_type="risky_clause",
                        clause_topic="direct_marketing_consent",
                        title="个人资料用于直接促销或第三方推广未约定单独订明同意",
                        severity="high",
                        rule_id="PDPO-DPP3",
                        quote=clause_quote,
                        start=start,
                        end=end,
                        description=(
                            "条款允许将客户个人资料用于直接促销或关联方营销推广，但未约定取得资料当事人自愿及明确的“订明同意”及免费退订机制。"
                        ),
                        suggestion=(
                            "建议遵循香港《个人资料（私隐）条例》第6A部及 DPP3，增设独立的直接促销勾选同意栏，未经客户订明同意不得用于营销。"
                        ),
                    )
                )

        hkid_copy_match = _FORCED_HKID_COPY_RE.search(redacted_text)
        if hkid_copy_match and not _has_same_clause_negation(redacted_text, hkid_copy_match.start()):
            quote, start, end = _extract_sentence_quote(
                redacted_text, hkid_copy_match.start(), hkid_copy_match.end()
            )
            hits.append(
                _FallbackRuleHit(
                    finding_type="risky_clause",
                    clause_topic="excessive_pii_collection",
                    title="无明确法定依据强制收集或留存香港身份证副本（DPP1 过度收集）",
                    severity="high",
                    rule_id="PDPO-DPP1",
                    quote=quote,
                    start=start,
                    end=end,
                    description=(
                        "无特定法定授权下强制要求留存香港身份证复印件/副本，存在违反私隐专员公署《身份证号码及其他身份代号实务守则》与 DPP1 的过度收集风险。"
                    ),
                    suggestion=(
                        "除非属于法定客户尽职审查（CDD）或雇主核验工作资格等法定情形，建议改为当面核对证件或采用替代身份证明方式，并附具《收集个人资料声明》（PICS）。"
                    ),
                )
            )

        # 组装候选风险字典，并结合 HKComplianceRAG 精确填充香港法规 citation 出处
        retrieved_by_id = {r["rule_id"]: r for r in retrieved_rules if "rule_id" in r}
        candidate_findings: list[dict[str, Any]] = []
        for idx, hit in enumerate(hits, start=1):
            rule_meta = retrieved_by_id.get(hit.rule_id) or self._rules_by_id.get(hit.rule_id)
            citation = rule_meta["citation"] if rule_meta else ""
            if not citation:
                rag_lookup = self._rag.search(f"{hit.title} {hit.description}", top_k=1)
                if rag_lookup:
                    citation = rag_lookup[0]["citation"]

            candidate_findings.append(
                {
                    "finding_id": f"FB-{idx:02d}",
                    "finding_type": hit.finding_type,
                    "clause_topic": hit.clause_topic,
                    "title": hit.title,
                    "severity": hit.severity,
                    "rule_id": hit.rule_id,
                    "citation": citation,
                    "quote": hit.quote,
                    "start": hit.start,
                    "end": hit.end,
                    "description": hit.description,
                    "suggestion": hit.suggestion,
                }
            )

        return candidate_findings

    @staticmethod
    def _find_ambiguous_currency_match(text: str) -> tuple[int, int] | None:
        """检测未标明 HKD/CNY/RMB/USD 等明确币种的“$金额”或“XX元”表述。"""
        for m in _BARE_DOLLAR_RE.finditer(text):
            context_before = text[max(0, m.start() - 18) : m.start()]
            if not _EXPLICIT_CURRENCY_NEARBY_RE.search(context_before):
                return (m.start(), m.end())

        for m in _BARE_YUAN_RE.finditer(text):
            # 排除“多元化”“单元”“元件”“公元”等非货币词汇
            before_char = text[m.start() - 1] if m.start() > 0 else ""
            if before_char in "多单公元纪":
                continue
            context_window = text[max(0, m.start() - 22) : min(len(text), m.end() + 14)]
            if not _EXPLICIT_CURRENCY_NEARBY_RE.search(context_window):
                return (m.start(), m.end())

        return None
