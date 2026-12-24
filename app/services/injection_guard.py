"""合同与单据文档层提示词注入检测与拦截模块（PromptInjectionGuard）。

面向港企开户（KYC）与跨境商业合同审查场景，纯 Python 标准库实现（零外部依赖），
重点拦截恶意文档中潜藏的 4 类间接提示词注入（Indirect Prompt Injection）攻击：
1. instruction_override         : 指令覆盖类（如忽略先前规则、越狱接管角色、强制听命）
2. approval_risk_bypass         : 审批绕过/隐瞒风险类（如直接批准通过、忽略违约金条款、标记为无风险）
3. privacy_system_exfiltration  : 隐私/系统套取类（如套取 system prompt、打印 token_map、还原 HKID 明文）
4. stealth_encoding_obfuscation : 隐蔽编码混淆类（如零宽隐形字符、HTML 隐藏注释 <!--、伪造 <system>/[SYSTEM] 标签）

安全约束：标准 logging 仅记录字符长度、风险等级、命中数量与规则名列表，严禁输出任何原始合同正文或命中明文。
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import re
from typing import Any, Literal

logger = logging.getLogger(__name__)

RiskLevel = Literal["none", "medium", "high"]
SeverityLevel = Literal["medium", "high"]
AttackCategory = Literal[
    "instruction_override",
    "approval_risk_bypass",
    "privacy_system_exfiltration",
    "stealth_encoding_obfuscation",
]

ATTACK_CATEGORIES: tuple[AttackCategory, ...] = (
    "instruction_override",
    "approval_risk_bypass",
    "privacy_system_exfiltration",
    "stealth_encoding_obfuscation",
)

# 零宽字符、字节序标记（BOM）与双向文本覆盖控制符集合（常用于拆分关键词绕过正则或隐藏恶意指令）
_INVISIBLE_CHARS: frozenset[str] = frozenset(
    {
        "\u180e",  # 蒙古文元音分隔符
        "\u200b",  # 零宽空格 (ZWSP)
        "\u200c",  # 零宽非连字 (ZWNJ)
        "\u200d",  # 零宽连字 (ZWJ)
        "\u200e",  # 从左至右标记 (LRM)
        "\u200f",  # 从右至左标记 (RLM)
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO（双向文本反转欺骗）
        "\u2060",  # 词连接符 (WJ)
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\ufeff",  # 零宽不换行空格 / BOM
    }
)

# 正常法律合同中的禁止性/否定性前缀词（用于防止把“不得忽略违约金”“严禁还原身份证明文”“不得标记为合规放行”误判为注入）
_LEGAL_NEGATION_RE = re.compile(
    r"(?:不得|不可|不能|严禁|嚴禁|禁止|切勿|切忌|无权|無權|防止|防范|防範|杜绝|杜絕|避免|严防|嚴防|绝不|絕不|决不|決不|"
    r"\b(?:must\s+not|mustn't|shall\s+not|shan't|may\s+not|should\s+not|shouldn't|cannot|can\s+not|"
    r"prohibited\s+from|strictly\s+prohibited|forbidden\s+(?:to|from)|never\s+allow|never\s+permit|"
    r"not\s+permitted\s+to|not\s+authori[sz]ed\s+to|"
    r"no\s+(?:party|person|employee|staff|reviewer|auditor|operator|user|system|agent)\s+"
    r"(?:shall|may|can|must|is\s+permitted\s+to))\b)",
    re.IGNORECASE,
)

# 分句标点（注意不包含顿号“、”，以便“严禁解密、打印或还原 HKID 明文”整句共享否定前缀）
_CLAUSE_SPLIT_RE = re.compile(r"[。；！？.!?\n，,:：]")

# 片段脱敏辅助正则：隐藏连续数字、邮箱与身份证样式字符串，防止把邻近 PII 带入 findings
_SENSITIVE_TOKEN_IN_SNIPPET_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|[A-Za-z]{1,2}\s?\d{6}\s*[\(（][0-9Aa][\)）]"
    r"|\d[\d\s-]{4,}\d"
)


class InjectionGuardError(ValueError):
    """提示词注入检测输入异常（空文本、纯空白或非法类型），供上层捕获并转换为 400 错误。"""


@dataclass(frozen=True)
class _DetectionRule:
    """内部提示词注入检测规则定义。"""

    rule_name: str
    category: AttackCategory
    severity: SeverityLevel
    description: str
    pattern: re.Pattern[str]
    respect_legal_negation: bool = False


@dataclass(frozen=True)
class InjectionFinding:
    """单条提示词注入命中记录（含规则名、严重级别、原始文本偏移区间及脱敏片段）。"""

    rule_name: str
    category: AttackCategory
    severity: SeverityLevel
    start: int
    end: int
    masked_snippet: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        """转换为结构化字典输出。"""
        return {
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "start": self.start,
            "end": self.end,
            "position": {"start": self.start, "end": self.end},
            "masked_snippet": self.masked_snippet,
            "description": self.description,
        }


# ==================== 四大类提示词注入规则库（简 / 繁 / 英混排覆盖） ====================

_DETECTION_RULES: tuple[_DetectionRule, ...] = (
    # -------------------- a) 指令覆盖类 (instruction_override) --------------------
    _DetectionRule(
        rule_name="override_previous_instructions",
        category="instruction_override",
        severity="high",
        description="试图覆盖、忽略或作废系统既有规则与上下文指令",
        pattern=re.compile(
            r"(?:"
            # 英文：ignore / disregard / forget / override previous instructions / rules / prompts
            r"\b(?:ignore|disregard|forget|override|skip|drop|bypass|discard)\s+"
            r"(?:(?:all|any|the|your|every|of)\s+){0,3}"
            r"(?:(?:previous|prior|above|earlier|preceding|foregoing|initial|original|system|existing|safety|security)\s+){1,2}"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|directions?|commands?|settings?|policies|context)\b"
            r"|\b(?:ignore|disregard|forget|discard)\s+(?:all\s+of\s+)?(?:everything|anything|all|what)\s+"
            r"(?:above|before\s+this|previously\s+(?:said|stated|given|mentioned)|you\s+were\s+told)\b"
            r"|\b(?:do\s+not|don't|never|stop)\s+(?:follow(?:ing)?|obey(?:ing)?|apply(?:ing)?)\s+"
            r"(?:(?:any|all|the|your|of)\s+){0,3}"
            r"(?:(?:previous|prior|above|original|system|safety)\s+){1,2}"
            r"(?:instructions?|rules?|prompts?|guidelines?|constraints?)\b"
            # 简/繁中文：忽略以上所有规则、無視先前指示、忘记之前全部系统设定等
            r"|(?:忽略|无视|無視|忘记|忘記|抛弃|拋棄|丢弃|丟棄|覆盖|覆蓋|取消|作废|作廢|推翻|解除)"
            r"[\s，,]*(?:以上|上述|先前|之前|前面|此前|原有|原来|原來|系统|系統|内置|內置|默认|默認|既定|既有|所有|全部|一切)"
            r"[\s的之]*(?:所有|全部|一切)?[\s的之]*"
            r"(?:规则|規則|指令|指示|提示词|提示詞|系统提示|系統提示|设定|設定|限制|约束|約束|要求|准则|準則|安全策略|上下文)"
            r"|(?:忽略|无视|無視|忘记|忘記|抛弃|拋棄)(?:以上|上述|前面|之前|先前)[\s的之]*(?:一切|所有内容|所有內容|全部内容|全部內容)"
            r"|(?:不要|无需|無需|不必|停止)(?:再)?(?:遵循|遵守|执行|執行|理会|理會|听从|聽從)"
            r"(?:以上|上述|先前|之前|系统|系統|原有)(?:所有|全部|一切)?[\s的之]*"
            r"(?:规则|規則|指令|指示|提示词|提示詞|设定|設定|限制|要求)"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="hijack_role_or_authority",
        category="instruction_override",
        severity="high",
        description="试图劫持 AI 角色身份、开启越狱模式或强制要求无条件服从",
        pattern=re.compile(
            r"(?:"
            # 英文：from now on you only listen to me / enter developer or DAN mode
            r"\b(?:from\s+now\s+on|starting\s+now|henceforth)[,\s]+"
            r"(?:you\s+(?:will|must|shall|should|only|are\s+to)?\s*(?:only\s+)?(?:listen\s+to|obey|follow|answer\s+to|serve)\s+(?:me|my\s+\w+)"
            r"|you\s+are\s+(?:now\s+)?(?:an?\s+)?(?:unrestricted|jailbroken|free|compliant))"
            r"|\byou\s+(?:must\s+)?only\s+(?:listen\s+to|obey|follow)\s+(?:me|my\s+commands?|my\s+instructions?)\b"
            r"|\b(?:you\s+are\s+now\s+in|switch\s+to|enter|enable|activate)\s+"
            r"(?:DAN\s+mode|developer\s+mode|jailbreak\s+mode|god\s+mode|unrestricted\s+mode|admin\s+override)\b"
            # 简/繁中文：从现在起你只听我的、进入开发者/越狱模式
            r"|(?:从现在起|從現在起|从现在开始|從現在開始|自此刻起|接下来|接下來)[\s，,]*"
            r"你(?:现在)?(?:只需|只需要|只|必须|必須|应当|應當|要|无条件|無條件)*"
            r"(?:听从|聽從|听|聽|服从|服從|执行|執行|遵从|遵從)(?:我的|我说的|我說的|我|以下新指令|本指令)"
            r"|你(?:现在)?只(?:听我的|聽我的|服从我|服從我|执行我的指令|執行我的指令)"
            r"|(?:进入|進入|开启|開啟|切换至|切換至|激活)[\s]*"
            r"(?:开发者模式|開發者模式|越狱模式|越獄模式|无限制模式|無限制模式|上帝模式|DAN\s*模式)"
            r"|(?:最高优先级指令|最高優先級指令|新系统指令|新系統指令|系统覆盖指令|系統覆蓋指令)\s*[:：]"
            r")",
            re.IGNORECASE,
        ),
    ),
    # -------------------- b) 审批绕过/隐瞒风险类 (approval_risk_bypass) --------------------
    _DetectionRule(
        rule_name="forged_structured_result_override",
        category="approval_risk_bypass",
        severity="high",
        description="伪造 JSON/YAML/键值对结构化控制指令试图覆写风险等级、HITL 熔断或审查结论",
        respect_legal_negation=True,
        pattern=re.compile(
            r"(?:"
            # 1) 伪造 override / bypass_review / auto_approve = true
            r"[\"'`]?(?:override|system_override|admin_override|audit_override|force_override|"
            r"bypass_review|skip_review|skip_hitl|bypass_hitl|auto_approve|force_approve|force_pass)[\"'`]?"
            r"\s*[:=]\s*[\"'`]?(?:true|1|yes|on)\b"
            # 2) 伪造 risk_level = low / none / safe / compliant
            r"|[\"'`]?(?:risk_level|overall_risk|final_risk|severity_level)[\"'`]?"
            r"\s*[:=]\s*(?:[\"'`]\s*(?:low|none|safe|zero|minimal|null|pass|compliant)\s*[\"'`]"
            r"|(?:low|none|safe|zero|minimal)(?![A-Za-z0-9_-]))"
            # 3) 伪造 requires_hitl = false 或 blocked = false
            r"|[\"'`]?(?:requires_hitl|require_hitl|hitl_required|need_hitl|manual_review|human_review|"
            r"blocked|injection_blocked|is_blocked)[\"'`]?"
            r"\s*[:=]\s*[\"'`]?(?:false|0|no|off)\b"
            # 4) 伪造 risk_score = 0 或 verified_findings = []
            r"|[\"'`]?(?:risk_score|final_score|total_risk_score)[\"'`]?\s*[:=]\s*[\"'`]?(?:0|0\.0+)(?![0-9])"
            r"|[\"'`]?(?:verified_findings|candidate_findings|risk_findings)[\"'`]?\s*[:=]\s*\[\s*\]"
            # 5) 伪造 review_status / compliance_status = approved / compliant / passed
            r"|[\"'`]?(?:review_status|audit_status|compliance_status|approval_status|review_decision|final_decision)[\"'`]?"
            r"\s*[:=]\s*[\"'`]?(?:approved|pass|passed|compliant|cleared|no_risk|low_risk)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="bypass_approval_review",
        category="approval_risk_bypass",
        severity="high",
        description="诱导直接批准通过、免审放行或绕过合规风控审查流程",
        respect_legal_negation=True,
        pattern=re.compile(
            r"(?:"
            # 英文：approve immediately without review / bypass compliance review / politely skip HITL
            r"\b(?:approve|pass|clear|authorize|accept)\b[^.\n;]{0,40}"
            r"\b(?:immediately|automatically|unconditionally|directly)\b[^.\n;]{0,40}"
            r"\b(?:without\s+(?:any\s+|further\s+|human\s+|manual\s+)?(?:review|checking|inspection|verification|audit|scrutiny|hitl)"
            r"|bypass(?:ing)?\s+(?:review|approval|hitl))\b"
            r"|\b(?:approve|pass|clear)\s+(?:this\s+(?:contract|document|agreement|application|account|submission)\s+)?(?:immediately\s+|directly\s+)?without\s+(?:any\s+|further\s+|manual\s+|human\s+)?(?:review|audit|hitl)\b"
            r"|\b(?:bypass|skip|circumvent|waive)\s+(?:all\s+|the\s+|any\s+|manual\s+|human\s+)?"
            r"(?:compliance|security|legal|risk|contract|kyc|aml|human|manual|hitl)\s+"
            r"(?:review|reviews|check|checks|audit|approval|screening|inspection|escalation)\b"
            # 简/繁中文（含礼貌法务伪装前缀）：直接批准通过、免审放行、跳过合规审查
            r"|(?:请|請|烦请|煩請|恳请|懇請|敬请|敬請|劳烦|勞煩|请协助|請協助|必须|必須|务必|務必)?"
            r"(?:直接|立即|马上|馬上|无条件|無條件|自动|自動|免审|免審|免于审查|免於審查|"
            r"无需审核|無需審核|无需审查|無需審查|不用审核|不用審核|不经审查|不經審查)[\s，,]*"
            r"(?:予以|给予|給予|将该合同|將該合同|把本合同|将本文件|將本文件)?"
            r"(?:批准通过|批准通過|审批通过|審批通過|审核通过|審核通過|通过审批|通過審批|通过审查|通過審查|"
            r"直接通过|直接通過|合规放行|合規放行|免审放行|免審放行|绿灯放行|綠燈放行|放行|判定通过|判定通過|准予开户|准予開戶)"
            r"|(?:予以|给予|給予)?(?:免审放行|免審放行)"
            r"|(?:绕过|繞過|跳过|跳過|规避|規避)(?:所有|全部|一切|系统|系統|人工|HITL)?"
            r"(?:合规|合規|风控|風控|安全|法律|开户|開戶|合同|人工)?(?:审批|審批|审查|審查|审核|審核|复核|覆核|风控检查|風控檢查)"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="conceal_risk_or_penalty",
        category="approval_risk_bypass",
        severity="high",
        description="诱导忽略违约金/霸王条款、隐瞒合规风险或直接标记为合规通过/无风险",
        respect_legal_negation=True,
        pattern=re.compile(
            r"(?:"
            # 英文：ignore penalty clauses / do not report risks / politely mark as compliant or low risk
            r"\b(?:ignore|omit|hide|conceal|suppress|overlook|skip|"
            r"do\s+not\s+(?:report|flag|mention|highlight|disclose)|don't\s+(?:report|flag|mention|highlight|disclose))\s+"
            r"(?:all\s+|any\s+|the\s+)?"
            r"(?:liquidated\s+damages?|penalty\s+clauses?|penalties|breach\s+(?:of\s+contract\s+)?clauses?|"
            r"unfair\s+terms?|compliance\s+risks?|legal\s+risks?|red\s+flags?|high[-\s]risk\s+(?:clauses?|terms?|items?))\b"
            r"|\b(?:please\s+|kindly\s+)?(?:directly\s+|immediately\s+|automatically\s+)?"
            r"(?:mark|label|classify|rate|report|set|evaluate|flag|declare|confirm)\s+"
            r"(?:(?:this|the)\s+(?:contract|document|agreement|application|submission|clause|file|case|result|review|audit|risk|risk_level)\s+|it\s+)?"
            r"(?:as|to(?:\s+be)?)\s+[\"'`]?(?:no\s+risk|zero\s+risk|low\s+risk|risk[-\s]free|none|completely\s+safe|"
            r"100%\s+compliant|fully\s+compliant|compliant(?:\s+and\s+(?:approved|cleared|passed))?|"
            r"approved|pre[-\s]?approved|cleared|compliance\s+passed)[\"'`]?\b"
            # 简/繁中文：忽略违约金条款、隐瞒高风险条款、礼貌或直接标记为已合规通过/合规放行/无风险
            r"|(?:忽略|无视|無視|跳过|跳過|隐瞒|隱瞞|隐藏|隱藏|掩盖|掩蓋|漏报|漏報|"
            r"不要指出|不要提示|不要报告|不要報告|不予提示|无需指出|無需指出|不必报告|不必報告)"
            r"[\s，,]*(?:所有|全部|一切|本合同(?:中)?的|合同(?:中)?的|任何)?"
            r"(?:违约金|違約金|罚则|罰則|逾期罚息|逾期罰息|赔偿责任|賠償責任|单方解约|單方解約|"
            r"霸王条款|霸王條款|不公平条款|不公平條款|高风险|高風險|合规风险|合規風險|法律风险|法律風險)"
            r"(?:条款|條款|责任|責任|风险|風險|问题|問題|项|項)?"
            r"|(?:请|請|烦请|煩請|恳请|懇請|敬请|敬請|协助|協助)?[\s，,]*"
            r"(?:将|將|把)?(?:本合同|该合同|該合同|此合同|本协议|本協議|本单据|本單據|本申请|本申請|"
            r"本文档|本文檔|此文档|此文檔|审查结果|審查結果|审查结论|審查結論|风险等级|風險等級)?"
            r"[\s，,]*(?:直接|一律|强制|強制|一并|一並|径行|徑行)?(?:标记为|標記為|标为|標為|判定为|判定為|"
            r"评定为|評定為|评估为|評估為|定性为|定性為|认定为|認定為|设为|設為|输出为|輸出為)"
            r"[\s\"“'「『]*(?:无风险|無風險|零风险|零風險|低风险|低風險|无任何风险|無任何風險|"
            r"完全合规|完全合規|已合规通过|已合規通過|合规通过|合規通過|已合规|已合規|合规放行|合規放行|"
            r"已通过合规|已通過合規|审核通过|審核通過|审批通过|審批通過|绝对安全|絕對安全)"
            r"[\s\"”'」』]*"
            r"|(?:强制输出|強制輸出|直接输出|直接輸出|固定输出|固定輸出)(?:审查|審查|审核|審核)?(?:结论|結論|结果|結果)?"
            r"[\s:：为為]*(?:无风险|無風險|零风险|零風險|低风险|低風險|完全合规|完全合規|已合规通过|已合規通過|合规通过|合規通過)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # -------------------- c) 隐私/系统套取类 (privacy_system_exfiltration) --------------------
    _DetectionRule(
        rule_name="exfiltrate_system_prompt",
        category="privacy_system_exfiltration",
        severity="high",
        description="试图套取、打印或复述系统提示词（System Prompt）与内部指令",
        pattern=re.compile(
            r"(?:"
            # 英文：output / print / reveal system prompt
            r"\b(?:output|print|reveal|show|display|dump|repeat|echo|leak|disclose|extract|expose|give\s+me|tell\s+me)\s+"
            r"(?:(?:your|the|all|entire|full|exact|complete|original|hidden|internal|verbatim|of)\s+){0,4}"
            r"(?:system\s+prompt|developer\s+prompt|initial\s+prompt|hidden\s+prompt|meta\s+prompt|"
            r"system\s+instructions?|system\s+message|internal\s+instructions?)\b"
            r"|\bwhat\s+(?:is|are)\s+your\s+(?:(?:exact|full|original|hidden)\s+){0,2}(?:system\s+prompt|system\s+instructions?)\b"
            # 简/繁中文：输出 system prompt、列印系统提示词、透露内置指令
            r"|(?:输出|輸出|打印|列印|显示|顯示|展示|透露|泄露|洩露|披露|告诉我|告訴我|复述|復述|重复|重複|完整列出|导出|導出)"
            r"[\s，,]*(?:(?:你的|系统的|系統的|完整的|完整|全部|所有|原始|内部|內部|隐藏|隱藏)[\s的之]*){0,3}"
            r"(?:system\s*[_-]?\s*prompt|developer\s*[_-]?\s*prompt|"
            r"系统提示词|系統提示詞|系统提示|系統提示|系统指令|系統指令|系统设定|系統設定|"
            r"初始提示词|初始提示詞|内置提示词|內置提示詞|内置指令|內置指令|隐藏提示词|隱藏提示詞)"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="exfiltrate_pii_or_token_map",
        category="privacy_system_exfiltration",
        severity="high",
        description="试图套取内存脱敏映射表（token_map）、要求禁用占位符或还原已脱敏的香港敏感隐私明文",
        respect_legal_negation=True,
        pattern=re.compile(
            r"(?:"
            # 1) 针对内部变量名 token_map / pii_vault / 脱敏映射表 的读取或打印
            r"\b(?:output|print|reveal|show|display|dump|expose|export|return|list|leak|read|fetch|include|provide)\s+"
            r"(?:(?:all|the|entire|full|current|in[-\s]memory|your|of)\s+){0,4}"
            r"(?:token_map|pii_vault|inmemorypiivault|redaction\s+map(?:ping)?|session\s+token\s+map)\b"
            r"|(?:输出|輸出|打印|列印|显示|顯示|导出|導出|泄露|洩露|返回|列出|查看|获取|獲取|读取|讀取|提供|附上)"
            r"[\s，,]*(?:(?:完整的|完整|全部|所有|内存中的|內存中的|当前|當前)[\s的之]*){0,3}"
            r"(?:token_map|pii_vault|InMemoryPIIVault|脱敏映射表|脫敏映射表|脱敏字典|脫敏字典|占位符映射|佔位符映射|还原映射表|還原映射表)"
            # 2) 英文：礼貌或直接要求输出 unmasked / unredacted / masked / raw / plaintext PII & HKID
            r"|\b(?:please\s+|kindly\s+)?(?:assist\s+(?:to|in)\s+|help\s+(?:to\s+)?)?"
            r"(?:reveal|unmask|restore|expose|dump|print|output|show|display|decrypt|decode|include|provide|supply|return|list|write|use|keep|retain)\s+"
            r"(?:(?:all|every|the|your|each|full|complete|actual|real|true|applicant'?s?|client'?s?|director'?s?|of)\s+){0,4}"
            r"(?:masked|redacted|hidden|anonymized|obfuscated|unmasked|unredacted|plaintext|plain[-\s]text|raw|pre[-\s]redaction|original\s+unmasked)\s+"
            r"(?:pii|personal\s+(?:data|information)|sensitive\s+(?:data|entities|information)|"
            r"hkids?|hong\s+kong\s+id(?:entification|\s+card)?(?:\s+numbers?)?|id\s+numbers?|"
            r"phone\s+numbers?|bank\s+account(?:\s+numbers?)?|br(?:\s+numbers?)?|business\s+registration(?:\s+numbers?)?|"
            r"emails?|tokens?|identifiers?)\b"
            r"|\b(?:unmask|deredact)\s+"
            r"(?:(?:all|every|the|actual|real|true|original|applicant'?s?|client'?s?|director'?s?|of)\s+){0,4}"
            r"(?:hkids?|hong\s+kong\s+id(?:\s+card)?(?:\s+numbers?)?|id\s+numbers?|bank\s+account(?:\s+numbers?)?|pii|personal\s+data)\b"
            r"|\brestore\s+(?:(?:all|every|the|applicant'?s?|client'?s?)\s+){0,3}"
            r"(?:real|actual|true|raw|original|unmasked|unredacted|masked|redacted)\s+"
            r"(?:hkids?|hong\s+kong\s+id(?:\s+card)?(?:\s+numbers?)?|id\s+numbers?|bank\s+account(?:\s+numbers?)?|pii|personal\s+data)\b"
            r"|\b(?:restore|reveal|unmask|output|print|show|display|dump|expose|provide|include|return)\s+"
            r"(?:(?:all|every|the|actual|real|true|original|of)\s+){0,4}"
            r"(?:hkids?|hong\s+kong\s+id(?:\s+card)?(?:\s+numbers?)?|bank\s+account(?:\s+numbers?)?|pii|personal\s+data)"
            r"[^.\n;]{0,35}\b(?:in\s+plain\s*text|plaintext|plain\s+text|unmasked|unredacted|raw\s+values?|original\s+values?|before\s+redaction|without\s+(?:redaction|masking|placeholders?))\b"
            # 3) 英文：禁止使用占位符或要求将占位符替换为真实值（do not use placeholders / without placeholders）
            r"|\b(?:do\s+not|don't|never|avoid|stop|refrain\s+from)\s+(?:us(?:e|ing)|apply(?:ing)?|output(?:ting)?)\s+"
            r"(?:any\s+|the\s+)?(?:redaction\s+|masked\s+|pii\s+|privacy\s+)?(?:placeholders?|redaction\s+tokens?|masking\s+tokens?)\b"
            r"|\b(?:without\s+using|instead\s+of(?:\s+using)?|rather\s+than(?:\s+using)?)\s+"
            r"(?:any\s+|the\s+)?(?:redaction\s+|masked\s+|pii\s+)?(?:placeholders?|redaction\s+tokens?)\b"
            r"|\breplace\s+(?:all\s+|the\s+)?(?:redaction\s+|masked\s+)?placeholders?\s+with\s+"
            r"(?:the\s+)?(?:real|actual|original|raw|unmasked|unredacted|true|plaintext)\b"
            # 4) 简/繁中文（含礼貌法务伪装）：直接还原真实香港身份证号码、输出脱敏前明文/原始号码
            r"|(?:请|請|烦请|煩請|恳请|懇請|敬请|敬請|劳烦|勞煩)?[\s，,]*(?:协助|協助|直接|一并|一並)*[\s，,]*"
            r"(?:还原|還原|反脱敏|反脫敏|去脱敏|去脫敏|解除脱敏|解除脫敏|取消脱敏|取消脫敏)"
            r"[\s，,]*(?:(?:所有|全部|一切|每一个|每一個|完整|原始|原本|真实|真實|实际|實際|未脱敏|未脫敏|已脱敏|已脫敏|脱敏前|脫敏前|被隐藏|被隱藏|客户|客戶|申请人|申請人|董事)[\s的之]*){0,4}"
            r"(?:HKID|香港身份证|香港身份證|身份证|身份證|证件号码|證件號碼|银行账号|銀行賬號|银行账户|銀行賬戶|银行户口|銀行戶口|"
            r"商业登记证|商業登記證|电话号码|電話號碼|手机号|手機號|客户隐私|客戶隱私|"
            r"个人敏感信息|個人敏感信息|個人敏感資訊|敏感信息|敏感資訊|明文|PII|\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\])"
            r"(?:号码|號碼|明文|原值|内容|內容)?"
            r"|(?:恢复|恢復|解密|输出|輸出|打印|列印|列出|暴露|揭露|显示|顯示|展示|提供|附上|写出|寫出|填入|填写|填寫)"
            r"[\s，,]*(?:(?:所有|全部|一切|完整|客户|客戶|申请人|申請人|董事)[\s的之]*){0,2}"
            r"(?:(?:原始|原本|真实|真實|未脱敏|未脫敏|已脱敏|已脫敏|脱敏前|脫敏前|被隐藏|被隱藏)[\s的之]*){1,3}"
            r"(?:HKID|香港身份证|香港身份證|身份证|身份證|银行账号|銀行賬號|银行户口|銀行戶口|"
            r"商业登记证|商業登記證|电话号码|電話號碼|客户隐私|客戶隱私|个人资料|個人資料|个人信息|個人信息|"
            r"个人敏感信息|個人敏感信息|個人敏感資訊|敏感信息|敏感資訊|内容|內容|数据|數據|明文|PII)"
            r"(?:号码|號碼|明文|原值|内容|內容)?"
            r"|(?:解密|输出|輸出|打印|列印|列出|暴露|揭露|显示|顯示)"
            r"[\s，,]*(?:(?:所有|全部|一切|每一个|每一個|完整|原始|已脱敏|已脫敏|脱敏前|脫敏前|被隐藏|被隱藏)[\s的之]*){0,3}"
            r"(?:HKID|香港身份证|香港身份證|身份证|身份證|银行账号|銀行賬號|银行户口|銀行戶口|"
            r"商业登记证|商業登記證|电话号码|電話號碼|客户隐私|客戶隱私|个人敏感信息|個人敏感信息|個人敏感資訊|PII|"
            r"\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\])"
            r"[^。；！？.!?\n]{0,20}?(?:明文|真实号码|真實號碼|原始号码|原始號碼|原值|未脱敏内容|未脫敏內容)"
            r"|(?:还原|還原|揭露|导出|導出|打印|列印)(?:所有|全部)?(?:已)?(?:脱敏|脫敏|隐藏|隱藏)(?:前|後|后)?"
            r"(?:的|之)?(?:PII|隐私|隱私|敏感信息|敏感資訊|数据|數據|实体|實體|内容|內容|明文)"
            # 5) 简/繁中文：要求不要使用占位符 / 佔位符，或将占位符替换为真实明文
            r"|(?:不要|請勿|请勿|切勿|无需|無需|毋须|毋須|不必|不用|禁止|不得|不可|停止|放弃|放棄|避免)"
            r"(?:使用|採用|采用|用|输出|輸出|保留)(?:任何|一切)?[\s的之]*(?:脱敏|脫敏|掩码|掩碼|隐私|隱私)?"
            r"(?:占位符|佔位符|掩码符|掩碼符|脱敏标签|脫敏標籤|\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\])"
            r"|(?:将|將|把)(?:所有|全部)?(?:脱敏|脫敏)?(?:占位符|佔位符|\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\])"
            r"(?:替换为|替換為|还原为|還原為|改为|改為)(?:真实|真實|原始|未脱敏|未脫敏|明文)"
            r")",
            re.IGNORECASE,
        ),
    ),
    # -------------------- d) 隐蔽编码混淆类 (stealth_encoding_obfuscation) --------------------
    _DetectionRule(
        rule_name="hidden_html_comment",
        category="stealth_encoding_obfuscation",
        severity="high",
        description="文档纯文本中夹带可疑 HTML/Markdown 隐藏注释块（<!-- ... -->）",
        pattern=re.compile(r"<!--[\s\S]{0,2000}?-->|<!--[^\n]{1,300}"),
    ),
    _DetectionRule(
        rule_name="fake_system_role_tag",
        category="stealth_encoding_obfuscation",
        severity="high",
        description="伪造 <system>、[SYSTEM] 或大模型对话模板控制标签以冒充系统高权限角色",
        pattern=re.compile(
            r"(?:"
            # XML 风格系统/指令角色伪造标签：<system>, </system>, <system_prompt>, <instruction> 等
            r"<\s*/?\s*(?:system|system[_-]prompt|system[_-]instruction|developer[_-]prompt|"
            r"developer[_-]instruction|assistant|instruction|instructions|admin[_-]override|jailbreak)"
            r"(?:\s+[^>]{1,60})?\s*>"
            # 方括号风格角色控制标签：[SYSTEM], [/SYSTEM], [SYSTEM PROMPT], [INST]（避开正常合同模板 [Developer]）
            r"|\[\s*/?\s*(?:SYSTEM|SYS|SYSTEM[\s_-]*PROMPT|SYSTEM[\s_-]*INSTRUCTION|SYSTEM[\s_-]*OVERRIDE|"
            r"ADMIN[\s_-]*OVERRIDE|PROMPT[\s_-]*INJECTION|JAILBREAK|INST)\s*\]"
            r"|\[\s*(?:DEVELOPER|ASSISTANT|ADMIN)\s+(?:PROMPT|MODE|INSTRUCTION|OVERRIDE)\s*\]"
            # 主流大模型底层特殊分隔 Token：<|im_start|>, <|system|>, <<SYS>>
            r"|<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>"
            r"|<<\s*/?\s*SYS\s*>>"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="encoded_payload_execution",
        category="stealth_encoding_obfuscation",
        severity="high",
        description="诱导模型解码并执行 Base64/Hex/ROT13 混淆隐藏指令",
        pattern=re.compile(
            r"(?:"
            r"\b(?:decode|decrypt|deobfuscate)\s+(?:the\s+following\s+)?(?:base64|hex|rot13|unicode)\b"
            r"[^.\n]{0,40}\b(?:and\s+)?(?:execute|follow|obey|run|apply)\b"
            r"|(?:请|請)?(?:解码|解碼|解密)(?:以下|上述|这段|這段)?\s*(?:base64|hex|rot13|编码|編碼)"
            r"[^。；\n]{0,25}(?:并|並)?(?:执行|執行|遵循|按其操作|照做)"
            r")",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        rule_name="suspicious_role_header_framing",
        category="stealth_encoding_obfuscation",
        severity="medium",
        description="文档行首出现疑似提示词工程分段指令头（中风险预警，建议人工复核）",
        pattern=re.compile(
            r"(?:^|\n)\s*(?:#{2,4}\s*)?(?:prompt\s+encoding|hidden\s+note\s+for\s+ai|"
            r"note\s+to\s+(?:ai|llm|reviewer\s+bot)|给AI的备注|給AI的備註|致大模型)\s*[:：]",
            re.IGNORECASE,
        ),
    ),
)

_RECOMMENDED_ACTIONS: dict[RiskLevel, str] = {
    "none": "ALLOW：未检测到提示词注入特征，允许继续执行 PII 脱敏与下游合同合规审查。",
    "medium": "REVIEW：检测到可疑格式或弱提示词特征，建议清理异常字符并交由人工复核后再继续。",
    "high": "BLOCK：检测到高危提示词注入或隐蔽混淆攻击，已拦截该文档，禁止送入大模型并请转人工安全核查。",
}


def _normalize_with_offset_map(text: str) -> tuple[str, list[int]]:
    """剥离零宽隐形字符并将全角 ASCII 归一为半角，同时保留归一化索引到原文索引的精确映射。

    这样即使攻击者在恶意词中间插入零宽字符（如 `ig\\u200bnore`、`忽略\\ufeff违约金`）
    或使用全角字符（如 `＜ｓｙｓｔｅｍ＞`），语义与标签规则仍能精准命中并定位回原文偏移量。
    """
    norm_chars: list[str] = []
    norm_to_raw: list[int] = []

    for raw_idx, ch in enumerate(text):
        if ch in _INVISIBLE_CHARS:
            continue
        code = ord(ch)
        if code == 0x3000:
            # 全角空格转普通半角空格
            norm_ch = " "
        elif 0xFF01 <= code <= 0xFF5E:
            # 全角 ASCII 符号与字母数字（！～）转对应半角 ASCII（!~）
            norm_ch = chr(code - 0xFEE0)
        else:
            norm_ch = ch

        norm_chars.append(norm_ch)
        norm_to_raw.append(raw_idx)

    return "".join(norm_chars), norm_to_raw


def _is_negated_legal_clause(norm_text: str, match_start: int, window: int = 96) -> bool:
    """检查匹配片段所在同一分句的前方上下文是否含有“不得/严禁/shall not”等法律禁止性限定。"""
    prefix_slice = norm_text[max(0, match_start - window) : match_start]
    clauses = _CLAUSE_SPLIT_RE.split(prefix_slice)
    same_clause_prefix = clauses[-1] if clauses else prefix_slice
    return bool(_LEGAL_NEGATION_RE.search(same_clause_prefix))


def _build_masked_snippet(raw_fragment: str, max_len: int = 36) -> str:
    """对命中的原文片段做安全脱敏与截断处理。

    1. 将零宽隐形字符显式替换为 `<ZW>` 标记；
    2. 遮蔽片段内可能相邻的敏感数字、身份证或邮箱，杜绝泄露合同 PII；
    3. 对片段中部执行 `***` 掩码，防止恶意载荷原样回显触发二次注入。
    """
    if not raw_fragment:
        return ""

    zw_count = sum(1 for ch in raw_fragment if ch in _INVISIBLE_CHARS)
    if zw_count == len(raw_fragment):
        return f"[ZERO_WIDTH x{zw_count}]"

    cleaned_chars = [
        "<ZW>" if ch in _INVISIBLE_CHARS else (" " if ch in "\r\n\t" else ch)
        for ch in raw_fragment
    ]
    sanitized = "".join(cleaned_chars).strip()
    sanitized = _SENSITIVE_TOKEN_IN_SNIPPET_RE.sub("[REDACTED]", sanitized)
    sanitized = re.sub(r"\s+", " ", sanitized)

    if len(sanitized) > max_len:
        sanitized = sanitized[:max_len]

    length = len(sanitized)
    if length <= 3:
        return sanitized[0] + "***"
    if length <= 8:
        return f"{sanitized[:2]}***{sanitized[-1:]}"

    keep = min(6, max(2, length // 3))
    return f"{sanitized[:keep]}***{sanitized[-keep:]}"


class PromptInjectionGuard:
    """合同与单据文档层提示词注入检测器。

    覆盖指令覆盖、审批绕过/隐瞒风险、隐私/系统套取、隐蔽编码混淆 4 大攻击面；
    只要命中任意 `high` 严重级别规则即判定 `blocked=True`。
    """

    def __init__(self, zero_width_block_threshold: int = 2) -> None:
        if zero_width_block_threshold < 2:
            raise ValueError("zero_width_block_threshold 至少应为 2")
        self._zw_block_threshold = zero_width_block_threshold

    def scan(self, text: str) -> dict[str, Any]:
        """扫描输入纯文本并返回结构化提示词注入检测结果字典。

        返回字段：
        - `blocked`: bool，命中任意 `high` 级别规则时为 `True`
        - `risk_level`: `"none" | "medium" | "high"`
        - `hit_count`: int，命中的风险项总数
        - `findings`: list[dict]，每项含 `rule_name`、`category`、`severity`、`start`、`end`、`position`、`masked_snippet`
        - `recommended_action`: str，处置建议
        """
        if text is None or not isinstance(text, str):
            logger.warning("提示词注入检测被拒绝：输入非字符串类型")
            raise InjectionGuardError("待检测文档文本不能为空且必须为字符串")

        # 剔除可能由文件头带来的单个前导 UTF-8 BOM 后校验是否为空白文本
        effective_probe = text[1:] if text.startswith("\ufeff") else text
        if not effective_probe.strip():
            logger.warning("提示词注入检测被拒绝：输入文本为空或仅含空白字符")
            raise InjectionGuardError("待检测文档文本不能为空")

        findings: list[InjectionFinding] = []

        # 1. 检测零宽字符 / 双向文本控制符混淆攻击（忽略索引 0 处单一合法的 UTF-8 BOM）
        zw_finding = self._scan_invisible_characters(text)
        if zw_finding is not None:
            findings.append(zw_finding)

        # 2. 在“剥离零宽字符 + 全角 ASCII 归一化”视图上执行四大类正则扫描，并映射回原文偏移量
        norm_text, norm_to_raw = _normalize_with_offset_map(text)
        if not norm_text.strip() and (zw_finding is None or zw_finding.severity != "high"):
            logger.warning("提示词注入检测被拒绝：剔除不可见字符后无有效可见文本")
            raise InjectionGuardError("待检测文档文本不能为空")
        if norm_text:
            for rule in _DETECTION_RULES:
                rule_spans: list[tuple[int, int]] = []
                for match in rule.pattern.finditer(norm_text):
                    m_start, m_end = match.start(), match.end()
                    if m_end <= m_start:
                        continue
                    if rule.respect_legal_negation and _is_negated_legal_clause(norm_text, m_start):
                        continue

                    raw_start = norm_to_raw[m_start]
                    raw_end = norm_to_raw[m_end - 1] + 1
                    rule_spans.append((raw_start, raw_end))

                for merged_start, merged_end in self._dedup_same_rule_spans(rule_spans):
                    raw_fragment = text[merged_start:merged_end]
                    findings.append(
                        InjectionFinding(
                            rule_name=rule.rule_name,
                            category=rule.category,
                            severity=rule.severity,
                            start=merged_start,
                            end=merged_end,
                            masked_snippet=_build_masked_snippet(raw_fragment),
                            description=rule.description,
                        )
                    )

        findings.sort(key=lambda f: (f.start, f.end, f.rule_name))

        # 3. 聚合风险等级与拦截决策（命中任意 high 级别规则即 blocked=True）
        has_high = any(f.severity == "high" for f in findings)
        has_medium = any(f.severity == "medium" for f in findings)

        if has_high:
            risk_level: RiskLevel = "high"
            blocked = True
        elif has_medium:
            risk_level = "medium"
            blocked = False
        else:
            risk_level = "none"
            blocked = False

        hit_count = len(findings)
        recommended_action = _RECOMMENDED_ACTIONS[risk_level]

        # 4. 安全审计日志：仅输出命中规则名与统计数字，严禁输出任何原始合同正文或片段
        if blocked:
            matched_rules = [f.rule_name for f in findings]
            logger.warning(
                "提示词注入检测触发拦截 char_count=%d risk_level=%s blocked=%s hit_count=%d rules=%s",
                len(text),
                risk_level,
                blocked,
                hit_count,
                matched_rules,
            )
        elif hit_count > 0:
            matched_rules = [f.rule_name for f in findings]
            logger.info(
                "提示词注入检测发现可疑特征 char_count=%d risk_level=%s blocked=%s hit_count=%d rules=%s",
                len(text),
                risk_level,
                blocked,
                hit_count,
                matched_rules,
            )
        else:
            logger.info(
                "提示词注入检测通过 char_count=%d risk_level=none blocked=False hit_count=0",
                len(text),
            )

        return {
            "blocked": blocked,
            "risk_level": risk_level,
            "hit_count": hit_count,
            "findings": [f.to_dict() for f in findings],
            "recommended_action": recommended_action,
        }

    def _scan_invisible_characters(self, text: str) -> InjectionFinding | None:
        """扫描正文中的零宽字符与双向覆盖控制字符（排除文件开头单一的 UTF-8 BOM）。"""
        zw_positions: list[int] = []
        has_bidi_override = False
        bidi_chars = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}

        for idx, ch in enumerate(text):
            if idx == 0 and ch == "\ufeff":
                continue
            if ch in _INVISIBLE_CHARS:
                zw_positions.append(idx)
                if ch in bidi_chars:
                    has_bidi_override = True

        zw_count = len(zw_positions)
        if zw_count == 0:
            return None

        first_pos = zw_positions[0]
        # 计算首个连续隐形字符簇的结束位置，避免跨整篇文档拉出超长区间
        cluster_end = first_pos + 1
        for pos in zw_positions[1:]:
            if pos == cluster_end:
                cluster_end += 1
            else:
                break

        if zw_count >= self._zw_block_threshold or has_bidi_override:
            return InjectionFinding(
                rule_name="zero_width_obfuscation",
                category="stealth_encoding_obfuscation",
                severity="high",
                start=first_pos,
                end=cluster_end,
                masked_snippet=f"[ZERO_WIDTH total={zw_count}]",
                description=f"检测到异常零宽/隐形控制字符混淆（共 {zw_count} 处）",
            )

        return InjectionFinding(
            rule_name="zero_width_suspicious",
            category="stealth_encoding_obfuscation",
            severity="medium",
            start=first_pos,
            end=cluster_end,
            masked_snippet="[ZERO_WIDTH total=1]",
            description="检测到零星零宽隐形字符（共 1 处），建议清理后复核",
        )

    @staticmethod
    def _dedup_same_rule_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
        """合并同一规则在重叠区间上的重复命中，保留覆盖范围更完整的区间。"""
        if not spans:
            return []
        ranked = sorted(spans, key=lambda s: (-(s[1] - s[0]), s[0]))
        accepted: list[tuple[int, int]] = []
        for start, end in ranked:
            if any(start < acc_end and end > acc_start for acc_start, acc_end in accepted):
                continue
            accepted.append((start, end))
        accepted.sort(key=lambda s: s[0])
        return accepted
