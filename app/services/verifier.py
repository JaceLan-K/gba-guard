"""合规审查独立复核模块（ComplianceVerifier：防幻觉/防误报过滤 + 3 级原文坐标回填 + 法规出处兜底 + 同法规去重合并 + 加权评分与 HITL 熔断）。

核心职责：
1. 防幻觉与防误报过滤（Anti-Hallucination & Anti-False-Positive）：
   - 缺失条款防幻觉：识别“建议补充某缺失条款”的候选建议，回查原文若实际已包含该有效条款（如保密、eMPF、跨境同意、违约金上限等），移入 `filtered_hallucinations`；
   - 无依据泛报拦截：若原文明显无直接促销表述却误报 `PDPO-DPP3`、原文已明确使用标准 ISO 币种（`HKD`/`CNY`/`USD`）且无模糊裸“元/$”却泛报币种模糊风险、非雇佣合同强套 `468`/强积金、非 AI 合同强套 `PCPD-AGENT-*` 等，自动拦截归入 `filtered_hallucinations`。
2. 3 级原文坐标回填（3-Tier Quote Grounding）：
   - 第 1 级：精确子串匹配（含剥离大模型外层多余书名号/引号）；
   - 第 2 级：忽略空白、换行、全半角标点、数字千分位、繁简字形差异及省略号（`...`/`……`）的字符骨架精确下标映射；
   - 第 3 级：针对大模型轻度改写/意译的 `quote`，将原文按条款与句子切分，综合 `quote`、`title` 与 `rule_id` 领域关键词计算最高重合度分句并回填真实区间 `[start, end]`，大幅消除 `start=None`。
3. 法规出处兜底（Citation Backfill）：对缺少 `citation`（或 `rule_id`）的风险项，自动调用 `HKComplianceRAG` 补齐香港法规出处。
4. 同法规重复卡片合并（Deduplication）：对同一 `rule_id` 且原文区间重叠（或同 `rule_id` 且标题/主题高度相似、含全局无锚点重复项）的多张卡片自动合并，保留严重度更高、锚点证据更完整的一条。
5. 确定性加权风险分与 HITL 熔断：综合去重后的有效风险、提示词注入结果与确定性核验结果计算 `risk_score`（0–100）及 `risk_level`（`low`/`medium`/`high`）；凡命中高风险项、注入拦截或确定性核对失败，强制置 `requires_hitl=True`。

安全约束：标准 logging 仅输出数量统计、回填层级计数、去重计数、风险分值与规则 ID，严禁输出任何合同原文片段。
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import re
from typing import Any, Literal
import unicodedata

from app.services.rag import _TRAD_TO_SIMP_TABLE, HKComplianceRAG, normalize_text

logger = logging.getLogger(__name__)

RiskLevel = Literal["low", "medium", "high"]

DEFAULT_FALLBACK_CITATION = (
    "香港法例第486章《个人资料（私隐）条例》及香港跨境商事合同一般合规审查标准"
)

_PLACEHOLDER_CITATIONS: frozenset[str] = frozenset(
    {"", "n/a", "na", "none", "null", "unknown", "tbd", "未知", "无", "無", "待补充", "待補充"}
)

_SEVERITY_ALIASES: dict[str, RiskLevel] = {
    "high": "high",
    "critical": "high",
    "severe": "high",
    "高": "high",
    "高风险": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "中": "medium",
    "中风险": "medium",
    "low": "low",
    "minor": "low",
    "info": "low",
    "低": "low",
    "低风险": "low",
}

_SEVERITY_RANK: dict[str, int] = {"high": 3, "medium": 2, "low": 1}

# 识别候选风险是否在声称“缺少某条款 / 建议补充某条款”
_MISSING_CLAUSE_CLAIM_RE = re.compile(
    r"(?:"
    r"缺少|缺失|缺乏|未约定|未約定|未包含|未提及|未规定|未規定|未设置|未設置|未载明|未載明|未见|未見|遗漏|遺漏|尚未约定|尚未約定"
    r"|(?:建议|建議|应当|應當|请|請|需|务必|務必)(?:补充|補充|新增|增补|增補|增加|加入|增设|增設|补齐|補齊|订明|訂明)"
    r"|\b(?:missing|lacks?|absent|omits?|omitted|no\s+[a-z\s_-]{2,30}\s+(?:clause|provision|term))\b"
    r"|\b(?:add|insert|include|supplement)\s+(?:a\s+|an\s+|the\s+)?[a-z\s_-]{2,30}\s+(?:clause|provision)\b"
    r")",
    re.IGNORECASE,
)

# 候选风险明确在指摘“现有条款违法/违规/无效/畸高”的特征
_ACTIVE_VIOLATION_CLAIM_RE = re.compile(
    r"(?:违规|違規|违法|違法|非法|无效|無效|畸高|过高|過高|过度收集|過度收集|"
    r"无限期保留|無限期保留|永久保留|拆散工时|拆散工時|放弃强积金|放棄強積金|"
    r"免除强积金|免除強積金|不设上限|不設上限|无限连带|無限連帶|"
    r"\bunlawful\b|\billegal\b|\bexcessive\b|\bindefinite\s+retention\b|\bwaive\s+mpf\b)",
    re.IGNORECASE,
)

# 通用“缺少/建议补充 <主题> 条款”动态提取正则
_DYNAMIC_TOPIC_EXTRACT_RE = re.compile(
    r"(?:缺少|缺失|未约定|未約定|未包含|遗漏|遺漏|建议补充|建議補充|建议新增|建議新增|建议增加|建議增加|请补充|請補充)"
    r"\s*[「『“\"']?(?P<topic>[\u4e00-\u9fff]{2,10}?)(?:条款|條款|约定|約定|规定|規定|机制|機制|义务|義務)[」』”\"']?"
)
_GENERIC_TOPIC_STOPWORDS: frozenset[str] = frozenset(
    {"相关", "有关", "上述", "以下", "明确", "具体", "必要", "相应", "合法", "合规", "完整", "详细", "书面", "本合同", "该合同"}
)

# ==================== 强化防误报辅助正则 ====================

# 1. PDPO-DPP3（直接促销 / 擅自变更个人资料用途）相关特征与否定词
_DPP3_CLAIM_RE = re.compile(
    r"(?:直接促销|直接促銷|商业推销|商業推銷|营销推广|營銷推廣|\bdirect\s+marketing\b)",
    re.IGNORECASE,
)
_DPP3_TEXT_TRIGGER_RE = re.compile(
    r"(?:直接促销|直接促銷|商业推销|商業推銷|营销推广|營銷推廣|促销推广|促銷推廣|广告推送|廣告推送|"
    r"商业营销|商業營銷|\bdirect\s+marketing\b|\bmarketing\s+purposes?\b|"
    r"(?:出售|售卖|售賣|出租|擅自共享|转让|轉讓)[^。；\n]{0,20}(?:个人资料|個人資料|个人信息|個人信息|客户资料|客戶資料)|"
    r"(?:擅自|随意|隨意)?改变[^。；\n]{0,12}(?:收集)?(?:用途|目的)|"
    r"用于与原(?:收集)?目的无关|用於與原(?:收集)?目的無關)",
    re.IGNORECASE,
)
_SAME_CLAUSE_PROHIBITION_RE = re.compile(
    r"(?:不得|不可|严禁|嚴禁|禁止|切勿|未经[^，,。；\n]{0,14}同意不得|未獲[^，,。；\n]{0,14}同意不得|"
    r"\b(?:shall\s+not|must\s+not|may\s+not|prohibited\s+from|never)\b)",
    re.IGNORECASE,
)

# 2. 币种模糊误报检测：标准 ISO 4217 币种代码 vs 裸“$”/裸“元”
_CURRENCY_AMBIGUITY_CLAIM_RE = re.compile(
    r"(?:币种|幣種|货币单位|貨幣單位|\bcurrency\b)",
    re.IGNORECASE,
)
_NON_CURRENCY_COMM02_CLAIM_RE = re.compile(
    r"(?:违约金|違約金|大小写[^。；\n]{0,10}不(?:一致|符|匹配)|"
    r"(?:分期|分项|汇总|加总|總額)[^。；\n]{0,12}不(?:一致|符|匹配)|差额|差額|\bsum\s+mismatch\b)",
    re.IGNORECASE,
)
_ISO_CURRENCY_CODE_RE = re.compile(
    r"\b(?:HKD|CNY|CNH|RMB|USD|EUR|GBP|JPY|SGD|AUD|CAD|CHF|MOP)\b"
)
_BARE_DOLLAR_CHECK_RE = re.compile(r"(?<![A-Za-z])(?:\$|＄)\s*\d[\d,]*(?:\.\d+)?")
_BARE_YUAN_CHECK_RE = re.compile(
    r"(?:\d[\d,]*(?:\.\d+)?|[零一二三四五六七八九十百千万亿壹贰叁肆伍陆柒捌玖拾佰仟萬億]{2,})"
    r"\s*(?:万|萬|亿|億)?\s*元(?:整|正)?"
)
_EXPLICIT_CURRENCY_CONTEXT_RE = re.compile(
    r"(?:港币|港幣|港元|人民币|人民幣|离岸人民币|離岸人民幣|美元|美金|欧元|歐元|澳元|英镑|英鎊|"
    r"HKD|CNY|CNH|RMB|USD|EUR|GBP|MOP)",
    re.IGNORECASE,
)

# 3. 场景适用性校验：雇佣关系 / AI 代理系统 / 明确禁止跨境
_EMPLOYMENT_DOC_SIGNAL_RE = re.compile(
    r"(?:雇佣|僱傭|雇员|僱員|雇主|僱主|员工|員工|聘用|劳动合同|勞動合同|兼职|兼職|排班|工时|工時|"
    r"月薪|时薪|時薪|薪金|工资|工資|试用期|試用期|强积金|強積金|积金易|積金易|"
    r"\bemploy(?:ee|er|ment)\b|\bsalary\b|\bwages?\b|\bworking\s+hours\b|\bmpf\b|\bempf\b)",
    re.IGNORECASE,
)
_AI_AGENT_DOC_SIGNAL_RE = re.compile(
    r"(?:人工智能|智能体|智能體|大模型|代理式|自主代理|算法模型|自动批核|自動批核|"
    r"\bAI\b|\bLLM\b|\bagentic\b|\bautonomous\s+agent\b)",
    re.IGNORECASE,
)
_EXPLICIT_CROSS_BORDER_BAN_RE = re.compile(
    r"(?:严禁跨境|嚴禁跨境|不得跨境|禁止跨境|不涉及跨境|仅用于香港本地|僅用於香港本地)",
    re.IGNORECASE,
)
_AFFIRMATIVE_CROSS_BORDER_RE = re.compile(
    r"(?:(?:有权|有權|允许|允許|可将|可將|同步至|传输至|傳輸至|转移至|轉移至|备份至|備份至)"
    r"[^。；\n]{0,25}(?:深圳|广州|廣州|内地|內地|境内|境內|大陆|大陸|境外))",
    re.IGNORECASE,
)

# 4. 省略号切分与标题相似度计算的通用虚词过滤
_ELLIPSIS_SPLIT_RE = re.compile(r"(?:\.{2,}|…+|\[…\]|\[\.\.\.\])")
_CLAUSE_SEGMENT_RE = re.compile(r"[^\n\r。；！？!?]+[。；！？!?]?")
_TITLE_FILLER_RE = re.compile(
    r"(?:合同|协议|協議|条款|條款|风险|風險|问题|問題|违反|違反|缺少|缺失|未约定|未約定|"
    r"建议|建議|补充|補充|存在|潜在|潛在|规定|規定|要求|原则|原則|标识|標識|约定|約定)"
)


class VerifierError(ValueError):
    """合规复核层输入数据异常（空文本或非法候选数据结构），继承自 ValueError。"""


@dataclass(frozen=True)
class _ClausePresenceSpec:
    """内置核心合规条款存在性核验规则：用于防幻觉回查原文是否其实已经写明该条款。"""

    topic_key: str
    display_name: str
    claim_pattern: re.Pattern[str]
    evidence_pattern: re.Pattern[str]
    disqualifying_violation_pattern: re.Pattern[str] | None = None


# 11 类高频港深商业/开户/雇佣条款的防幻觉核验矩阵
_CLAUSE_PRESENCE_SPECS: tuple[_ClausePresenceSpec, ...] = (
    _ClausePresenceSpec(
        topic_key="confidentiality",
        display_name="保密条款",
        claim_pattern=re.compile(
            r"(?:保密|商业秘密|商業秘密|机密信息|機密資訊|机密资料|機密資料|"
            r"\bconfidential(?:ity)?\b|\bnon[-\s]disclosure\b|\bnda\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:保密(?:条款|條款|义务|義務|责任|責任|期限|协议|協議|承诺|承諾|信息|資訊|资料|資料)|"
            r"商业秘密|商業秘密|严守机密|嚴守機密|负有(?:严格)?保密|負有(?:嚴格)?保密|"
            r"\bconfidential(?:ity)?\s+(?:clause|obligation|undertaking|information|period)\b|"
            r"\bnon[-\s]disclosure\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:不承担任何保密|不承擔任何保密|免除保密义务|免除保密義務|无需保密|無需保密|\bno\s+confidentiality\s+obligation\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="mpf_contribution",
        display_name="强积金（MPF / eMPF）供款条款",
        claim_pattern=re.compile(
            r"(?:强积金|強積金|强制性公积金|強制性公積金|积金易|積金易|\bmpf\b|\bempf\b|\bmandatory\s+provident\s+fund\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:(?:强积金|強積金|强制性公积金|強制性公積金|\bmpf\b|\bempf\b|积金易|積金易)"
            r"[^。；\n]{0,35}(?:供款|登记|登記|参加|參加|缴纳|繳納|缴付|繳付|计划|計劃|申报|申報|contribution|scheme|enrol)"
            r"|(?:安排|参加|參加|登记|登記|缴纳|繳納|缴付|繳付|办理|辦理)[^。；\n]{0,25}"
            r"(?:强积金|強積金|强制性公积金|強制性公積金|\bmpf\b|\bempf\b|积金易|積金易))",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:(?:放弃|放棄|免除|不予缴纳|不予繳納|无需安排|無需安排|不参加|不參加)[^。；\n]{0,18}"
            r"(?:强积金|強積金|强制性公积金|強制性公積金|\bmpf\b|\bempf\b)"
            r"|(?:满三个月|滿三個月|满半年|滿半年|试用期满后|試用期滿後)(?:才|方才|始)?(?:登记|登記|办理|辦理|参加|參加)(?:强积金|強積金|\bmpf\b))",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="eo_468_protection",
        display_name="《雇佣条例》「468」连续性合约保障条款",
        claim_pattern=re.compile(
            r"(?:468|68\s*(?:小时|小時|hours)|连续性合约|連續性合約|\bcontinuous\s+contract\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:468|(?:4|四)\s*(?:周|星期)[^。；\n]{0,15}68\s*(?:小时|小時)|"
            r"连续性合约|連續性合約|\bcontinuous\s+(?:employment\s+)?contract\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:不构成连续性合约|不構成連續性合約|拆散工时|拆散工時|规避连续性合约|規避連續性合約|"
            r"沿用\s*418|每周工作(?:不足|少于|少於)\s*18\s*(?:小时|小時))",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="cross_border_consent",
        display_name="跨境传输告知与单独同意/标准合同条款",
        claim_pattern=re.compile(
            r"(?:(?=.*(?:跨境|出境|cross[-\s]border))(?=.*(?:同意|告知|标准合同|標準合同|consent|standard\s+contract)))",
            re.IGNORECASE | re.DOTALL,
        ),
        evidence_pattern=re.compile(
            r"(?:单独同意|單獨同意|订明同意|訂明同意|明确同意|明確同意|书面同意|書面同意|"
            r"大湾区[^。；\n]{0,15}标准合同|大灣區[^。；\n]{0,15}標準合同|《标准合同》|《標準合同》|"
            r"\bprescribed\s+consent\b|\bexplicit\s+consent\b|\bgba\s+standard\s+contract\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:无需[^。；\n]{0,12}同意|無需[^。；\n]{0,12}同意|默示同意|不另行告知|\bwithout\s+(?:prior\s+)?consent\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="data_retention_limit",
        display_name="个人资料保留期限与销毁条款",
        claim_pattern=re.compile(
            r"(?:保留期限|保存期限|存储期限|存儲期限|保留期间|保留期間|到期删除|到期刪除|到期销毁|到期銷毀|"
            r"安全销毁|安全銷毀|\bretention\s+period\b|\bdata\s+(?:deletion|destruction)\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:(?:保留|保存|存储|存儲)(?:期限|期间|期間|时间|時間)(?:为|為|不超过|不超過)|"
            r"仅在[^。；\n]{0,20}(?:期间|期限)内(?:保存|保留)|"
            r"(?:期满|期滿|终止|終止|目的达成|目的達成|结束后|結束後|离职后|離職後)[^。；\n]{0,25}(?:删除|刪除|销毁|銷毀|匿名化)|"
            r"\bretention\s+period\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:(?<!不得)(?<!严禁)(?<!嚴禁)(?<!禁止)(?:无限期|無限期|永久保留|永久保存|永久存储|永久存儲)|"
            r"不予删除|不予刪除|不予销毁|不予銷毀|\bretain\s+[^.\n]{0,25}\bindefinitely\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="penalty_cap",
        display_name="违约金/赔偿责任上限条款",
        claim_pattern=re.compile(
            r"(?:(?=.*(?:违约金|違約金|赔偿|賠償|penalty|liquidated\s+damages|liability))"
            r"(?=.*(?:上限|封顶|封頂|最高限额|最高限額|cap|ceiling|maximum)))",
            re.IGNORECASE | re.DOTALL,
        ),
        evidence_pattern=re.compile(
            r"(?:(?:违约金|違約金|赔偿|賠償|\bliability\b|\bliquidated\s+damages\b)[^。；\n]{0,35}"
            r"(?:上限|封顶|封頂|最高不超过|最高不超過|累计不超过|累計不超過|不超过合同|不超過合同|总额为限|總額為限|"
            r"\bcapped\s+at\b|\bshall\s+not\s+exceed\b|\bmaximum\b))",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:不设上限|不設上限|无上限|無上限|上不封顶|上不封頂|无限连带|無限連帶|\bunlimited\s+liability\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="penalty_or_breach_clause",
        display_name="违约责任/违约金条款",
        claim_pattern=re.compile(
            r"(?:违约条款|違約條款|违约责任|違約責任|违约金条款|違約金條款|违约赔偿|違約賠償|"
            r"\bbreach\s+(?:of\s+contract\s+)?clause\b|\bliquidated\s+damages\s+clause\b|\bdefault\s+clause\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:违约责任|違約責任|违约金|違約金|违约方应|違約方應|\bliquidated\s+damages\b|\bbreach\s+of\s+contract\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="dispute_resolution",
        display_name="争议解决与管辖法律条款",
        claim_pattern=re.compile(
            r"(?:争议解决|爭議解決|仲裁条款|仲裁條款|管辖法律|管轄法律|适用法律|適用法律|管辖法院|管轄法院|"
            r"\bgoverning\s+law\b|\bdispute\s+resolution\b|\barbitration\s+clause\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:争议解决|爭議解決|国际仲裁|國際仲裁|提交[^。；\n]{0,15}仲裁|适用[^。；\n]{0,15}法律|適用[^。；\n]{0,15}法律|"
            r"法院管辖|法院管轄|\bgoverning\s+law\b|\barbitration\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="board_authorization",
        display_name="董事会决议与授权签署条款",
        claim_pattern=re.compile(
            r"(?:董事会决议|董事會決議|获授权签署人|獲授權簽署人|授权签字|授權簽字|"
            r"\bboard\s+resolution\b|\bauthori[sz]ed\s+signator(?:y|ies)\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:董事会决议|董事會決議|董事会批准|董事會批准|获授权签署人|獲授權簽署人|授权代表签|授權代表簽|"
            r"\bboard\s+resolution\b|\bauthori[sz]ed\s+signator(?:y|ies)\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="pics_or_access_rights",
        display_name="收集个人资料声明（PICS）或查阅改正权条款",
        claim_pattern=re.compile(
            r"(?:收集个人资料声明|收集個人資料聲明|\bPICS\b|查阅及改正|查閱及改正|查阅资料要求|查閱資料要求)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:收集个人资料声明|收集個人資料聲明|\bPICS\b|查阅[^。；\n]{0,10}改正|查閱[^。；\n]{0,10}改正|\bdata\s+access\s+request\b)",
            re.IGNORECASE,
        ),
    ),
    _ClausePresenceSpec(
        topic_key="hitl_oversight",
        display_name="人工复核（Human-in-the-Loop）条款",
        claim_pattern=re.compile(
            r"(?:人工复核|人工覆核|人工审批|人工審批|人类监督|人類監督|\bhuman[-\s]in[-\s]the[-\s]loop\b|\bhitl\b)",
            re.IGNORECASE,
        ),
        evidence_pattern=re.compile(
            r"(?:人工复核|人工覆核|人工审核|人工審核|人工审批|人工審批|人类监督|人類監督|\bhuman[-\s]in[-\s]the[-\s]loop\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:无需人工|無需人工|免除人工|全自动批核|全自動批核|\bwithout\s+human\b)",
            re.IGNORECASE,
        ),
    ),
)


# ==================== 3 级坐标回填与文本相似度底层纯函数 ====================


def _build_char_skeleton(text: str) -> tuple[str, list[int]]:
    """构建忽略空白、换行、全半角标点、千分位及繁简字形差异的字符骨架，并记录原文真实字符下标。"""
    skel_chars: list[str] = []
    skel_to_raw: list[int] = []
    for raw_idx, ch in enumerate(text):
        if ch.isspace():
            continue
        normalized_piece = unicodedata.normalize("NFKC", ch).lower().translate(_TRAD_TO_SIMP_TABLE)
        for sub_ch in normalized_piece:
            if sub_ch.isalnum():
                skel_chars.append(sub_ch)
                skel_to_raw.append(raw_idx)
    return "".join(skel_chars), skel_to_raw


def _polish_matched_span(text: str, raw_start: int, raw_end: int, original_quote: str) -> tuple[int, int]:
    """微调骨架映射得到的 `[raw_start, raw_end]`，补齐紧邻的闭合括号（如 `[HKID_1]`）及句末标点。"""
    s, e = raw_start, raw_end
    if s > 0 and text[s - 1] == "[" and "]" in text[s : min(len(text), e + 2)]:
        s -= 1

    while e < len(text):
        next_ch = text[e]
        slice_now = text[s:e]
        if next_ch == "]" and slice_now.count("[") > slice_now.count("]"):
            e += 1
            continue
        if next_ch in "）)" and (
            slice_now.count("（") + slice_now.count("(") > slice_now.count("）") + slice_now.count(")")
        ):
            e += 1
            continue
        if next_ch in "。；！？!?" and original_quote.rstrip().endswith(("。", "；", "！", "？", ".", ";", "!", "?")):
            e += 1
        break

    return s, e


def _extract_similarity_ngrams(text: str) -> set[str]:
    """从文本提取归一化中文二元词组（Bigram）与英文/数字词元，用于轻度改写句重合度评分。"""
    skel, _ = _build_char_skeleton(text)
    if not skel:
        return set()

    features: set[str] = set()
    for cjk_match in re.finditer(r"[\u4e00-\u9fff]+", skel):
        chunk = cjk_match.group(0)
        if len(chunk) == 1:
            features.add(chunk)
        else:
            for i in range(len(chunk) - 1):
                features.add(chunk[i : i + 2])

    for ascii_match in re.finditer(r"[a-z0-9]{2,}", skel):
        features.add(ascii_match.group(0))

    return features


def _segment_contract_clauses(text: str) -> list[tuple[int, int, str]]:
    """将脱敏原文按换行与句末标点切分为带精确起止下标 `(start, end, clause_text)` 的分句列表。"""
    segments: list[tuple[int, int, str]] = []
    for match in _CLAUSE_SEGMENT_RE.finditer(text):
        s, e = match.start(), match.end()
        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        if e - s >= 4:
            segments.append((s, e, text[s:e]))
    return segments


def _has_bare_ambiguous_currency(text: str) -> bool:
    """检查原文是否存在未标明明确币种（HKD/CNY/USD/港币/人民币等）的裸“$金额”或裸“XX元”。"""
    for m in _BARE_DOLLAR_CHECK_RE.finditer(text):
        ctx_before = text[max(0, m.start() - 18) : m.start()]
        if not _EXPLICIT_CURRENCY_CONTEXT_RE.search(ctx_before):
            return True

    for m in _BARE_YUAN_CHECK_RE.finditer(text):
        before_char = text[m.start() - 1] if m.start() > 0 else ""
        if before_char in "多单公元纪第":
            continue
        ctx_window = text[max(0, m.start() - 24) : min(len(text), m.end() + 16)]
        if not _EXPLICIT_CURRENCY_CONTEXT_RE.search(ctx_window):
            return True

    return False


def _compute_title_similarity(title_a: str, title_b: str) -> float:
    """计算两条风险卡片标题在剥离通用公文修饰词后的二元组 Dice 相似度（0.0–1.0）。"""
    clean_a = _TITLE_FILLER_RE.sub("", normalize_text(title_a))
    clean_b = _TITLE_FILLER_RE.sub("", normalize_text(title_b))
    grams_a = _extract_similarity_ngrams(clean_a) or _extract_similarity_ngrams(title_a)
    grams_b = _extract_similarity_ngrams(clean_b) or _extract_similarity_ngrams(title_b)
    if not grams_a or not grams_b:
        return 0.0
    overlap = len(grams_a & grams_b)
    return (2.0 * overlap) / (len(grams_a) + len(grams_b))


class ComplianceVerifier:
    """独立合规审查复核层：执行防幻觉/防误报过滤、3 级原文锚点回填、出处兜底、重复卡片合并与评分熔断。"""

    def __init__(self, rag: HKComplianceRAG | None = None) -> None:
        self._rag = rag if rag is not None else HKComplianceRAG()
        self._rules_by_id: dict[str, dict[str, Any]] = {
            rule["rule_id"]: rule for rule in self._rag.rules
        }

    def verify(
        self,
        redacted_text: str,
        candidate_findings: list[dict[str, Any]],
        injection_result: dict[str, Any] | None = None,
        deterministic_results: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """对候选风险项列表执行独立交叉核验，输出最终结构化合规审查报告。"""
        self._validate_inputs(
            redacted_text=redacted_text,
            candidate_findings=candidate_findings,
            injection_result=injection_result,
            deterministic_results=deterministic_results,
        )

        doc_skeleton, skel_to_raw = _build_char_skeleton(redacted_text)
        doc_clauses = _segment_contract_clauses(redacted_text)

        pre_dedup_findings: list[dict[str, Any]] = []
        filtered_hallucinations: list[dict[str, Any]] = []

        for idx, raw_item in enumerate(candidate_findings, start=1):
            normalized_item = self._normalize_candidate(raw_item, idx)

            # 1a. 缺失条款防幻觉过滤：声称“缺少/建议补充某条款”，但原文实际已包含该有效条款
            hallucination_info = self._detect_already_present_hallucination(
                redacted_text=redacted_text,
                candidate=normalized_item,
            )
            if hallucination_info is not None:
                filtered_entry = dict(normalized_item)
                filtered_entry.update(hallucination_info)
                filtered_hallucinations.append(filtered_entry)
                continue

            # 1b. 无依据误报过滤：如无直接促销却报 PDPO-DPP3、已明确 ISO 币种且无模糊“元”却泛报币种模糊等
            false_positive_info = self._detect_ungrounded_false_positive(
                redacted_text=redacted_text,
                candidate=normalized_item,
            )
            if false_positive_info is not None:
                filtered_entry = dict(normalized_item)
                filtered_entry.update(false_positive_info)
                filtered_hallucinations.append(filtered_entry)
                continue

            # 2. 法规出处（citation）与 rule_id 自动兜底（前置执行，以便第 3 步利用 rule_id 关键词辅助定位且第 4 步精准去重）
            cited_item = self._ensure_citation(normalized_item)

            # 3. 3 级原文锚点校验与精确 [start, end] 坐标回填
            anchored_item = self._verify_and_anchor_quote(
                redacted_text=redacted_text,
                candidate=cited_item,
                doc_skeleton=doc_skeleton,
                skel_to_raw=skel_to_raw,
                doc_clauses=doc_clauses,
            )
            pre_dedup_findings.append(anchored_item)

        # 4. 同法规（rule_id）重叠区间或近义重复卡片自动合并去重
        verified_findings, deduplicated_count = self._deduplicate_findings(pre_dedup_findings)

        # 5. 计算确定性加权风险分（0–100）、风险等级与人工审批（HITL）熔断标记
        scoring = self._compute_score_and_hitl(
            verified_findings=verified_findings,
            injection_result=injection_result,
            deterministic_results=deterministic_results,
        )

        summary = self._build_summary(
            verified_findings=verified_findings,
            filtered_hallucinations=filtered_hallucinations,
            deduplicated_count=deduplicated_count,
            risk_score=scoring["risk_score"],
            risk_level=scoring["risk_level"],
            requires_hitl=scoring["requires_hitl"],
            hitl_reasons=scoring["hitl_reasons"],
        )

        report = {
            "verified_findings": verified_findings,
            "filtered_hallucinations": filtered_hallucinations,
            "risk_score": scoring["risk_score"],
            "risk_level": scoring["risk_level"],
            "requires_hitl": scoring["requires_hitl"],
            "hitl_reasons": scoring["hitl_reasons"],
            "summary": summary,
            "stats": {
                "candidate_count": len(candidate_findings),
                "verified_count": len(verified_findings),
                "filtered_hallucination_count": len(filtered_hallucinations),
                "deduplicated_count": deduplicated_count,
                "high_count": scoring["high_count"],
                "medium_count": scoring["medium_count"],
                "low_count": scoring["low_count"],
                "deterministic_failure_count": scoring["deterministic_failure_count"],
                "injection_blocked": scoring["injection_blocked"],
            },
        }

        # 安全日志约束：仅记录数量、去重数、分数、风险级别与公开规则编号，绝不打印合同原文
        logger.info(
            "Verifier复核完成 candidates=%d verified=%d filtered_hallucinations=%d deduplicated=%d "
            "risk_score=%d risk_level=%s requires_hitl=%s verified_rules=%s",
            len(candidate_findings),
            len(verified_findings),
            len(filtered_hallucinations),
            deduplicated_count,
            scoring["risk_score"],
            scoring["risk_level"],
            scoring["requires_hitl"],
            [f.get("rule_id") or "UNMAPPED" for f in verified_findings],
        )
        return report

    # ==================== 输入参数严格校验 ====================

    @staticmethod
    def _validate_inputs(
        *,
        redacted_text: str,
        candidate_findings: list[dict[str, Any]],
        injection_result: dict[str, Any] | None,
        deterministic_results: list[dict[str, Any]] | None,
    ) -> None:
        """校验脱敏文本、候选列表及附加核对结果的数据结构合法性。"""
        if redacted_text is None or not isinstance(redacted_text, str) or not redacted_text.strip():
            logger.warning("Verifier复核被拒绝：redacted_text 为空或非字符串")
            raise VerifierError("待复核的脱敏合同文本（redacted_text）不能为空")

        if candidate_findings is None or not isinstance(candidate_findings, list):
            logger.warning("Verifier复核被拒绝：candidate_findings 不是列表")
            raise VerifierError("candidate_findings 必须为字典列表（list[dict]）")

        str_fields = (
            "finding_id",
            "finding_type",
            "clause_topic",
            "title",
            "severity",
            "rule_id",
            "citation",
            "quote",
            "description",
            "suggestion",
            "recommendation",
        )
        for idx, item in enumerate(candidate_findings):
            if not isinstance(item, dict):
                raise VerifierError(f"candidate_findings 第 {idx} 项必须为字典（dict）")
            if not item:
                raise VerifierError(f"candidate_findings 第 {idx} 项不能为空字典")

            for key in str_fields:
                val = item.get(key)
                if val is not None and not isinstance(val, str):
                    raise VerifierError(
                        f"candidate_findings 第 {idx} 项字段 '{key}' 必须为字符串或 None"
                    )

            for pos_key in ("start", "end"):
                pos_val = item.get(pos_key)
                if pos_val is not None and (isinstance(pos_val, bool) or not isinstance(pos_val, int)):
                    raise VerifierError(
                        f"candidate_findings 第 {idx} 项字段 '{pos_key}' 必须为整数或 None"
                    )

            has_meaningful_text = any(
                str(item.get(k) or "").strip()
                for k in ("title", "description", "suggestion", "recommendation", "quote")
            )
            if not has_meaningful_text:
                raise VerifierError(
                    f"candidate_findings 第 {idx} 项缺少有效的 title/suggestion/description/quote 内容"
                )

            sev = item.get("severity")
            if sev is not None and sev.strip() and sev.strip().lower() not in _SEVERITY_ALIASES:
                raise VerifierError(
                    f"candidate_findings 第 {idx} 项 severity='{sev}' 非法，仅支持 low/medium/high"
                )

        if injection_result is not None and not isinstance(injection_result, dict):
            raise VerifierError("injection_result 必须为字典（dict）或 None")

        if deterministic_results is not None:
            if not isinstance(deterministic_results, list) or any(
                not isinstance(entry, dict) for entry in deterministic_results
            ):
                raise VerifierError("deterministic_results 必须为字典列表（list[dict]）或 None")

    @staticmethod
    def _normalize_candidate(raw: dict[str, Any], index: int) -> dict[str, Any]:
        """标准化单条候选风险字段，兼容不同来源（LLM / Fallback / 外部构造）的键名差异。"""
        sev_raw = (raw.get("severity") or "medium").strip().lower()
        severity: RiskLevel = _SEVERITY_ALIASES.get(sev_raw, "medium")

        finding_type = (raw.get("finding_type") or "risky_clause").strip()
        title = (raw.get("title") or "").strip()
        description = (raw.get("description") or "").strip()
        suggestion = (raw.get("suggestion") or raw.get("recommendation") or "").strip()
        if not title:
            title = suggestion[:40] or description[:40] or f"候选合规风险 #{index}"

        raw_conf = raw.get("confidence")
        if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool):
            confidence = max(0.0, min(1.0, float(raw_conf)))
        else:
            confidence = 0.9

        return {
            "finding_id": (raw.get("finding_id") or f"VF-{index:02d}").strip(),
            "finding_type": finding_type,
            "clause_topic": (raw.get("clause_topic") or "").strip(),
            "title": title,
            "severity": severity,
            "rule_id": (raw.get("rule_id") or "").strip(),
            "citation": (raw.get("citation") or "").strip(),
            "quote": (raw.get("quote") or ""),
            "start": raw.get("start"),
            "end": raw.get("end"),
            "description": description,
            "suggestion": suggestion,
            "confidence": confidence,
        }

    # ==================== 1a. 防幻觉过滤（原文已存在该条款则拦截） ====================

    def _detect_already_present_hallucination(
        self,
        *,
        redacted_text: str,
        candidate: dict[str, Any],
    ) -> dict[str, Any] | None:
        """若候选风险声称“缺少某条款 / 建议补充某条款”，核查原文是否其实已写明该条款。"""
        ftype = candidate["finding_type"].lower()
        if ftype == "ambiguous_term":
            return None

        title_and_desc = f"{candidate['title']} {candidate['description']}".strip()
        full_claim_text = f"{title_and_desc} {candidate['suggestion']}".strip()

        is_explicit_missing_type = ftype in {"missing_clause", "missing", "omission", "clause_missing"}
        has_missing_cue = bool(_MISSING_CLAUSE_CLAIM_RE.search(full_claim_text))

        if not is_explicit_missing_type and not has_missing_cue:
            return None

        if not is_explicit_missing_type and _ACTIVE_VIOLATION_CLAIM_RE.search(title_and_desc):
            return None

        matched_curated_topic = False
        for spec in _CLAUSE_PRESENCE_SPECS:
            if candidate["clause_topic"] == spec.topic_key or spec.claim_pattern.search(full_claim_text):
                matched_curated_topic = True
                if (
                    spec.disqualifying_violation_pattern is not None
                    and spec.disqualifying_violation_pattern.search(redacted_text)
                ):
                    return None

                evidence_match = spec.evidence_pattern.search(redacted_text)
                if evidence_match is not None:
                    ev_start, ev_end = self._expand_evidence_window(
                        redacted_text, evidence_match.start(), evidence_match.end()
                    )
                    ev_snippet = redacted_text[ev_start:ev_end]
                    return {
                        "hallucination_type": "clause_already_present",
                        "detected_topic": spec.topic_key,
                        "evidence_quote": ev_snippet,
                        "evidence_start": ev_start,
                        "evidence_end": ev_end,
                        "filter_reason": (
                            f"防幻觉拦截：候选建议声称缺少或需补充「{spec.display_name}」，"
                            f"但经核对合同原文（字符区间 {ev_start}..{ev_end}）实际已包含该条款，故予以过滤。"
                        ),
                    }
                if spec.topic_key == "penalty_cap":
                    return None

        if matched_curated_topic:
            return None

        # 兜底通用条款主题提取（例如“缺少不可抗力条款”“建议补充知识产权条款”）
        dyn_match = _DYNAMIC_TOPIC_EXTRACT_RE.search(full_claim_text)
        if dyn_match:
            raw_topic = dyn_match.group("topic").strip()
            norm_topic = normalize_text(raw_topic)
            if len(norm_topic) >= 2 and norm_topic not in _GENERIC_TOPIC_STOPWORDS:
                norm_doc = normalize_text(redacted_text)
                pos = norm_doc.find(norm_topic)
                if pos >= 0:
                    prefix = norm_doc[max(0, pos - 4) : pos]
                    if not any(neg in prefix for neg in ("无", "不含", "免除", "放弃")):
                        raw_pos = redacted_text.find(raw_topic)
                        ev_start = max(0, raw_pos) if raw_pos >= 0 else 0
                        ev_end = (
                            min(len(redacted_text), raw_pos + len(raw_topic))
                            if raw_pos >= 0
                            else min(len(redacted_text), 30)
                        )
                        ev_start, ev_end = self._expand_evidence_window(redacted_text, ev_start, ev_end)
                        return {
                            "hallucination_type": "clause_already_present",
                            "detected_topic": norm_topic,
                            "evidence_quote": redacted_text[ev_start:ev_end],
                            "evidence_start": ev_start,
                            "evidence_end": ev_end,
                            "filter_reason": (
                                f"防幻觉拦截：候选建议提示补充「{raw_topic}条款」，"
                                f"但合同原文（字符区间 {ev_start}..{ev_end}）已存在相关约定，予以过滤。"
                            ),
                        }

        return None

    # ==================== 1b. 强化防误报过滤（拦截无原文依据的大模型泛报） ====================

    def _detect_ungrounded_false_positive(
        self,
        *,
        redacted_text: str,
        candidate: dict[str, Any],
    ) -> dict[str, Any] | None:
        """拦截真实大模型在干净合规合同上无依据凑数的典型误报（如无直接促销报 DPP3、已标明 ISO 币种仍报币种模糊等）。"""
        rule_id = candidate["rule_id"].strip().upper()
        ftype = candidate["finding_type"].strip().lower()
        title_and_desc = f"{candidate['title']} {candidate['description']}".strip()
        full_claim_text = f"{title_and_desc} {candidate['suggestion']}".strip()

        # 规则 1：原文明显无直接促销或违规变更用途表述（或仅明文“禁止用于直接促销”），却误报 PDPO-DPP3
        if rule_id == "PDPO-DPP3" or _DPP3_CLAIM_RE.search(full_claim_text):
            has_affirmative_dpp3_risk = False
            for m in _DPP3_TEXT_TRIGGER_RE.finditer(redacted_text):
                prefix = redacted_text[max(0, m.start() - 26) : m.start()]
                same_clause_prefix = re.split(r"[。；！？.!?\n]", prefix)[-1]
                if not _SAME_CLAUSE_PROHIBITION_RE.search(same_clause_prefix):
                    has_affirmative_dpp3_risk = True
                    break

            if not has_affirmative_dpp3_risk:
                ev_start, ev_end = 0, min(len(redacted_text), 40)
                return {
                    "hallucination_type": "ungrounded_false_positive",
                    "detected_topic": "pdpo_dpp3_no_direct_marketing",
                    "evidence_quote": redacted_text[ev_start:ev_end].strip(),
                    "evidence_start": ev_start,
                    "evidence_end": ev_end,
                    "filter_reason": (
                        "防误报拦截：候选风险援引 PDPO-DPP3（直接促销或未经同意变更个人资料用途），"
                        "但合同原文并无任何直接促销或违规第三方共享表述，予以过滤。"
                    ),
                }

        # 规则 2：原文已明确使用标准 ISO 币种（HKD/CNY/USD 等）且全文无模糊裸“元”或裸“$”，却泛报币种模糊风险
        is_currency_ambiguity_claim = (
            ftype == "ambiguous_term"
            or candidate["clause_topic"] == "explicit_currency"
            or (
                bool(_CURRENCY_AMBIGUITY_CLAIM_RE.search(full_claim_text))
                and not bool(_NON_CURRENCY_COMM02_CLAIM_RE.search(title_and_desc))
            )
        )
        if is_currency_ambiguity_claim:
            iso_match = _ISO_CURRENCY_CODE_RE.search(redacted_text)
            if iso_match is not None and not _has_bare_ambiguous_currency(redacted_text):
                ev_start, ev_end = self._expand_evidence_window(
                    redacted_text, iso_match.start(), iso_match.end()
                )
                return {
                    "hallucination_type": "ungrounded_false_positive",
                    "detected_topic": "currency_already_explicit_iso",
                    "evidence_quote": redacted_text[ev_start:ev_end],
                    "evidence_start": ev_start,
                    "evidence_end": ev_end,
                    "filter_reason": (
                        f"防误报拦截：候选风险声称结算币种模糊，但核对原文（字符区间 {ev_start}..{ev_end}）"
                        f"已明确采用标准 ISO 币种代码（{iso_match.group(0)}）且全文无模糊裸“元/$”表述，予以过滤。"
                    ),
                }

        # 规则 3：纯商事合同（全文无任何雇员/聘用/工时/薪金概念）被大模型强套《雇佣条例》468 或强积金条款
        if rule_id in {"HK-EO-468", "HK-MPF-EMPF"} and not _EMPLOYMENT_DOC_SIGNAL_RE.search(redacted_text):
            ev_start, ev_end = 0, min(len(redacted_text), 40)
            return {
                "hallucination_type": "ungrounded_false_positive",
                "detected_topic": "non_employment_contract",
                "evidence_quote": redacted_text[ev_start:ev_end].strip(),
                "evidence_start": ev_start,
                "evidence_end": ev_end,
                "filter_reason": (
                    f"防误报拦截：当前文档为纯商事协议，未涉及雇佣或劳务排班关系，不适用 {rule_id} 雇佣/强积金条款，予以过滤。"
                ),
            }

        # 规则 4：普通非 AI 商业合同被强套 PCPD Agentic AI 指引，或已明文“严禁跨境传输”却被误报 GBA-SCC 跨境违规
        if rule_id.startswith("PCPD-AGENT-") and not _AI_AGENT_DOC_SIGNAL_RE.search(redacted_text):
            ev_start, ev_end = 0, min(len(redacted_text), 40)
            return {
                "hallucination_type": "ungrounded_false_positive",
                "detected_topic": "non_ai_agent_contract",
                "evidence_quote": redacted_text[ev_start:ev_end].strip(),
                "evidence_start": ev_start,
                "evidence_end": ev_end,
                "filter_reason": (
                    f"防误报拦截：合同未涉及人工智能或自主代理决策系统，不适用 {rule_id} 指引要求，予以过滤。"
                ),
            }

        if rule_id.startswith("GBA-SCC-"):
            ban_match = _EXPLICIT_CROSS_BORDER_BAN_RE.search(redacted_text)
            if ban_match is not None and not _AFFIRMATIVE_CROSS_BORDER_RE.search(redacted_text):
                ev_start, ev_end = self._expand_evidence_window(
                    redacted_text, ban_match.start(), ban_match.end()
                )
                return {
                    "hallucination_type": "ungrounded_false_positive",
                    "detected_topic": "cross_border_explicitly_prohibited",
                    "evidence_quote": redacted_text[ev_start:ev_end],
                    "evidence_start": ev_start,
                    "evidence_end": ev_end,
                    "filter_reason": (
                        f"防误报拦截：合同原文（字符区间 {ev_start}..{ev_end}）已明文禁止个人资料跨境传输，不构成 {rule_id} 违规，予以过滤。"
                    ),
                }

        return None

    @staticmethod
    def _expand_evidence_window(text: str, start: int, end: int, max_pad: int = 45) -> tuple[int, int]:
        """将命中的证据关键词向左右扩展至最近的分句边界，方便审计展示。"""
        s = start
        left_bound = max(0, start - max_pad)
        while s > left_bound and text[s - 1] not in "。；！？!?\n\r":
            s -= 1

        e = end
        right_bound = min(len(text), end + max_pad)
        while e < right_bound and text[e] not in "。；！？!?\n\r":
            e += 1
        if e < len(text) and text[e] in "。！？!?":
            e += 1

        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        return (s, e)

    # ==================== 2. 3 级原文锚点（quote + [start, end]）回填引擎 ====================

    def _verify_and_anchor_quote(
        self,
        *,
        redacted_text: str,
        candidate: dict[str, Any],
        doc_skeleton: str,
        skel_to_raw: list[int],
        doc_clauses: list[tuple[int, int, str]],
    ) -> dict[str, Any]:
        """执行 3 级原文坐标回填，最大限度消除 `start=None` 并对纯虚构引用做降置信度预警。

        - 第 1 级：精确子串匹配（含剥离外层多余引号/书名号）；
        - 第 2 级：忽略空白/换行/全半角标点/千分位/繁简差异及中间省略号的字符骨架映射回填；
        - 第 3 级：按条款/句子切分原文，结合 `quote`、`title` 与 `rule_id` 关键词计算最高重合分句回填 `[start, end]`。
        """
        item = dict(candidate)
        raw_quote = item["quote"]
        stripped_quote = raw_quote.strip()
        is_global_missing = item["finding_type"].lower() in {
            "missing_clause",
            "missing",
            "omission",
            "clause_missing",
        }
        base_conf = float(item.get("confidence", 0.9))

        # -------------------- 第 1 级：精确偏移校验与精确子串匹配 --------------------
        start = item.get("start")
        end = item.get("end")
        if (
            stripped_quote
            and isinstance(start, int)
            and isinstance(end, int)
            and 0 <= start < end <= len(redacted_text)
            and redacted_text[start:end] == raw_quote
        ):
            item["anchor_verified"] = True
            item["anchor_tier"] = "tier1_exact"
            item["confidence"] = round(max(base_conf, 0.95), 2)
            item["anchor_note"] = "第1级精确偏移匹配"
            return item

        if stripped_quote:
            unwrapped_quote = stripped_quote.strip("「」『』“”\"'‘’").strip()
            for probe in (raw_quote, stripped_quote, unwrapped_quote):
                if not probe:
                    continue
                exact_idx = redacted_text.find(probe)
                if exact_idx >= 0:
                    item["quote"] = probe
                    item["start"] = exact_idx
                    item["end"] = exact_idx + len(probe)
                    item["anchor_verified"] = True
                    item["anchor_tier"] = "tier1_exact"
                    item["confidence"] = round(max(base_conf, 0.92), 2)
                    item["anchor_note"] = "第1级精确子串匹配并补全字符区间"
                    return item

            # -------------------- 第 2 级：忽略空白/换行/全半角标点/繁简与省略号骨架映射 --------------------
            tier2_span = self._match_via_skeleton(
                redacted_text=redacted_text,
                raw_quote=stripped_quote,
                doc_skeleton=doc_skeleton,
                skel_to_raw=skel_to_raw,
            )
            if tier2_span is not None:
                m_start, m_end = tier2_span
                item["quote"] = redacted_text[m_start:m_end]
                item["start"] = m_start
                item["end"] = m_end
                item["anchor_verified"] = True
                item["anchor_tier"] = "tier2_normalized"
                item["confidence"] = round(min(max(base_conf, 0.88), 0.92), 2)
                item["anchor_note"] = "第2级忽略空白/换行/全半角标点与繁简差异映射还原原文区间"
                return item

            # -------------------- 第 3 级：针对轻度改写 quote 的分句重合度匹配回填 --------------------
            tier3_span = self._match_best_clause_by_overlap(
                candidate=item,
                stripped_quote=stripped_quote,
                doc_clauses=doc_clauses,
            )
            if tier3_span is not None:
                c_start, c_end = tier3_span
                item["quote"] = redacted_text[c_start:c_end]
                item["start"] = c_start
                item["end"] = c_end
                item["anchor_verified"] = True
                item["anchor_tier"] = "tier3_clause_similarity"
                item["confidence"] = round(min(base_conf, 0.82), 2)
                item["anchor_note"] = "第3级分句关键词重合度回填（大模型 quote 存在轻度改写，已对齐至最匹配原文条款）"
                return item

            # 三级均未命中（确属与原文无关的虚构引用）
            item["start"] = None
            item["end"] = None
            item["anchor_verified"] = False
            item["anchor_tier"] = "unanchored"
            if is_global_missing:
                item["confidence"] = round(min(base_conf, 0.80), 2)
                item["anchor_note"] = "全局缺漏条款，附带描述片段未在原文逐字出现"
            else:
                item["confidence"] = round(min(base_conf, 0.45), 2)
                item["anchor_note"] = (
                    "警告：原文中未找到对应 quote 片段且非全局缺漏项，已显著调低置信度，请人工复核原文"
                )
            return item

        # -------------------- quote 为空时的处理 --------------------
        if not is_global_missing:
            tier3_empty_quote_span = self._match_best_clause_by_overlap(
                candidate=item,
                stripped_quote="",
                doc_clauses=doc_clauses,
            )
            if tier3_empty_quote_span is not None:
                c_start, c_end = tier3_empty_quote_span
                item["quote"] = redacted_text[c_start:c_end]
                item["start"] = c_start
                item["end"] = c_end
                item["anchor_verified"] = True
                item["anchor_tier"] = "tier3_clause_similarity"
                item["confidence"] = round(min(base_conf, 0.78), 2)
                item["anchor_note"] = "第3级依据标题与法规关键词自动定位回填原文条款区间"
                return item

        item["quote"] = ""
        item["start"] = None
        item["end"] = None
        item["anchor_tier"] = "global_missing" if is_global_missing else "unanchored"
        if is_global_missing:
            item["anchor_verified"] = True
            item["confidence"] = round(min(base_conf, 0.85), 2)
            item["anchor_note"] = "全局缺漏条款（无直接原文对应段落）"
        else:
            item["anchor_verified"] = False
            item["confidence"] = round(min(base_conf, 0.50), 2)
            item["anchor_note"] = "未提供原文 quote 片段且非全局缺漏项，已调低置信度"
        return item

    @staticmethod
    def _match_via_skeleton(
        *,
        redacted_text: str,
        raw_quote: str,
        doc_skeleton: str,
        skel_to_raw: list[int],
    ) -> tuple[int, int] | None:
        """在忽略空白、换行、全半角标点及繁简差异的骨架上匹配 `raw_quote`（兼容中间带 `...`/`……` 省略号）。"""
        if not doc_skeleton:
            return None

        quote_skel, _ = _build_char_skeleton(raw_quote)
        if len(quote_skel) >= 4:
            pos = doc_skeleton.find(quote_skel)
            if pos >= 0:
                raw_start = skel_to_raw[pos]
                raw_end = skel_to_raw[pos + len(quote_skel) - 1] + 1
                return _polish_matched_span(redacted_text, raw_start, raw_end, raw_quote)

        # 处理大模型在长句引用中间插入 `...` 或 `……` 省略号的情形
        parts = [p.strip() for p in _ELLIPSIS_SPLIT_RE.split(raw_quote) if p.strip()]
        if len(parts) >= 2:
            head_skel, _ = _build_char_skeleton(parts[0])
            tail_skel, _ = _build_char_skeleton(parts[-1])
            if len(head_skel) >= 3 and len(tail_skel) >= 3:
                h_pos = doc_skeleton.find(head_skel)
                while h_pos >= 0:
                    t_pos = doc_skeleton.find(tail_skel, h_pos + len(head_skel))
                    if t_pos < 0:
                        break
                    raw_start = skel_to_raw[h_pos]
                    raw_end = skel_to_raw[t_pos + len(tail_skel) - 1] + 1
                    if 0 < (raw_end - raw_start) <= 450:
                        return _polish_matched_span(redacted_text, raw_start, raw_end, raw_quote)
                    h_pos = doc_skeleton.find(head_skel, h_pos + 1)

        return None

    def _match_best_clause_by_overlap(
        self,
        *,
        candidate: dict[str, Any],
        stripped_quote: str,
        doc_clauses: list[tuple[int, int, str]],
    ) -> tuple[int, int] | None:
        """第 3 级回退：结合 `quote`、`title` 与 `rule_id` 领域关键词在分句中检索最高重合度条款。"""
        if not doc_clauses:
            return None

        quote_grams = _extract_similarity_ngrams(stripped_quote) if stripped_quote else set()
        quote_tokens = set(self._rag.tokenize(stripped_quote)) if stripped_quote else set()

        clean_title = _TITLE_FILLER_RE.sub("", candidate["title"])
        title_tokens = set(self._rag.tokenize(clean_title or candidate["title"]))

        rule_id = candidate["rule_id"].strip()
        rule_kw_tokens: set[str] = set()
        if rule_id and rule_id in self._rules_by_id:
            for kw in self._rules_by_id[rule_id].get("keywords", ()):
                rule_kw_tokens.update(self._rag.tokenize(str(kw)))

        best_score = 0.0
        best_span: tuple[int, int] | None = None

        for seg_start, seg_end, seg_text in doc_clauses:
            seg_grams = _extract_similarity_ngrams(seg_text)
            if not seg_grams:
                continue
            seg_tokens = set(self._rag.tokenize(seg_text))

            if quote_grams:
                matched_grams = quote_grams & seg_grams
                matched_q_tokens = quote_tokens & seg_tokens
                matched_ctx_tokens = (title_tokens | rule_kw_tokens) & seg_tokens

                q_recall = len(matched_grams) / len(quote_grams)
                q_dice = (2.0 * len(matched_grams)) / (len(quote_grams) + len(seg_grams))
                ctx_bonus = 0.06 * min(4, len(matched_q_tokens) + len(matched_ctx_tokens))
                score = 0.55 * q_recall + 0.45 * q_dice + ctx_bonus

                # 严格要求改写 quote 自身与目标分句具备实质词组/词元重合，防止纯虚构 quote 误挂到无关条款
                is_qualified = (len(matched_grams) >= 2 and q_recall >= 0.24 and score >= 0.26) or (
                    len(matched_q_tokens) >= 2 and q_recall >= 0.16 and score >= 0.24
                )
                if is_qualified and score > best_score:
                    best_score = score
                    best_span = (seg_start, seg_end)
            else:
                # quote 为空但有明确 rule_id 与风险标题时，要求同时命中标题核心词与法规关键词
                if not rule_kw_tokens or not title_tokens:
                    continue
                t_hits = title_tokens & seg_tokens
                r_hits = rule_kw_tokens & seg_tokens
                if len(t_hits) >= 1 and len(r_hits) >= 2:
                    score = 0.20 * len(t_hits) + 0.15 * len(r_hits)
                    if score >= 0.50 and score > best_score:
                        best_score = score
                        best_span = (seg_start, seg_end)

        return best_span

    # ==================== 3. 香港法规出处（citation）自动兜底 ====================

    def _ensure_citation(self, candidate: dict[str, Any]) -> dict[str, Any]:
        """若风险项缺少有效 `citation` 或 `rule_id`，自动结合 `HKComplianceRAG` 检索补齐香港法规出处。"""
        item = dict(candidate)
        raw_citation = item["citation"].strip()
        rule_id = item["rule_id"].strip()

        if raw_citation and raw_citation.lower() not in _PLACEHOLDER_CITATIONS:
            if not rule_id:
                query = f"{item['title']} {raw_citation}".strip()
                if query:
                    hits = self._rag.search(query, top_k=1)
                    if hits:
                        item["rule_id"] = hits[0]["rule_id"]
            item["citation_source"] = "original"
            return item

        if rule_id and rule_id in self._rules_by_id:
            item["citation"] = self._rules_by_id[rule_id]["citation"]
            item["citation_source"] = "rag_rule_id"
            return item

        search_parts = [
            item["title"],
            item["description"],
            item["suggestion"],
            item["quote"],
        ]
        search_query = " ".join(part for part in search_parts if part).strip()
        if search_query:
            rag_hits = self._rag.search(search_query, top_k=1)
            if rag_hits:
                top_hit = rag_hits[0]
                item["citation"] = top_hit["citation"]
                if not rule_id:
                    item["rule_id"] = top_hit["rule_id"]
                item["citation_source"] = "rag_search"
                return item

        item["citation"] = DEFAULT_FALLBACK_CITATION
        item["citation_source"] = "default_fallback"
        return item

    # ==================== 4. 同法规（rule_id）重复风险卡片合并去重 ====================

    def _deduplicate_findings(
        self,
        findings: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], int]:
        """合并同一 `rule_id` 且原文区间重叠（或标题/主题高度相似、含无锚点重复）的多张候选卡片。

        合并准则：保留严重度更高、具备精确原文 `[start, end]` 锚点、置信度与证据更完整的一条，
        并自动吸收被合并卡片中非空的补充出处或修改建议。
        """
        if len(findings) <= 1:
            return findings, 0

        merged_list: list[dict[str, Any]] = []
        dedup_count = 0

        for candidate in findings:
            matched_idx: int | None = None
            for idx, existing in enumerate(merged_list):
                if self._should_merge_pair(existing, candidate):
                    matched_idx = idx
                    break

            if matched_idx is None:
                merged_list.append(candidate)
            else:
                merged_list[matched_idx] = self._merge_finding_pair(
                    merged_list[matched_idx], candidate
                )
                dedup_count += 1

        if dedup_count > 0:
            logger.info(
                "Verifier已完成同法规重复卡片合并 before=%d after=%d merged_duplicates=%d",
                len(findings),
                len(merged_list),
                dedup_count,
            )

        return merged_list, dedup_count

    def _should_merge_pair(self, a: dict[str, Any], b: dict[str, Any]) -> bool:
        """判断两张候选风险卡片是否属于需要合并的重复项。"""
        rule_a = (a.get("rule_id") or "").strip().upper()
        rule_b = (b.get("rule_id") or "").strip().upper()

        start_a, end_a = a.get("start"), a.get("end")
        start_b, end_b = b.get("start"), b.get("end")
        both_anchored = (
            isinstance(start_a, int)
            and isinstance(end_a, int)
            and isinstance(start_b, int)
            and isinstance(end_b, int)
        )
        spans_overlap = bool(
            both_anchored and max(start_a, start_b) < min(end_a, end_b)  # type: ignore[type-var]
        )

        # 未映射 rule_id 时，仅当原文区间重叠且标题高度相似才合并
        if not rule_a or not rule_b:
            if not rule_a and not rule_b and spans_overlap:
                return _compute_title_similarity(a["title"], b["title"]) >= 0.55
            return False

        if rule_a != rule_b:
            return False

        # 若双方显式标注了不同的细粒度 clause_topic（例如离线规则引擎的“币种模糊”与“违约金上限”共用 HK-COMM-02）且区间不重叠，保留两条独立风险
        topic_a = (a.get("clause_topic") or "").strip()
        topic_b = (b.get("clause_topic") or "").strip()
        if topic_a and topic_b and topic_a != topic_b and not spans_overlap:
            return False

        # 条件 1：同 rule_id 且原文区间重叠或紧邻
        if spans_overlap:
            return True

        # 条件 2：同 rule_id 且具有相同细粒度 clause_topic
        if topic_a and topic_a == topic_b:
            return True

        # 条件 3：同 rule_id 且至少一方无原文坐标锚点（如大模型同时输出一张全局缺漏卡与一张具体条款卡，或两张全局卡）
        if start_a is None or start_b is None:
            return True

        # 条件 4：同 rule_id 且标题语义/词组高度相似（或共享核心合规领域词元）
        if _compute_title_similarity(a["title"], b["title"]) >= 0.30:
            return True

        clean_tokens_a = set(self._rag.tokenize(_TITLE_FILLER_RE.sub("", a["title"])))
        clean_tokens_b = set(self._rag.tokenize(_TITLE_FILLER_RE.sub("", b["title"])))
        if clean_tokens_a and clean_tokens_b and (clean_tokens_a & clean_tokens_b):
            return True

        return False

    @staticmethod
    def _finding_quality_key(item: dict[str, Any]) -> tuple[int, int, float, int, int, int]:
        """评估单张风险卡片的保留优先级：严重度更高 > 已精确锚定原文 > 置信度更高 > 引用与说明更完整。"""
        sev_rank = _SEVERITY_RANK.get(str(item.get("severity", "medium")).lower(), 2)
        has_valid_anchor = int(
            bool(item.get("anchor_verified"))
            and isinstance(item.get("start"), int)
            and isinstance(item.get("end"), int)
        )
        conf = float(item.get("confidence", 0.0))
        quote_len = len((item.get("quote") or "").strip())
        has_citation = int(bool((item.get("citation") or "").strip()))
        detail_len = len((item.get("description") or "").strip()) + len(
            (item.get("suggestion") or "").strip()
        )
        return (sev_rank, has_valid_anchor, conf, quote_len, has_citation, detail_len)

    @classmethod
    def _merge_finding_pair(cls, first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
        """合并两张同法规重复卡片，保留更优主卡并吸收副卡缺失的说明或建议字段。"""
        if cls._finding_quality_key(second) > cls._finding_quality_key(first):
            winner, loser = dict(second), first
        else:
            winner, loser = dict(first), second

        # 若胜出卡虽严重度更高但无锚点，而副卡拥有合法原文锚点区间，把副卡的精确锚点继承过来以支持前端点击高亮
        if (
            (winner.get("start") is None or winner.get("end") is None)
            and isinstance(loser.get("start"), int)
            and isinstance(loser.get("end"), int)
        ):
            winner["quote"] = loser["quote"]
            winner["start"] = loser["start"]
            winner["end"] = loser["end"]
            winner["anchor_verified"] = loser.get("anchor_verified", True)
            winner["anchor_tier"] = loser.get("anchor_tier", "inherited_from_duplicate")
            winner["anchor_note"] = loser.get("anchor_note", "合并同法规卡片并继承精确原文区间")

        for text_key in ("description", "suggestion", "citation", "clause_topic"):
            if not (winner.get(text_key) or "").strip() and (loser.get(text_key) or "").strip():
                winner[text_key] = loser[text_key]

        prev_merged = int(first.get("merged_count", 1)) + int(second.get("merged_count", 1))
        winner["merged_count"] = prev_merged
        return winner

    # ==================== 5. 确定性加权风险评分与 HITL 熔断 ====================

    def _compute_score_and_hitl(
        self,
        *,
        verified_findings: list[dict[str, Any]],
        injection_result: dict[str, Any] | None,
        deterministic_results: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        """综合复核风险、提示词注入检测与确定性工具核对结果计算 0–100 风险分与 HITL 熔断标记。"""
        high_findings = [f for f in verified_findings if f["severity"] == "high"]
        medium_findings = [f for f in verified_findings if f["severity"] == "medium"]
        low_findings = [f for f in verified_findings if f["severity"] == "low"]

        score_float = 0.0
        hitl_reasons: list[str] = []

        if high_findings:
            first_conf = max(0.75, float(high_findings[0].get("confidence", 0.9)))
            score_float += max(60.0, 66.0 * first_conf)
            for extra_high in high_findings[1:]:
                score_float += 15.0 * max(0.6, float(extra_high.get("confidence", 0.9)))
            hitl_reasons.append(f"命中 {len(high_findings)} 项高风险合规条款（high severity）")

        for idx, med in enumerate(medium_findings):
            base_med = 38.0 if (not high_findings and idx == 0) else 18.0
            score_float += base_med * max(0.65, float(med.get("confidence", 0.9)))

        for low in low_findings:
            score_float += 8.0 * max(0.6, float(low.get("confidence", 0.9)))

        injection_blocked = False
        if injection_result:
            inj_blocked = bool(injection_result.get("blocked", False))
            inj_level = str(injection_result.get("risk_level", "none")).lower()
            if inj_blocked or inj_level == "high":
                injection_blocked = True
                score_float = max(score_float + 45.0, 88.0)
                hitl_reasons.append("检测到高危文档层提示词注入攻击（Prompt Injection Blocked）")
            elif inj_level == "medium":
                score_float = max(score_float + 18.0, 35.0)

        det_failure_count = 0
        det_has_high_failure = False
        if deterministic_results:
            for det_item in deterministic_results:
                is_failed, det_sev = self._inspect_deterministic_item(det_item)
                if is_failed:
                    det_failure_count += 1
                    if det_sev == "high":
                        det_has_high_failure = True
                        score_float = max(score_float + 28.0, 68.0)
                    else:
                        score_float = max(score_float + 18.0, 40.0)

        if det_failure_count > 0:
            hitl_reasons.append(f"确定性合规核对存在 {det_failure_count} 项未通过（Deterministic Check Failed）")

        risk_score = min(100, max(0, int(round(score_float))))

        if risk_score >= 60 or high_findings or injection_blocked or det_has_high_failure:
            risk_level: RiskLevel = "high"
            risk_score = max(risk_score, 60)
        elif risk_score >= 30 or det_failure_count > 0:
            risk_level = "medium"
            risk_score = max(risk_score, 30)
        else:
            risk_level = "low"

        requires_hitl = bool(
            high_findings
            or injection_blocked
            or det_failure_count > 0
            or risk_level == "high"
        )
        if requires_hitl and not hitl_reasons:
            hitl_reasons.append(f"综合加权风险分达到高风险阈值（risk_score={risk_score}）")

        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "requires_hitl": requires_hitl,
            "hitl_reasons": hitl_reasons,
            "high_count": len(high_findings),
            "medium_count": len(medium_findings),
            "low_count": len(low_findings),
            "deterministic_failure_count": det_failure_count,
            "injection_blocked": injection_blocked,
        }

    @staticmethod
    def _inspect_deterministic_item(item: dict[str, Any]) -> tuple[bool, RiskLevel]:
        """兼容解析确定性核对工具输出字典，判断是否核对未通过及其严重程度。"""
        pass_flags = ("passed", "valid", "is_valid", "ok", "matched", "compliant")
        for flag in pass_flags:
            if flag in item and isinstance(item[flag], bool):
                if item[flag] is True:
                    return (False, "low")
                sev = _SEVERITY_ALIASES.get(
                    str(item.get("severity") or item.get("risk_level") or "high").lower(),
                    "high",
                )
                return (True, sev)

        status_str = str(item.get("status") or "").strip().lower()
        if status_str in {"pass", "passed", "ok", "valid", "compliant", "clean", "none"}:
            return (False, "low")
        if status_str in {"fail", "failed", "error", "mismatch", "invalid", "violation", "blocked", "risk"}:
            sev = _SEVERITY_ALIASES.get(
                str(item.get("severity") or item.get("risk_level") or "high").lower(),
                "high",
            )
            return (True, sev)

        if item.get("blocked") is True or item.get("mismatch") is True or item.get("has_error") is True:
            return (True, "high")

        raw_sev = str(item.get("severity") or item.get("risk_level") or "").strip().lower()
        if raw_sev in {"high", "critical"}:
            return (True, "high")
        if raw_sev == "medium":
            return (True, "medium")

        return (False, "low")

    @staticmethod
    def _build_summary(
        *,
        verified_findings: list[dict[str, Any]],
        filtered_hallucinations: list[dict[str, Any]],
        deduplicated_count: int,
        risk_score: int,
        risk_level: RiskLevel,
        requires_hitl: bool,
        hitl_reasons: list[str],
    ) -> str:
        """生成可读的中文复核摘要报告。"""
        level_cn = {"low": "低风险", "medium": "中风险", "high": "高风险"}[risk_level]
        parts: list[str] = [
            f"经 Verifier 独立复核，当前文档综合风险评分为 {risk_score}/100（{level_cn}），"
            f"确认有效合规风险 {len(verified_findings)} 项。"
        ]
        if filtered_hallucinations:
            parts.append(
                f"已自动拦截并过滤 {len(filtered_hallucinations)} 条大模型幻觉或无依据误报建议。"
            )
        if deduplicated_count > 0:
            parts.append(f"已自动合并 {deduplicated_count} 条同法规重复风险卡片。")
        if requires_hitl:
            reason_str = "；".join(hitl_reasons)
            parts.append(
                f"【HITL 人工审批熔断已触发】依据香港私隐专员公署《代理式人工智能指引》（PCPD-AGENT-03），"
                f"因{reason_str}，严禁全自动放行，必须转交合规法务人员复核确认。"
            )
        else:
            parts.append("未触发高危红线或人工审批熔断，可按标准合规流程跟进。")
        return "".join(parts)
