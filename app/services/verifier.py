"""合规审查独立复核模块（ComplianceVerifier：防幻觉过滤 + 原文锚点校准 + 法规出处兜底 + 加权评分与 HITL 熔断）。

核心职责：
1. 防幻觉过滤（Anti-Hallucination）：识别候选结果中“建议补充某缺失条款”的条目，自动回查脱敏合同原文；
   若原文实际已包含该有效条款（如已写明保密条款、强积金/eMPF 供款、跨境单独同意、违约金上限等），
   则将该条拦截并移入 `filtered_hallucinations`，附带原文证据位置与过滤原因。
2. 原文锚点校验（Quote Grounding）：核验保留风险的 `quote` 是否真实存在于 `redacted_text` 并补全精确 `start`/`end`；
   若原文找不到对应片段且非全局缺漏项，自动调低置信度并添加核验警告说明。
3. 法规出处兜底（Citation Backfill）：对缺少 `citation` 的风险项，自动调用 `HKComplianceRAG` 补齐香港法规出处。
4. 确定性加权风险分与 HITL 熔断：综合复核风险、提示词注入检测结果与确定性核验结果计算 `risk_score`（0–100）
   及 `risk_level`（`low`/`medium`/`high`）；凡命中高风险项、注入拦截或确定性核对不通过，强制置 `requires_hitl=True`。

安全约束：标准 logging 仅输出数量统计、风险分值、风险等级与规则 ID，严禁输出任何合同原文片段。
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import re
from typing import Any, Literal

from app.services.rag import HKComplianceRAG, normalize_text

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

# 候选风险明确在指摘“现有条款违法/违规/无效/畸高”的特征（此时并非声称条款不存在，不应按“缺失条款幻觉”误过滤）
_ACTIVE_VIOLATION_CLAIM_RE = re.compile(
    r"(?:违规|違規|违法|違法|非法|无效|無效|畸高|过高|過高|过度收集|過度收集|"
    r"无限期保留|無限期保留|永久保留|拆散工时|拆散工時|放弃强积金|放棄強積金|"
    r"免除强积金|免除強積金|不设上限|不設上限|无限连带|無限連帶|"
    r"\bunlawful\b|\billegal\b|\bexcessive\b|\bindefinite\s+retention\b|\bwaive\s+mpf\b)",
    re.IGNORECASE,
)

# 通用“缺少/建议补充 <主题> 条款”动态提取正则（兜底自定义条款主题，如“不可抗力条款”“知识产权条款”）
_DYNAMIC_TOPIC_EXTRACT_RE = re.compile(
    r"(?:缺少|缺失|未约定|未約定|未包含|遗漏|遺漏|建议补充|建議補充|建议新增|建議新增|建议增加|建議增加|请补充|請補充)"
    r"\s*[「『“\"']?(?P<topic>[\u4e00-\u9fff]{2,10}?)(?:条款|條款|约定|約定|规定|規定|机制|機制|义务|義務)[」』”\"']?"
)
_GENERIC_TOPIC_STOPWORDS: frozenset[str] = frozenset(
    {"相关", "有关", "上述", "以下", "明确", "具体", "必要", "相应", "合法", "合规", "完整", "详细", "书面", "本合同", "该合同"}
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


# 11 类高频港深商业/开户/雇佣条款的防幻觉核验矩阵（注意细粒度条款如“违约金上限”排在泛化“违约条款”之前）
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
            r"商业秘密|商業秘密|严守机密|嚴守機密|负有保密|負有保密|"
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
            r"(?:期满|期滿|终止|終止|目的达成|目的達成)后[^。；\n]{0,25}(?:删除|刪除|销毁|銷毀|匿名化)|"
            r"\bretention\s+period\b)",
            re.IGNORECASE,
        ),
        disqualifying_violation_pattern=re.compile(
            r"(?:无限期|無限期|永久保留|永久保存|永久存储|永久存儲|不予删除|不予刪除|不予销毁|不予銷毀|\bindefinitely\b|\bpermanently\b)",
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


class ComplianceVerifier:
    """独立合规审查复核层：执行防幻觉过滤、原文锚点定位、法规出处补全与确定性风险评分熔断。"""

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

        verified_findings: list[dict[str, Any]] = []
        filtered_hallucinations: list[dict[str, Any]] = []

        for idx, raw_item in enumerate(candidate_findings, start=1):
            normalized_item = self._normalize_candidate(raw_item, idx)

            # 1. 核心防幻觉过滤：若声称“缺少/建议补充某条款”，回查原文是否其实已经写明
            hallucination_info = self._detect_already_present_hallucination(
                redacted_text=redacted_text,
                candidate=normalized_item,
            )
            if hallucination_info is not None:
                filtered_entry = dict(normalized_item)
                filtered_entry.update(hallucination_info)
                filtered_hallucinations.append(filtered_entry)
                continue

            # 2. 原文锚点校验与精确 start/end 补全
            anchored_item = self._verify_and_anchor_quote(
                redacted_text=redacted_text,
                candidate=normalized_item,
            )

            # 3. 香港法规出处（citation）自动兜底补齐
            completed_item = self._ensure_citation(anchored_item)
            verified_findings.append(completed_item)

        # 4. 计算确定性加权风险分（0–100）、风险等级与人工审批（HITL）熔断标记
        scoring = self._compute_score_and_hitl(
            verified_findings=verified_findings,
            injection_result=injection_result,
            deterministic_results=deterministic_results,
        )

        summary = self._build_summary(
            verified_findings=verified_findings,
            filtered_hallucinations=filtered_hallucinations,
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
                "high_count": scoring["high_count"],
                "medium_count": scoring["medium_count"],
                "low_count": scoring["low_count"],
                "deterministic_failure_count": scoring["deterministic_failure_count"],
                "injection_blocked": scoring["injection_blocked"],
            },
        }

        # 安全日志约束：仅记录数量、分数、风险级别与公开规则编号，绝不打印合同原文
        logger.info(
            "Verifier复核完成 candidates=%d verified=%d filtered_hallucinations=%d "
            "risk_score=%d risk_level=%s requires_hitl=%s verified_rules=%s",
            len(candidate_findings),
            len(verified_findings),
            len(filtered_hallucinations),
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

    # ==================== 1. 防幻觉过滤（原文已存在该条款则拦截） ====================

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

        # 若非显式 missing_clause，且标题/描述正在指摘原文某段已存在的违法条款（如“违规放弃强积金”“无限期保留”），属于实存违规而非缺漏幻觉
        if not is_explicit_missing_type and _ACTIVE_VIOLATION_CLAIM_RE.search(title_and_desc):
            return None

        # 优先匹配 11 类高精港深合规条款存在性矩阵
        matched_curated_topic = False
        for spec in _CLAUSE_PRESENCE_SPECS:
            if candidate["clause_topic"] == spec.topic_key or spec.claim_pattern.search(full_claim_text):
                matched_curated_topic = True
                if (
                    spec.disqualifying_violation_pattern is not None
                    and spec.disqualifying_violation_pattern.search(redacted_text)
                ):
                    # 原文虽然出现了关键词，但属于违规免除/违法条款（例如“放弃强积金”），绝不能误判为已合规具备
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
                    # 排除原文写的是“无<主题>”“不含<主题>”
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

    # ==================== 2. 原文锚点（quote + start/end）核验 ====================

    @staticmethod
    def _verify_and_anchor_quote(
        *,
        redacted_text: str,
        candidate: dict[str, Any],
    ) -> dict[str, Any]:
        """校验 `quote` 是否真实存在于 `redacted_text`，自动补全精确 `start`/`end` 并调整置信度。"""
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

        # 情形 A：候选本身带了精确合法的 start/end 且与原文切片一致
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
            item["confidence"] = round(max(base_conf, 0.95), 2)
            item["anchor_note"] = "原文锚点精确匹配"
            return item

        # 情形 B：在原文中执行精确子串查找或空白容错查找，补全 start/end
        if stripped_quote:
            exact_idx = redacted_text.find(raw_quote) if raw_quote else -1
            if exact_idx >= 0:
                item["start"] = exact_idx
                item["end"] = exact_idx + len(raw_quote)
                item["anchor_verified"] = True
                item["confidence"] = round(max(base_conf, 0.92), 2)
                item["anchor_note"] = "已定位并补全原文精确字符区间"
                return item

            stripped_idx = redacted_text.find(stripped_quote)
            if stripped_idx >= 0:
                item["quote"] = stripped_quote
                item["start"] = stripped_idx
                item["end"] = stripped_idx + len(stripped_quote)
                item["anchor_verified"] = True
                item["confidence"] = round(max(base_conf, 0.92), 2)
                item["anchor_note"] = "已定位并补全原文精确字符区间"
                return item

            # 空白/换行差异容错匹配（应对大模型将换行折叠为空格的情形）
            tokens = [re.escape(part) for part in re.split(r"\s+", stripped_quote) if part]
            if len(tokens) >= 2 or (len(tokens) == 1 and len(stripped_quote) >= 4):
                flex_re = re.compile(r"\s*".join(tokens))
                flex_match = flex_re.search(redacted_text)
                if flex_match is not None:
                    m_start, m_end = flex_match.start(), flex_match.end()
                    item["quote"] = redacted_text[m_start:m_end]
                    item["start"] = m_start
                    item["end"] = m_end
                    item["anchor_verified"] = True
                    item["confidence"] = round(min(base_conf, 0.88), 2)
                    item["anchor_note"] = "已通过空白容错匹配还原原文字符区间"
                    return item

            # 原文中找不到该 quote
            item["start"] = None
            item["end"] = None
            item["anchor_verified"] = False
            if is_global_missing:
                item["confidence"] = round(min(base_conf, 0.80), 2)
                item["anchor_note"] = "全局缺漏条款，附带描述片段未在原文逐字出现"
            else:
                item["confidence"] = round(min(base_conf, 0.45), 2)
                item["anchor_note"] = (
                    "警告：原文中未找到对应 quote 片段且非全局缺漏项，已显著调低置信度，请人工复核原文"
                )
            return item

        # 情形 C：quote 为空
        item["quote"] = ""
        item["start"] = None
        item["end"] = None
        if is_global_missing:
            item["anchor_verified"] = True
            item["confidence"] = round(min(base_conf, 0.85), 2)
            item["anchor_note"] = "全局缺漏条款（无直接原文对应段落）"
        else:
            item["anchor_verified"] = False
            item["confidence"] = round(min(base_conf, 0.50), 2)
            item["anchor_note"] = "未提供原文 quote 片段且非全局缺漏项，已调低置信度"
        return item

    # ==================== 3. 香港法规出处（citation）自动兜底 ====================

    def _ensure_citation(self, candidate: dict[str, Any]) -> dict[str, Any]:
        """若风险项缺少有效 `citation`，自动结合 `rule_id` 或 `HKComplianceRAG` 检索补齐香港法规出处。"""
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

        # 优先按已知 rule_id 精确查表补齐
        if rule_id and rule_id in self._rules_by_id:
            item["citation"] = self._rules_by_id[rule_id]["citation"]
            item["citation_source"] = "rag_rule_id"
            return item

        # 调用 Day 2 HKComplianceRAG 执行语义与关键词混合检索兜底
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

    # ==================== 4. 确定性加权风险评分与 HITL 熔断 ====================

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

        # 1. Verified Findings 加权计分（保证任一高风险项得分 >= 60 进入 high 区间）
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

        # 2. 提示词注入检测结果叠加与熔断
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

        # 3. 确定性核对工具结果（金额大小写、商业登记证、工时阈值等）叠加与熔断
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

        # 强制 HITL 熔断准则：命中高风险项、提示词注入拦截、确定性核对不通过或总分达到高危线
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
                f"已自动拦截并过滤 {len(filtered_hallucinations)} 条“原文其实已包含该条款”的大模型幻觉建议。"
            )
        if requires_hitl:
            reason_str = "；".join(hitl_reasons)
            parts.append(
                f"【HITL 人工审批熔断已触发】依据香港私隐专员公署《代理式人工智能指引》（PCPD-AGENT-03），"
                f"因{reason_str}，严禁全自动放行，必须转交合规法务人员复核确认。"
            )
        else:
            parts.append("未触发高危红线或人工审批熔断，可按标准合规流程跟进。")
        return "".join(parts)
