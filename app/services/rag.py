"""香港合规知识库轻量级本地混合检索模块（词法 BM25 + 繁/简/英关键词权重匹配）。

核心特性：
1. 零重型外部依赖：仅使用 Python 标准库实现中英文混合分词、繁简字符归一与港陆双语同义词桥接。
2. 混合相关性打分：结合 Okapi BM25 词法相关性得分与繁/简/英关键词特异性权重匹配得分，叠加规则风险权重。
3. 严格隐私日志约束：仅记录查询字符长度、分词数量、top_k 与命中规则编号，绝不打印任何原始查询文本或片段。
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import logging
import math
from pathlib import Path
import re
from typing import Any
import unicodedata

logger = logging.getLogger(__name__)

DEFAULT_RULES_PATH: Path = (
    Path(__file__).resolve().parent.parent / "knowledge" / "hk_compliance_rules.json"
)

VALID_CATEGORIES: frozenset[str] = frozenset(
    {
        "PCPD_AGENTIC_2026",
        "HK_PDPO",
        "GBA_CROSS_BORDER",
        "HK_COMMERCIAL_AND_EO",
    }
)
VALID_SEVERITIES: frozenset[str] = frozenset({"high", "medium", "low"})

SEVERITY_BOOST: dict[str, float] = {
    "high": 1.04,
    "medium": 1.00,
    "low": 0.96,
}


class RAGSearchError(ValueError):
    """合规知识库加载或检索输入异常，继承自 ValueError 便于上层统一捕获。"""


# ==================== 1. 繁简字符一对一映射表（防错位双字对定义） ====================

_TRAD_SIMP_RAW_PAIRS: str = """
個个 資资 隱隐 專专 員员 則则 護护 當当 訂订 閱阅 確确 實实 刪删 銷销 毀毁 洩泄
處处 蒐搜 傳传 遞递 轉转 獲获 權权 義义 務务 責责 違违 罰罚 鍰锾 訴诉 訟讼 調调
報报 聲声 類类 種种 徑径 檔档 紀纪 錄录 儲储 備备 竊窃 竄窜 遺遗 喪丧 嚴严 機机
識识 別别 號号 碼码 證证 電电 話话 郵邮 網网 絡络 體体 訓训 練练 預预 設设 脫脱
偽伪 審审 計计 誌志 監监 覆复 覈核 攔拦 閾阈 決决 執执 離离 記记 憶忆 緩缓 會会
週周 過过 徹彻 發发 雲云 詞词 輸输 風风 險险 評评 粵粤 灣湾 區区 動动 標标 準准
協协 議议 內内 單单 獨独 書书 讓让 國国 應应 補补 門门 響响 數数 據据 廣广 業业
註注 冊册 稱称 頭头 開开 戶户 銀银 賬账 結结 幣币 匯汇 豐丰 恆恒 額额 寫写 貳贰
陸陆 萬万 億亿 圓圆 簽签 樣样 蓋盖 團团 盡尽 職职 錢钱 擊击 籌筹 僱雇 傭佣 條条
勞劳 連连 續续 約约 時时 滿满 檻槛 臨临 規规 貼贴 產产 費费 長长 強强 積积 劃划
臺台 繳缴 遲迟 檢检 與与 為为 於于 並并 從从 對对 將将 須须 無无 沒没 還还 這这
們们 裡里 後后 變变 點点 關关 係系 聯联 繫系 辦办 認认 說说 請请 給给 經经 進进
選选 擇择 際际 隨随 雖虽 雙双 難难 頁页 領领 頻频 題题 飛飞 養养 餘余 驗验 黨党
齊齐 齡龄 龍龙 龜龟 圖图 園园 圍围 場场 塊块 壓压 夢梦 夥伙 夠够 奪夺 獎奖 奧奥
婦妇 學学 寧宁 寬宽 寶宝 尋寻 導导 屆届 屬属 岡冈 島岛 幫帮 幹干 幾几 庫库 廠厂
廳厅 彈弹 歸归 徵征 態态 懷怀 懸悬 懼惧 戰战 掃扫 掛挂 採采 損损 搖摇 攜携 攝摄
擺摆 攤摊 敘叙 敗败 斷断 昇升 顯显 曉晓 暫暂 曆历 術术 樸朴 殺杀 雜杂 來来 楊杨
傑杰 東东 極极 構构 樞枢 槍枪 楓枫 棧栈 棟栋 欄栏 樹树 橋桥 歐欧 欽钦 歎叹 歡欢
歲岁 歷历 殲歼 歿殁 殤殇 殘残 殞陨 殼壳 畢毕 氈毡 氣气 汙污 湯汤 沖冲 溝沟 澤泽
瀝沥 淪沦 滄沧 滬沪 況况 濘泞 淚泪 瀧泷 瀘泸 潔洁 潑泼 瀉泻 潛潜 潤润 潰溃 澀涩
澆浇 澗涧 瀾澜 濁浊 濃浓 濕湿 濟济 濤涛 濫滥 濱滨 濺溅 濾滤 瀆渎 瀏浏 瀕濒 灑洒
買买 賣卖 質质 購购 賠赔 賴赖 賺赚 賽赛 贊赞 贈赠 贏赢 趕赶 趨趋 跡迹 踐践 躍跃
車车 軌轨 軍军 軒轩 軟软 較较 載载 輔辅 輕轻 輛辆 輝辉 輩辈 輯辑 轄辖 辭辞 農农
邊边 達达 遷迁 遼辽 邁迈 邇迩 鄧邓 鄭郑 鄰邻 醫医 醬酱 釀酿 釋释 釐厘 針针 釣钓
鈍钝 鈔钞 鈕钮 鈞钧 鈣钙 鈴铃 鐵铁 鉛铅 鉤钩 銅铜 銘铭 銜衔 鋪铺 鏈链 鎖锁 鍋锅
鍛锻 鍵键 鍾钟 鎊镑 鎮镇 鏡镜 鏤镂 鏽锈 鐘钟 鑒鉴 鑑鉴 鑽钻 鑿凿 閉闭 問问 閑闲
間间 閘闸 閡阂 閣阁 閥阀 閨闺 閩闽 闊阔 闌阑 闔阖 闕阙 闖闯 闡阐 闢辟 陣阵 陰阴
陳陈 陽阳 隊队 階阶 隕陨 隴陇 隸隶 隻只 雋隽 雛雏 雞鸡 霧雾 靂雳 靄霭 靈灵 靜静
鞏巩 鞦秋 韆千 韋韦 韌韧 韓韩 韜韬 韻韵 頂顶 頃顷 項项 順顺 頌颂 頑顽 頒颁 頓顿
頗颇 頜颌 頤颐 頰颊 頸颈 頹颓 顆颗 顏颜 願愿 顛颠 顧顾 顫颤 顱颅
"""


def _build_trad_to_simp_table() -> dict[int, int]:
    """解析双字对并构造字符级繁转简映射表（自动跳过同形字对）。"""
    mapping: dict[str, str] = {}
    for pair in _TRAD_SIMP_RAW_PAIRS.split():
        if len(pair) == 2 and pair[0] != pair[1]:
            mapping[pair[0]] = pair[1]
    return str.maketrans(mapping)


_TRAD_TO_SIMP_TABLE: dict[int, int] = _build_trad_to_simp_table()


# ==================== 2. 港陆法律术语同义词组与停用词配置 ====================

# 同一元组内的术语在归一化后共享语义概念，用于解决香港法例术语、内地合同用语与英文缩写差异
_SYNONYM_GROUPS: tuple[tuple[str, ...], ...] = (
    ("私隐", "隐私", "privacy"),
    ("私隐条例", "隐私条例", "个人资料私隐条例", "pdpo", "第486章"),
    ("私隐专员", "私隐专员公署", "pcpd"),
    ("个人资料", "个人信息", "个人数据", "personal data", "pii"),
    ("资料当事人", "个人信息主体", "数据主体", "data subject", "data subjects"),
    ("资料使用者", "个人信息处理者", "数据控制者", "data user"),
    ("资料处理者", "受托处理者", "外判服务商", "data processor"),
    ("订明同意", "明确同意", "明示同意", "prescribed consent"),
    ("直接促销", "营销推广", "商业推销", "direct marketing"),
    ("收集个人资料声明", "个人信息收集声明", "pics"),
    ("保留期限", "retention policy", "data retention", "duration of retention"),
    (
        "无限期保留",
        "indefinite retention",
        "retain indefinitely",
        "retained indefinitely",
        "store indefinitely",
        "personal data indefinitely",
        "data indefinitely",
        "in perpetuity",
    ),
    ("删除资料", "data erasure", "data deletion"),
    ("私隐政策声明", "隐私政策", "私隐政策", "pps"),
    ("查阅资料要求", "查阅权", "查阅个人资料", "dar", "data access request"),
    ("改正资料要求", "更正权", "改正个人资料", "dcr", "data correction request"),
    ("资料保安", "数据安全", "安全保护措施", "data security"),
    ("资料外泄", "数据泄露", "信息泄露", "安全事件", "data breach"),
    ("代理式人工智能", "代理式ai", "智能体", "自主代理", "agentic ai", "ai agent"),
    ("最小权限", "最小特权", "最低权限", "least privilege"),
    ("前置脱敏", "本地脱敏", "可逆脱敏", "去标识化", "匿名化", "pii redaction", "pii masking"),
    ("人工复核", "人工审核", "人工审批", "人类监督", "人工介入", "human-in-the-loop", "hitl"),
    ("审计日志", "操作日志", "操作审计日志", "留痕", "audit log"),
    ("安全销毁", "数据销毁", "内存清理", "到期删除"),
    ("跨境传输", "跨境流动", "跨境转移", "数据出境", "跨境同步", "cross-border"),
    ("大湾区", "粤港澳大湾区", "gba"),
    ("标准合同", "大湾区标准合同", "standard contract"),
    ("个人信息保护影响评估", "隐私影响评估", "pia"),
    ("商业登记证", "商业登记", "business registration", "br", "brn", "hk_br"),
    ("公司注册证书", "注册证书", "certificate of incorporation", "ci"),
    ("商业开户", "企业开户", "银行开户", "公司开户"),
    ("客户尽职审查", "尽职调查", "cdd", "kyc"),
    ("币种", "结算币种", "货币种类"),
    ("大小写金额", "大写金额", "小写金额", "金额一致", "金额核对"),
    ("授权签字", "获授权签署人", "授权代表", "授权签署", "authorized signatory", "authorised signatory"),
    ("董事会决议", "董事局决议", "board resolution"),
    ("雇佣条例", "香港雇佣条例", "employment ordinance", "第57章"),
    ("连续性合约", "连续性雇佣合约", "连续劳动合同", "continuous contract"),
    ("468", "468新规", "68小时", "68 hours"),
    ("雇员", "员工", "兼职雇员", "兼职员工", "employee"),
    ("雇主", "用人单位", "聘用方", "employer"),
    ("强积金", "强制性公积金", "mpf", "mandatory provident fund"),
    ("积金易", "empf"),
)

# 具有特定香港法规指向意义的数字白名单（避免普通页码、随机流水号干扰检索）
_LEGAL_NUMBERS: frozenset[str] = frozenset(
    {
        "468",
        "418",
        "68",
        "17",
        "486",
        "485",
        "615",
        "622",
        "310",
        "127",
        "57",
        "60",
        "40",
        "26",
        "22",
        "18",
        "10",
        "2026",
    }
)

# 英文常见停用词
_EN_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "are",
        "was",
        "were",
        "been",
        "have",
        "has",
        "had",
        "not",
        "but",
        "all",
        "any",
        "can",
        "will",
        "shall",
        "may",
        "must",
        "should",
        "into",
        "onto",
        "upon",
        "under",
        "over",
        "between",
        "within",
        "without",
        "such",
        "other",
        "than",
        "then",
        "when",
        "where",
        "which",
        "who",
        "whom",
        "whose",
        "what",
        "how",
        "why",
        "each",
        "every",
        "both",
        "either",
        "neither",
        "only",
        "also",
        "very",
        "just",
        "more",
        "most",
        "some",
        "many",
        "much",
        "own",
        "same",
        "so",
        "to",
        "of",
        "in",
        "on",
        "at",
        "by",
        "as",
        "is",
        "be",
        "or",
        "an",
        "it",
        "if",
        "no",
        "do",
        "we",
        "he",
        "she",
        "they",
        "you",
        "our",
        "your",
        "their",
        "its",
    }
)

# 中文单字虚词/助词（切分二元词组时跳过，避免产生无意义噪声二元组）
_CJK_STOP_CHARS: frozenset[str] = frozenset(
    "的了是在和与及或等于对将把被由向从但而并且则若如其该本此各每已未不无有为之中上下内外前后可能应须得以按据个条第章节款项号年月日时分秒人方"
)

# 泛化高频公文背景词（单独出现时不作为区分性特征，防止无关日常句子因含“香港”“公司”误命中）
_CJK_GENERIC_STOPWORDS: frozenset[str] = frozenset(
    {
        "香港",
        "公司",
        "企业",
        "机构",
        "合同",
        "协议",
        "文件",
        "单据",
        "规定",
        "要求",
        "原则",
        "条例",
        "指引",
        "办法",
        "法律",
        "法定",
        "甲方",
        "乙方",
        "双方",
        "客户",
        "相关",
        "有关",
        "进行",
        "处理",
        "情况",
        "方式",
        "内容",
        "信息",
        "资料",
        "数据",
        "今天",
        "今日",
        "我们",
        "你们",
        "他们",
        "可以",
        "需要",
        "必须",
        "应当",
        "不得",
        "严禁",
        "包括",
        "以及",
        "或者",
        "通过",
        "根据",
        "按照",
    }
)

# 内置香港合规核心领域词典（用于无外部依赖的正向最大匹配分词）
_BASE_DOMAIN_LEXICON: tuple[str, ...] = (
    "个人资料",
    "个人信息",
    "个人数据",
    "私隐专员公署",
    "私隐专员",
    "私隐条例",
    "隐私条例",
    "私隐政策声明",
    "私隐政策",
    "隐私政策",
    "收集个人资料声明",
    "保障资料",
    "私隐",
    "隐私",
    "资料当事人",
    "资料使用者",
    "资料处理者",
    "外判服务商",
    "收集目的",
    "过度收集",
    "身份证副本",
    "身份证复印件",
    "准确性",
    "保留期间",
    "保留期限",
    "保留期",
    "无限期保留",
    "无限期",
    "永久保存",
    "删除资料",
    "使用限制",
    "订明同意",
    "明确同意",
    "单独同意",
    "改变用途",
    "直接促销",
    "营销推广",
    "第三方共享",
    "资料保安",
    "数据安全",
    "未经授权",
    "加密存储",
    "透明度",
    "公开可获",
    "查阅及改正",
    "查阅资料要求",
    "改正资料要求",
    "查阅个人资料",
    "改正个人资料",
    "查阅权",
    "更正权",
    "代理式人工智能",
    "代理式",
    "人工智能",
    "智能体",
    "自主代理",
    "最小权限",
    "工具调用",
    "沙箱隔离",
    "权限控制",
    "管理员权限",
    "数据库读写",
    "前置脱敏",
    "可逆脱敏",
    "去标识化",
    "匿名化",
    "脱敏",
    "提示词",
    "外部大模型",
    "云端大模型",
    "大模型",
    "原始明文",
    "人工复核",
    "人工审核",
    "人工审批",
    "人类监督",
    "高风险决策",
    "自动批核",
    "全自动执行",
    "自主决策",
    "拦截机制",
    "操作审计日志",
    "审计日志",
    "操作日志",
    "行动轨迹",
    "零明文",
    "日志脱敏",
    "留痕",
    "数据保留与销毁",
    "安全销毁",
    "销毁",
    "会话记忆",
    "短期记忆",
    "长期记忆",
    "内存清理",
    "脱敏映射表",
    "模型训练",
    "微调",
    "粤港澳大湾区",
    "大湾区",
    "跨境传输",
    "跨境流动",
    "跨境转移",
    "跨境同步",
    "数据出境",
    "跨境",
    "标准合同",
    "告知同意",
    "境外接收方",
    "接收方",
    "保护义务",
    "再转移",
    "大湾区以外",
    "安全事件通报",
    "安全事件",
    "资料外泄",
    "数据泄露",
    "信息泄露",
    "外泄通报",
    "应急处置",
    "补救措施",
    "网信部门",
    "网信办",
    "个人信息保护影响评估",
    "影响评估",
    "标准合同备案",
    "备案",
    "重要数据",
    "数字政策办公室",
    "商业登记证",
    "商业登记",
    "公司注册证书",
    "公司注册",
    "公司名称",
    "公司名",
    "商业开户",
    "企业开户",
    "银行开户",
    "开户",
    "客户尽职审查",
    "尽职审查",
    "尽职调查",
    "洗钱",
    "户名不符",
    "币种金额核对",
    "结算币种",
    "币种",
    "金额核对",
    "大小写金额",
    "大写金额",
    "小写金额",
    "大小写",
    "港币",
    "离岸人民币",
    "人民币",
    "美元",
    "收款账号",
    "银行户口",
    "银行账号",
    "授权签字",
    "获授权签署人",
    "签署人",
    "授权代表",
    "董事会决议",
    "董事会",
    "法团印章",
    "公司印章",
    "联署",
    "越权代表",
    "越权",
    "代签",
    "空白签字",
    "雇佣条例",
    "雇佣",
    "连续性合约",
    "连续性",
    "兼职雇员",
    "兼职员工",
    "兼职",
    "雇员",
    "员工",
    "雇主",
    "用人单位",
    "拆散工时",
    "工时",
    "四星期",
    "星期",
    "小时",
    "法定假日薪酬",
    "法定假日",
    "有薪年假",
    "疾病津贴",
    "产假",
    "侍产假",
    "遣散费",
    "强制性公积金",
    "强积金供款",
    "强积金",
    "积金易",
    "供款附加费",
    "拖欠供款",
    "放弃强积金",
    "供款日",
    "供款",
    "附加费",
    "深圳",
    "广州",
)

# Day 1 可逆脱敏占位符正则（将 [HK_BR_1] 等还原为语义标签 hk_br，避免数字后缀干扰）
_PII_PLACEHOLDER_RE = re.compile(
    r"\[(?P<tag>hkid|hk_phone|hk_br|bank_acc|email)_\d+\]",
    re.IGNORECASE,
)
_ASCII_TOKEN_RE = re.compile(
    r"[a-z]+(?:[-_][a-z0-9]+)+|[a-z]+\d+|\d+[a-z]+|[a-z]{2,}|\d+"
)
_CJK_SPAN_RE = re.compile(r"[\u4e00-\u9fff]+")
_CJK_TO_ASCII_SPACE_RE = re.compile(r"(?<=[\u4e00-\u9fff])\s+(?=[a-z0-9%])")
_ASCII_TO_CJK_SPACE_RE = re.compile(r"(?<=[a-z0-9%])\s+(?=[\u4e00-\u9fff])")
_MULTI_SPACE_RE = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """对输入文本执行 NFKC 标准化、小写转换与繁体转简体归一。"""
    nfkc = unicodedata.normalize("NFKC", text)
    lowered = nfkc.lower()
    simplified = lowered.translate(_TRAD_TO_SIMP_TABLE)
    return _MULTI_SPACE_RE.sub(" ", simplified).strip()


def _compact_cjk_ascii(norm_text: str) -> str:
    """消除中文与英文字母/数字之间的排版空格（如 '满 68 小时' -> '满68小时'）。"""
    step1 = _CJK_TO_ASCII_SPACE_RE.sub("", norm_text)
    return _ASCII_TO_CJK_SPACE_RE.sub("", step1)


def _compile_keyword_pattern(compact_kw: str) -> re.Pattern[str]:
    """为归一化关键词构建边界安全的匹配正则，防止短英文词（如 ai/br/ci）或数字子串误匹配。"""
    if compact_kw.isascii():
        # 允许英文词组中的空格、连字符或下划线互换匹配（如 human-in-the-loop <-> human in the loop）
        parts = [re.escape(p) for p in re.split(r"[\s_-]+", compact_kw) if p]
        body = r"[\s_-]+".join(parts) if parts else re.escape(compact_kw)
        return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])")

    prefix = r"(?<![a-z0-9])" if compact_kw[0].isascii() and compact_kw[0].isalnum() else ""
    suffix = r"(?![a-z0-9])" if compact_kw[-1].isascii() and compact_kw[-1].isalnum() else ""
    return re.compile(rf"{prefix}{re.escape(compact_kw)}{suffix}")


@dataclass(frozen=True)
class _KeywordEntry:
    """单条规则中经繁简合并去重后的关键词索引项。"""

    canonical: str
    compact_norm: str
    surface_variants: tuple[str, ...]
    pattern: re.Pattern[str]
    synonym_patterns: tuple[tuple[str, re.Pattern[str]], ...]


@dataclass(frozen=True)
class _IndexedRule:
    """预构建的合规规则检索索引对象。"""

    order: int
    rule_id: str
    category: str
    title: str
    citation: str
    severity: str
    summary: str
    weight: float
    raw_dict: dict[str, Any]
    token_freqs: Counter[str]
    doc_len: int
    keyword_entries: tuple[_KeywordEntry, ...]


class HKComplianceRAG:
    """香港合规知识库本地混合检索器（BM25 词法评分 + 繁/简/英关键词权重评分）。"""

    def __init__(
        self,
        rules_path: str | Path | None = None,
        *,
        bm25_weight: float = 0.55,
        keyword_weight: float = 0.45,
        k1: float = 1.5,
        b: float = 0.75,
        min_score: float = 0.12,
    ) -> None:
        if bm25_weight < 0 or keyword_weight < 0 or (bm25_weight + keyword_weight) <= 0:
            raise RAGSearchError("bm25_weight 与 keyword_weight 必须非负且总和大于 0")

        total_w = bm25_weight + keyword_weight
        self._bm25_weight = bm25_weight / total_w
        self._keyword_weight = keyword_weight / total_w
        self._k1 = k1
        self._b = b
        self._min_score = min_score

        target_path = Path(rules_path) if rules_path is not None else DEFAULT_RULES_PATH
        raw_rules = self._load_and_validate_rules(target_path)

        # 构建同义词查找表：compact_term -> 同组其他 compact_term 元组
        self._synonym_lookup: dict[str, tuple[str, ...]] = self._build_synonym_lookup()
        self._synonym_patterns: list[tuple[re.Pattern[str], tuple[str, ...]]] = (
            self._build_synonym_patterns()
        )

        # 构建领域词典（融合内置词表与知识库中的所有纯中文关键词）
        self._domain_lexicon, self._max_lex_len = self._build_domain_lexicon(raw_rules)

        # 构建每条规则的倒排词频、BM25 IDF 与关键词正则索引
        self._indexed_rules: list[_IndexedRule] = []
        self._idf: dict[str, float] = {}
        self._keyword_idf: dict[str, float] = {}
        self._avgdl: float = 1.0
        self._build_index(raw_rules)

        categories = {r.category for r in self._indexed_rules}
        logger.info(
            "香港合规知识库初始化完成 rules_count=%d categories_count=%d avg_doc_len=%.1f",
            len(self._indexed_rules),
            len(categories),
            self._avgdl,
        )

    @property
    def rules(self) -> list[dict[str, Any]]:
        """返回已加载的全部合规规则副本列表。"""
        return [dict(item.raw_dict) for item in self._indexed_rules]

    def tokenize(self, text: str) -> list[str]:
        """对繁/简/英混排文本执行零外部依赖分词（支持脱敏占位符、英文词组及中文领域正向最大匹配）。"""
        if not text or not text.strip():
            return []

        # 将 Day 1 脱敏占位符如 [HK_BR_1] 转为语义标记 hk_br，避免无意义序号污染分词
        cleaned = _PII_PLACEHOLDER_RE.sub(lambda m: f" {m.group('tag').lower()} ", text)
        norm = normalize_text(cleaned)
        if not norm:
            return []

        tokens: list[str] = []

        # 1. 提取英文、法规缩写及白名单数字 token
        for match in _ASCII_TOKEN_RE.finditer(norm):
            tok = match.group(0)
            if tok.isdigit():
                if tok in _LEGAL_NUMBERS:
                    tokens.append(tok)
                continue
            if tok in _EN_STOPWORDS:
                continue
            tokens.append(tok)
            # 对连字符/下划线复合词（如 human-in-the-loop）补充切分子词，兼顾短语与单词召回
            if "-" in tok or "_" in tok:
                for sub in re.split(r"[-_]+", tok):
                    if len(sub) >= 2 and not sub.isdigit() and sub not in _EN_STOPWORDS:
                        tokens.append(sub)
            # 对 dpp1..dpp6 补充通用词根 dpp，提升“保障资料原则 DPP”泛查召回
            elif tok.startswith("dpp") and len(tok) == 4 and tok[3].isdigit():
                tokens.append("dpp")

        # 2. 提取中文领域词（正向最大匹配 FMM + 去虚词有效二元词组 Bigram）
        for match in _CJK_SPAN_RE.finditer(norm):
            span = match.group(0)
            tokens.extend(self._segment_cjk_span(span))

        return tokens

    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        """执行混合合规检索（BM25 + 繁/简/英关键词权重），返回按相关性降序排列的命中法规清单。

        安全约束：严禁在任何级别日志中输出 `query` 原文或切片。
        """
        if query is None or not isinstance(query, str) or not query.strip():
            logger.warning("合规检索被拒绝：输入查询文本为空")
            raise RAGSearchError("检索查询文本不能为空")

        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k <= 0:
            logger.warning("合规检索被拒绝：非法 top_k 参数 top_k=%r", top_k)
            raise RAGSearchError("top_k 必须为大于 0 的正整数")

        placeholder_normalized = _PII_PLACEHOLDER_RE.sub(
            lambda m: f" {m.group('tag').lower()} ", query
        )
        norm_query = normalize_text(placeholder_normalized)
        compact_query = _compact_cjk_ascii(norm_query)

        base_tokens = self.tokenize(query)
        expanded_query_weights = self._expand_query_tokens(
            base_tokens=base_tokens,
            norm_query=norm_query,
            compact_query=compact_query,
        )

        if not expanded_query_weights and not compact_query:
            logger.info(
                "合规检索完成 query_length=%d token_count=0 top_k=%d matched_rules=0 top_rule_id=none",
                len(query),
                top_k,
            )
            return []

        scored_items: list[tuple[float, int, dict[str, Any]]] = []
        raw_lower_query = unicodedata.normalize("NFKC", query).lower()

        for rule in self._indexed_rules:
            bm25_raw = self._compute_bm25(expanded_query_weights, rule)
            kw_raw, matched_keywords = self._match_keywords(
                rule=rule,
                raw_query=query,
                raw_lower_query=raw_lower_query,
                norm_query=norm_query,
                compact_query=compact_query,
            )

            if bm25_raw <= 0.0 and kw_raw <= 0.0:
                continue

            # 饱和归一化至 [0, 1] 区间，保证长合同段落与短词查询分值量纲一致且严格单调递增
            bm25_norm = bm25_raw / (bm25_raw + 3.8) if bm25_raw > 0 else 0.0
            kw_norm = kw_raw / (kw_raw + 2.4) if kw_raw > 0 else 0.0

            hybrid_base = (
                self._bm25_weight * bm25_norm + self._keyword_weight * kw_norm
            )
            severity_factor = SEVERITY_BOOST.get(rule.severity, 1.0)
            final_score = round(hybrid_base * rule.weight * severity_factor, 4)

            # 过滤无关键词命中且词法得分极低的偶然字符重叠噪声
            if final_score < self._min_score:
                continue
            if not matched_keywords and bm25_raw < 1.35:
                continue

            scored_items.append(
                (
                    final_score,
                    rule.order,
                    {
                        "rule_id": rule.rule_id,
                        "category": rule.category,
                        "title": rule.title,
                        "citation": rule.citation,
                        "severity": rule.severity,
                        "summary": rule.summary,
                        "score": final_score,
                        "matched_keywords": matched_keywords,
                    },
                )
            )

        # 按相关性分值降序，分值相同时保持知识库原始顺序
        scored_items.sort(key=lambda item: (-item[0], item[1]))

        # 跨法规类别防挤压配额：同一 category 若已有 >=2 条更高分规则，后续无关键词命中的纯词法回声项适度阻尼降权
        cat_seen: Counter[str] = Counter()
        diversified_items: list[tuple[float, int, dict[str, Any]]] = []
        for score, order, payload in scored_items:
            cat = payload["category"]
            cat_seen[cat] += 1
            if cat_seen[cat] > 2 and not payload["matched_keywords"]:
                damped_score = round(score * 0.82, 4)
                if damped_score < self._min_score:
                    continue
                payload = dict(payload, score=damped_score)
                score = damped_score
            diversified_items.append((score, order, payload))

        diversified_items.sort(key=lambda item: (-item[0], item[1]))
        results = [item[2] for item in diversified_items[:top_k]]

        # 严格遵守隐私红线：日志仅输出长度、token 数、top_k 与公开规则 ID，绝不输出查询正文
        logger.info(
            "合规检索完成 query_length=%d token_count=%d top_k=%d matched_rules=%d top_rule_id=%s",
            len(query),
            len(base_tokens),
            top_k,
            len(results),
            results[0]["rule_id"] if results else "none",
        )
        return results

    # ==================== 内部索引构建与打分辅助方法 ====================

    @staticmethod
    def _load_and_validate_rules(rules_path: Path) -> list[dict[str, Any]]:
        """加载并严格校验香港合规知识库 JSON 结构，确保每条规则均含有效 citation 出处。"""
        if not rules_path.exists() or not rules_path.is_file():
            raise RAGSearchError(f"未找到香港合规知识库文件: {rules_path}")

        try:
            raw_content = rules_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_content)
        except Exception as exc:
            raise RAGSearchError(f"香港合规知识库 JSON 解析失败: {type(exc).__name__}") from exc

        if isinstance(parsed, dict) and isinstance(parsed.get("rules"), list):
            rules_list = parsed["rules"]
        elif isinstance(parsed, list):
            rules_list = parsed
        else:
            raise RAGSearchError("知识库 JSON 顶层结构必须为规则列表或含 'rules' 列表的对象")

        if not rules_list:
            raise RAGSearchError("香港合规知识库规则列表不能为空")

        seen_ids: set[str] = set()
        validated: list[dict[str, Any]] = []
        required_str_fields = ("rule_id", "category", "title", "citation", "severity", "summary")

        for idx, item in enumerate(rules_list):
            if not isinstance(item, dict):
                raise RAGSearchError(f"知识库第 {idx + 1} 条规则必须为 JSON 对象")

            for field in required_str_fields:
                val = item.get(field)
                if not isinstance(val, str) or not val.strip():
                    raise RAGSearchError(
                        f"知识库第 {idx + 1} 条规则缺少必填非空字段 '{field}'"
                    )

            rule_id = item["rule_id"].strip()
            if rule_id in seen_ids:
                raise RAGSearchError(f"知识库存在重复的 rule_id: {rule_id}")
            seen_ids.add(rule_id)

            severity = item["severity"].strip().lower()
            if severity not in VALID_SEVERITIES:
                raise RAGSearchError(
                    f"规则 {rule_id} 的 severity '{severity}' 非法，仅支持 high/medium/low"
                )

            keywords = item.get("keywords")
            if not isinstance(keywords, list) or not any(
                isinstance(k, str) and k.strip() for k in keywords
            ):
                raise RAGSearchError(f"规则 {rule_id} 必须包含非空 keywords 列表")

            weight_val = item.get("weight", 1.0)
            if isinstance(weight_val, bool) or not isinstance(weight_val, (int, float)) or weight_val <= 0:
                raise RAGSearchError(f"规则 {rule_id} 的 weight 必须为正数")

            normalized_item = dict(item)
            normalized_item["rule_id"] = rule_id
            normalized_item["category"] = item["category"].strip()
            normalized_item["title"] = item["title"].strip()
            normalized_item["citation"] = item["citation"].strip()
            normalized_item["severity"] = severity
            normalized_item["summary"] = item["summary"].strip()
            normalized_item["weight"] = float(weight_val)
            normalized_item["keywords"] = [
                k.strip() for k in keywords if isinstance(k, str) and k.strip()
            ]
            validated.append(normalized_item)

        return validated

    @staticmethod
    def _build_synonym_lookup() -> dict[str, tuple[str, ...]]:
        """构建归一化同义词双向映射字典。"""
        lookup: dict[str, set[str]] = {}
        for group in _SYNONYM_GROUPS:
            norm_group = [
                _compact_cjk_ascii(normalize_text(term))
                for term in group
                if term.strip()
            ]
            unique_terms = list(dict.fromkeys(norm_group))
            for term in unique_terms:
                peers = lookup.setdefault(term, set())
                for other in unique_terms:
                    if other != term:
                        peers.add(other)
        return {k: tuple(sorted(v)) for k, v in lookup.items()}

    def _build_synonym_patterns(
        self,
    ) -> list[tuple[re.Pattern[str], tuple[str, ...]]]:
        """预编译同义词短语检测正则，用于在查询中识别跨地域/跨语种同义表达。"""
        compiled: list[tuple[re.Pattern[str], tuple[str, ...]]] = []
        for term, peers in self._synonym_lookup.items():
            compiled.append((_compile_keyword_pattern(term), peers))
        return compiled

    @staticmethod
    def _build_domain_lexicon(rules: list[dict[str, Any]]) -> tuple[frozenset[str], int]:
        """合并内置合规词表与知识库纯中文关键词，生成正向最大匹配词典。"""
        lexicon: set[str] = {
            normalize_text(word) for word in _BASE_DOMAIN_LEXICON if len(word) >= 2
        }
        for rule in rules:
            for kw in rule["keywords"]:
                compact = _compact_cjk_ascii(normalize_text(kw))
                if len(compact) >= 2 and all("\u4e00" <= ch <= "\u9fff" for ch in compact):
                    if len(compact) <= 10:
                        lexicon.add(compact)
        max_len = max((len(w) for w in lexicon), default=4)
        return frozenset(lexicon), max_len

    def _segment_cjk_span(self, span: str) -> list[str]:
        """对连续中文片段执行领域词典正向最大匹配（FMM）与去噪二元切分。"""
        tokens: list[str] = []
        length = len(span)
        cursor = 0

        # 1. 正向最大匹配识别高价值领域术语
        while cursor < length:
            upper = min(length, cursor + self._max_lex_len)
            matched_word: str | None = None
            for end in range(upper, cursor + 1, -1):
                candidate = span[cursor:end]
                if candidate in self._domain_lexicon:
                    matched_word = candidate
                    break

            if matched_word is not None:
                if matched_word not in _CJK_GENERIC_STOPWORDS:
                    tokens.append(matched_word)
                # 对 4 字及以上复合领域词（如“代理式人工智能”“商业登记证”），补充内部领域子词提升召回粒度
                if len(matched_word) >= 4:
                    for sub_i in range(len(matched_word) - 1):
                        for sub_len in (2, 3):
                            sub_end = sub_i + sub_len
                            if sub_end <= len(matched_word) and sub_len < len(matched_word):
                                sub_w = matched_word[sub_i:sub_end]
                                if (
                                    sub_w in self._domain_lexicon
                                    and sub_w not in _CJK_GENERIC_STOPWORDS
                                ):
                                    tokens.append(sub_w)
                cursor += len(matched_word)
            else:
                cursor += 1

        # 2. 补充非停用字二元词组（Bigram），覆盖未登录的合约表述变体
        for idx in range(length - 1):
            c1, c2 = span[idx], span[idx + 1]
            if c1 in _CJK_STOP_CHARS or c2 in _CJK_STOP_CHARS:
                continue
            bigram = c1 + c2
            if bigram in _CJK_GENERIC_STOPWORDS:
                continue
            tokens.append(bigram)

        return tokens

    def _build_index(self, raw_rules: list[dict[str, Any]]) -> None:
        """构建 BM25 文档词频、IDF 字典及每条规则的关键词去重匹配器。"""
        doc_freq: Counter[str] = Counter()
        kw_doc_freq: Counter[str] = Counter()
        temp_rules: list[_IndexedRule] = []
        total_len = 0

        for idx, rule in enumerate(raw_rules):
            # 标题与关键词在文档索引中赋予双倍词频权重，强化核心概念区分度
            index_segments = [
                rule["title"],
                rule["title"],
                rule["category"].replace("_", " "),
                rule["citation"],
                rule["summary"],
                " ".join(rule["keywords"]),
                " ".join(rule["keywords"]),
            ]
            doc_tokens = self.tokenize(" ".join(index_segments))
            token_freqs = Counter(doc_tokens)
            doc_len = max(1, len(doc_tokens))
            total_len += doc_len

            for unique_tok in token_freqs:
                doc_freq[unique_tok] += 1

            # 归并同一规则中繁简归一化后相同的关键词（防止“连续性合约/連續性合約”重复计分）
            grouped_variants: dict[str, list[str]] = {}
            for kw in rule["keywords"]:
                compact = _compact_cjk_ascii(normalize_text(kw))
                if not compact:
                    continue
                grouped_variants.setdefault(compact, []).append(kw)

            kw_entries: list[_KeywordEntry] = []
            for compact_kw, variants in grouped_variants.items():
                kw_doc_freq[compact_kw] += 1
                peers = self._synonym_lookup.get(compact_kw, ())
                syn_pats = tuple(
                    (peer, _compile_keyword_pattern(peer))
                    for peer in peers
                    if peer not in grouped_variants
                )
                kw_entries.append(
                    _KeywordEntry(
                        canonical=variants[0],
                        compact_norm=compact_kw,
                        surface_variants=tuple(variants),
                        pattern=_compile_keyword_pattern(compact_kw),
                        synonym_patterns=syn_pats,
                    )
                )

            temp_rules.append(
                _IndexedRule(
                    order=idx,
                    rule_id=rule["rule_id"],
                    category=rule["category"],
                    title=rule["title"],
                    citation=rule["citation"],
                    severity=rule["severity"],
                    summary=rule["summary"],
                    weight=rule["weight"],
                    raw_dict=rule,
                    token_freqs=token_freqs,
                    doc_len=doc_len,
                    keyword_entries=tuple(kw_entries),
                )
            )

        num_docs = len(temp_rules)
        self._avgdl = total_len / num_docs if num_docs > 0 else 1.0
        self._indexed_rules = temp_rules

        # 标准平滑正值 BM25 IDF：ln(1 + (N - df + 0.5) / (df + 0.5))
        self._idf = {
            tok: math.log(1.0 + (num_docs - df + 0.5) / (df + 0.5))
            for tok, df in doc_freq.items()
        }
        self._keyword_idf = {
            ckw: math.log(1.0 + (num_docs - df + 0.5) / (df + 0.5))
            for ckw, df in kw_doc_freq.items()
        }

    def _expand_query_tokens(
        self,
        *,
        base_tokens: list[str],
        norm_query: str,
        compact_query: str,
    ) -> dict[str, float]:
        """对查询词统计权重并做同义词语义扩展（直接命中权重 1.0+，同义扩展词权重 0.75）。"""
        query_counts = Counter(base_tokens)
        weights: dict[str, float] = {}
        for tok, cnt in query_counts.items():
            # 对同一长查询中重复出现的词做对数阻尼，防止长文本单一词刷高分值
            weights[tok] = 1.0 + 0.25 * math.log1p(cnt - 1)

        # 检查同义词组：若查询出现“隐私/智能体/员工/人工审核”等变体，自动注入对应港规标准分词
        for pattern, peers in self._synonym_patterns:
            target = norm_query if pattern.pattern.isascii() else compact_query
            if pattern.search(target):
                for peer in peers:
                    for exp_tok in self.tokenize(peer):
                        if exp_tok not in weights:
                            weights[exp_tok] = 0.75

        return weights

    def _compute_bm25(
        self,
        query_token_weights: dict[str, float],
        rule: _IndexedRule,
    ) -> float:
        """计算单条规则的 Okapi BM25 词法相关性得分。"""
        score = 0.0
        dl_norm = self._k1 * (1.0 - self._b + self._b * (rule.doc_len / self._avgdl))

        for tok, q_weight in query_token_weights.items():
            tf = rule.token_freqs.get(tok, 0)
            if tf <= 0:
                continue
            idf = self._idf.get(tok, 0.0)
            if idf <= 0.0:
                continue
            tf_component = (tf * (self._k1 + 1.0)) / (tf + dl_norm)
            score += q_weight * idf * tf_component

        return score

    def _match_keywords(
        self,
        *,
        rule: _IndexedRule,
        raw_query: str,
        raw_lower_query: str,
        norm_query: str,
        compact_query: str,
    ) -> tuple[float, list[str]]:
        """匹配规则中的繁/简/英关键词及同义词，返回加权关键词总分与去重命中关键词清单。"""
        total_kw_weight = 0.0
        matched_display: list[str] = []
        seen_display: set[str] = set()

        for entry in rule.keyword_entries:
            target_text = norm_query if entry.compact_norm.isascii() else compact_query
            is_direct = bool(entry.pattern.search(target_text))
            matched_synonym: str | None = None

            if not is_direct and entry.synonym_patterns:
                for syn_term, syn_pat in entry.synonym_patterns:
                    syn_target = norm_query if syn_term.isascii() else compact_query
                    if syn_pat.search(syn_target):
                        matched_synonym = syn_term
                        break

            if not is_direct and matched_synonym is None:
                continue

            # 基于关键词在知识库中的稀有度（IDF）与长度赋予特异性权重
            base_idf = self._keyword_idf.get(entry.compact_norm, 1.5)
            length_bonus = 1.15 if len(entry.compact_norm) >= 4 else 1.0
            match_factor = 1.0 if is_direct else 0.75
            total_kw_weight += base_idf * length_bonus * match_factor

            # 优先展示原文中实际出现的繁/简/英词面（例如查询写繁体“連續性合約”则返回繁体词面）
            chosen_label = entry.canonical
            if is_direct:
                for variant in entry.surface_variants:
                    if variant in raw_query or variant.lower() in raw_lower_query:
                        chosen_label = variant
                        break

            if chosen_label not in seen_display:
                seen_display.add(chosen_label)
                matched_display.append(chosen_label)

        return total_kw_weight, matched_display
