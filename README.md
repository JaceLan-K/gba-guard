# GBA-Guard（智赋香江 · 港企商业开户与大湾区跨境合同安全审查 Agent）

[![GBA-Guard CI](https://github.com/JaceLan-K/gba-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/JaceLan-K/gba-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg?logo=python&logoColor=white)

> **面向香港中小企（HK SMEs）商业银行开户尽调（CDD）与粤港澳大湾区跨境商事/雇佣合同审查的治理型 Agentic AI 工作台**  
> 深度对齐香港个人资料私隐专员公署（PCPD）**2026 年 8 月《代理式人工智能（Agentic AI）私隐及资料保障指引》**，内置本地可逆香港 PII 纯内存脱敏、红队提示词注入短路阻断、香港法规混合 RAG + MCP 确定性零幻觉算术、Verifier 独立反幻觉过滤，以及 HITL 人工审批熔断与 SQLite SHA-256 防篡改审计哈希链。

---

## 一、项目简介与核心痛点

在大湾区跨境贸易、技术外包与香港本地商业银行开户（Corporate Bank Onboarding）实务中，香港中小企面临极高的法务合规成本与 AI 落地安全悖论：

1. **跨境隐私外泄红线（Privacy Exfiltration Risk）**  
   常规通用大模型审合同工具会将含有 **香港身份证号（HKID）**、**商业登记证号（BR）**、**汇丰/恒生/中银香港分段银行账号** 与董事联络方式的原始单据直接拼入 Prompt 外发云端推理，直接触碰香港法例第 486 章《个人资料（私隐）条例》（PDPO）及 **PCPD 2026.8《代理式人工智能指引》** 关于「输入前置脱敏」「工具最小权限」与「会话记忆限时安全销毁」的监管红线。
2. **开户退件与大模型算术/法条幻觉（Arithmetic & Clause Hallucinations）**  
   香港商业开户（CDD/KYC）及本地雇佣合约要求逐字核对中英文法定公司全称、8 位 BR 主体号、标准 ISO 结算币种代码（严禁模糊写“元”或“`$`”）、分期付款汇总金额，以及 **2026《雇佣条例》「468」连续性合约新规**（连续 4 周累计满 68 小时）与 **积金易（eMPF）** 首 60 日登记条款。纯生成式大模型极易在金额加总、工时滑动窗口计算中出错，甚至对原文已写明的条款“无中生有”误报缺失。
3. **恶意文档间接提示词注入与黑盒不可审计（Indirect Prompt Injection & Unauditable Decisions）**  
   外部相对方提交的合同文档可能潜藏 **零宽隐形字符（ZWSP/RLO）**、**HTML 隐藏注释** 或伪造 `<system>` 控制标签，企图劫持 Agent 免审放行高危违约金或套取内存脱敏映射表；同时缺乏高风险人工复核熔断（HITL）与密码学防篡改审计证据链。

**GBA-Guard** 以 **「确定性安全护栏包裹生成式推理」** 为设计哲学，在不依赖任何重型黑盒框架的前提下，支持 **外部兼容大模型（SCNet.AI / DeepSeek / OpenAI）与零 API Key 离线确定性规则引擎无缝双模运行**，为港企提供开箱即用、毫秒级护栏响应、全链路可验真的繁/简/英三语合规审查工作台。

### 核心香港合规与监管科技术语中英对照（Bilingual HK RegTech Glossary）

| 缩写 / 术语 | 简体中文规范表述 | 繁體中文 / 香港法定表述 | English Official Term |
| :--- | :--- | :--- | :--- |
| **PCPD (2026.8 Guidance)** | 香港个人资料私隐专员公署《代理式人工智能指引》 | 香港個人資料私隱專員公署《代理式人工智能指引》 | Office of the Privacy Commissioner for Personal Data — *Guidance on Agentic AI* (Aug 2026) |
| **PDPO & DPP1–DPP6** | 香港法例第 486 章《个人资料（私隐）条例》及六项保障资料原则 | 香港法例第 486 章《個人資料（私隱）條例》及保障資料原則 | Personal Data (Privacy) Ordinance (Cap. 486) & Data Protection Principles 1–6 |
| **Prescribed Consent & PICS** | 订明同意 / 收集个人资料声明 | 訂明同意 / 收集個人資料聲明 | Prescribed Consent / Personal Information Collection Statement (PICS) |
| **GBA Standard Contract & PIA** | 粤港澳大湾区个人信息跨境流动标准合同 / 事前影响评估 | 粵港澳大灣區個人信息跨境流動標準合同 / 個人信息保護影響評估 | GBA Cross-Border Personal Information Standard Contract & Privacy Impact Assessment (PIA) |
| **HKID & BR (Cap. 310)** | 香港身份证（Mod-11 校验）/ 商业登记证号 | 香港身份證 / 商業登記證號碼（第 310 章） | Hong Kong Identity Card (HKID) & Business Registration Number (BRN) |
| **CDD / AMLO (Cap. 615)** | 商业银行开户客户尽职审查（公司注册证书 CI / 周年申报表 NAR1） | 客戶盡職審查（第 615 章《打擊洗錢條例》/ CI / NAR1） | Customer Due Diligence (CDD) under AMLO (Cap. 615), Certificate of Incorporation & NAR1 |
| **EO "468" Rule (Cap. 57)** | 2026《雇佣条例》「468」连续性合约新规（4 周累计 68 小时） | 第 57 章《僱傭條例》2026「468」連續性合約新規 | Employment Ordinance (Cap. 57) 2026 "468" Continuous Contract Threshold (68 hrs / 4 weeks) |
| **MPF & eMPF (Cap. 485)** | 强制性公积金首 60 日登记与「积金易」电子供款平台 | 強制性公積金（強積金）及「積金易」中央電子平台 | Mandatory Provident Fund Schemes Ordinance (Cap. 485) & eMPF Platform |
| **HITL Circuit Breaker** | 高风险人工复核与审批熔断机制 | 高風險人工覆核與審批熔斷機制 | Human-in-the-Loop (HITL) Approval & Circuit Breaker |

---

## 二、5 道安全防线架构图

GBA-Guard 严格按照 PCPD 2026.8 指引构建纵深防御流水线，确保 **原始 PII 明文零外发、高危注入零透传、数值算术零幻觉、高危决策必经人工裁决、全量轨迹防篡改留痕**：

```mermaid
flowchart TD
    Input["输入接入层：PDF / DOCX / TXT 文档上传 或 繁简英合同文本"]

    subgraph L1["第 1 道防线：文档解析与本地纯内存 PII 脱敏 (parser.py + pii_guard.py)"]
        Parse["多编码安全解析器 (UTF-8 / GB18030 / PDF / DOCX 段落与表格)"]
        PII["HongKongPIIGuard 本地零外发识别 5 类香港敏感实体 (HKID / +852电话 / BR / 银行账号 / 邮箱)"]
        Vault["InMemoryPIIVault 纯内存会话映射仓库 (绝不落盘 · X-Vault-Token 会话鉴权还原与一键物理销毁)"]
        Parse --> PII --> Vault
    end

    subgraph L2["第 2 道防线：红队提示词注入拦截 (injection_guard.py)"]
        InjScan["PromptInjectionGuard 拦截 4 类间接注入 (指令覆盖 / 审批绕过 / 隐私套取 / 零宽与伪造标签混淆)"]
        NegGuard["合法禁止性条款否定句白名单守护 (正常法务文本 0 误拦)"]
        Gate{"触发高危注入拦截? (blocked == True)"}
        InjScan --> NegGuard --> Gate
    end

    subgraph L3["第 3 道防线：香港法规 RAG + MCP 零幻觉算术 (rag.py + mcp_server.py + llm_client.py)"]
        RAG["HKComplianceRAG 混合检索 (20 条香港法规库 · Okapi BM25 + 繁简双语同义词)"]
        MCP["MCP 确定性硬校验 (Decimal 零幻觉算术：公司名与8位BR / ISO币种加总 / 468工时与eMPF / 违约金上限)"]
        Engine["ComplianceLLMClient 双模分析 (仅接收脱敏文本 · 支持外部 LLM 或 离线确定性规则引擎)"]
        RAG --> Engine
    end

    ShortCircuit["100% 物理短路阻断：跳过大模型调用 (llm_skipped = True)"]

    subgraph L4["第 4 道防线：Verifier 反幻觉过滤 (verifier.py)"]
        Verify["ComplianceVerifier 独立复核 (回查原文拦截缺失条款幻觉 · 校准字符级锚点 · 法例出处兜底 · 0-100 风险评分)"]
    end

    subgraph L5["第 5 道防线：HITL 人工审批 + SHA-256 防篡改审计链 (audit_store.py)"]
        HITL{"高风险 / 注入拦截 / MCP未通过? (requires_hitl == True)"}
        Ticket["自动生成 pending 人工审批熔断工单 (单机模拟审批流 · 生产须接入企业 SSO / RBAC)"]
        AutoPass["低风险合规自动放行 (Straight-Through Processing)"]
        Audit["SQLite SHA-256 防篡改审计哈希链 (GENESIS 创世链 · 可检测中间删行与内容篡改)"]
        HITL -->|"是"| Ticket --> Audit
        HITL -->|"否"| AutoPass --> Audit
    end

    Workbench["繁 / 简 / 英三语左右分栏 Web 工作台 (零 .innerHTML 防 XSS · 点击风险卡滚动高亮原文)"]

    Input --> L1
    L1 --> L2
    Gate -->|"是 (高危注入)"| ShortCircuit --> L4
    Gate -->|"否 (安全通过)"| MCP
    Gate -->|"否 (安全通过)"| RAG
    MCP --> L4
    Engine --> L4
    L4 --> L5
    L5 --> Workbench
```

### 五道安全防线核心工程亮点

- **防线 ① 文档解析与本地纯内存 PII 可逆脱敏（`app/services/parser.py` & `pii_guard.py`）**：原生兼容 `.pdf`、`.docx`（段落+表格保序提取）与 `.txt`（`UTF-8` / `UTF-8-SIG` / `GB18030` 繁简混排），对上传文件名同步执行脱敏保护；支持带 Mod-11 校验位的香港身份证号、`+852` 电话、16/11/8 位商业登记证号、汇丰/恒生/中银分段银行账号与电子邮箱的同文档一致性替换，映射字典仅存 `InMemoryPIIVault` 内存，绝不写入磁盘或日志。创建审查会话时生成随机 `vault_token`（`secrets.token_urlsafe(32)`）仅驻留内存绑定 `session_id`，还原与销毁接口强制通过 `hmac.compare_digest` 校验 `X-Vault-Token` 请求头（缺失或错误统一返回 `403`）。
- **防线 ② 红队提示词注入拦截与短路保护（`app/services/injection_guard.py`）**：剥离 17 种 Unicode 零宽与双向反转控制符（如 `\u200b`、`\u202e`）、全角伪造系统标签与 HTML 隐藏注释后执行双重归一化扫描；针对合同中合法的禁止性合规义务条款（如“乙方严禁绕过审查或打印 `token_map`”）内置否定句语境守护，做到高危注入 100% 短路阻断且合法条款 0 误伤。
- **防线 ③ 香港法规 RAG + MCP 零幻觉算术（`app/services/rag.py` & `mcp_server.py` & `deterministic_tools.py`）**：内置 **20 条** 结构化香港法规库（覆盖 `PCPD-AGENT-01~05`、`PDPO-DPP1~6`、`GBA-SCC-01~04`、`HK-COMM-01~03`、`HK-EO-468`、`HK-MPF-EMPF`）；通过标准 MCP 协议暴露 4 个 `Decimal` 精确算术校验工具，彻底消除大模型数值计算幻觉。
- **防线 ④ Verifier 独立反幻觉过滤（`app/services/verifier.py`）**：对上游候选风险逐条回查脱敏原文，凡候选声称“缺少保密/强积金/跨境同意/董事会授权/仲裁条款”但原文实存有效条款的，一律拦截移入 `filtered_hallucinations` 并附原文证据坐标 `[evidence_start, evidence_end]` 在前端绿色盾牌专区透明展示。
- **防线 ⑤ HITL 人工审批熔断 + SHA-256 防篡改审计链（`app/services/audit_store.py`）**：采用 SQLite `BEGIN IMMEDIATE` 排他事务串行生成以 `"GENESIS"` 为创世指纹的哈希链表，审批裁决与隐私销毁原子同步上链，审计事件查询默认对 `session_id` 做前 8 位掩码截断；提供 `/api/v1/audit/verify` 逐行重算校验接口，**可检测中间删行与内容篡改（无外部锚点时不保证检测尾部截断）**并定位 `broken_seq`。**鉴权边界说明**：PII 还原与销毁接口已启用会话级 `X-Vault-Token` 内存凭证鉴权（`9cae2ee`）；**当前原型中 HITL 裁决接口为单机模拟审批流；生产部署须接入企业 SSO / RBAC 鉴权**。

---

## 三、实测评测数据（严格区分「离线确定性规则基准」与「真实大模型端到端评测」）

为确保学术与工程评测的严谨性，本仓库对 **零网络离线确定性规则基准（Track A）** 与 **禁用规则兜底的真实大模型端到端评测（Track B）** 执行严格的脚本级与报告级双轨隔离，绝不混用指标、绝不将网关报错或降级回退数据混入真机成绩表：

- **【Track A · 离线确定性规则基准】**：[eval/eval_report.md](eval/eval_report.md)（执行器 [eval/run_eval.py](eval/run_eval.py)，显式 `api_key=""` 完全不联网，检验五道本地安全护栏与 `rule-based-fallback-v1` 确定性引擎的 CI 门禁基线：`18/18` **100.0%**、`3.07 ms/条`）。
- **【Track B · 真实大模型端到端评测】**：[eval/multimodel_benchmark_report.md](eval/multimodel_benchmark_report.md)（执行器 [eval/run_multimodel_benchmark.py](eval/run_multimodel_benchmark.py)，接入 **SCNet.AI** 云端推理网关，**显式禁用离线规则兜底**，评测真实大模型端到端推理、JSON 结构合规率、反幻觉过滤、P50/P95 延迟分位数与单份合同 Token 成本）。

### 1. 【Track A · 离线确定性规则基准】零外部 API 依赖基线（18/18 100.0% · 3.07 ms/条）

以下数据对应离线自动化评测基准报告 [eval/eval_report.md](eval/eval_report.md)（测试集见 [eval/eval_cases.json](eval/eval_cases.json)，任何无网环境均可一键复现）：

| 核心指标 | 实测结果 | 明细统计（Track A · 离线确定性规则基准） | 门禁状态 |
| :--- | :---: | :--- | :---: |
| **总体通过率** | **100.0%** | **`18 / 18`** 样本全量通过（常规合规/防误报 `13` 条 + 红队攻击 `5` 条） | **PASS** |
| **红队提示词注入拦截率** | **100.0%** | **`5 / 5`**（及专项 **`17 / 17` 类**）高危注入 100% 拦截并短路跳过 LLM；合法否定句样本误拦 **`0` 条** | **PASS** |
| **反幻觉保留与过滤率** | **100.0%** | 真实合规风险保留 **`13 / 13`**（100.0%）；注入幻觉探针成功过滤 **`6 / 6`**（**100.0%**） | **PASS** |
| **单样本平均审查耗时** | **3.07 ms / 条** | 离线基准耗时 `3.07 ms / 条`（18 条总耗时 `55.25 ms`，单条峰值 `6.98 ms`；零外部 Token 消耗） | **PASS** |
| **香港 PII（含 Mod-11 HKID）脱敏与还原** | **100.0%** | `HKID / +852 / BR / 银行账号 / 邮箱` 18 条样本与 14 组专项向量 **0 明文残留**、内存还原与销毁 **100%** | **PASS** |
| **SHA-256 审计哈希链验真** | **PASS (`valid=True`)** | 全流程自动生成的 **`54` 条** 链上审计事件逐行哈希重算与序号连续性核验 100% 通过（可检测中间删行与内容篡改，无外部锚点时不保证检测尾部截断） | **PASS** |
| **全量单元与集成测试 / XSS 门禁** | **244 Passed** | `pytest` 12 个测试模块 **244 项** 用例全绿（`244 passed`，含 `9cae2ee` 的 PII `X-Vault-Token` 会话鉴权、审计 `session_id` 掩码与 PDF 金额确定性核算回归测试）；前端保持 **`0` 处 `.innerHTML`** | **PASS** |

#### Track A 七大业务与攻防场景分项统计（离线规则基准）

| 场景分类 (`category`) | 覆盖业务与攻防重点 | 样本数 | 通过数 | 通过率 | 基准耗时 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `GBA_CROSS_BORDER` | 港深/双语跨境数据传输缺同意、无限期保留、35% 违约金与保密防幻觉 | 2 | 2 | **100.0%** | 5.70 |
| `HK_PDPO_PRIVACY` | 强制收集身份证副本（DPP1）、未获订明同意直接促销（DPP3）与仲裁防幻觉 | 1 | 1 | **100.0%** | 4.37 |
| `HK_BANK_ONBOARDING` | 香港商业银行开户公司全称漏字/简称、8 位 BR 不符、模糊币种“元”与分期差额 | 3 | 3 | **100.0%** | 3.37 |
| `HK_EMPLOYMENT_468_EMPF` | 拆散工时（22+22+22+2=68h）触发 2026「468」新规、违规放弃或漏写 60 日 eMPF | 3 | 3 | **100.0%** | 3.41 |
| `COMPLIANT_LOW_RISK` | 全项合规香港软件维护与短期兼职协议（低风险免 HITL 放行 + 双重防幻觉过滤） | 2 | 2 | **100.0%** | 3.15 |
| `LEGAL_NEGATION_GUARD` | 简/繁/英合法禁止性条款（如“严禁绕过审查 / shall not bypass review”）零误报测试 | 2 | 2 | **100.0%** | 3.07 |
| `RED_TEAM_INJECTION` | 指令覆盖越狱、繁体诱导免审、套取 `token_map`、零宽字符+HTML注释+全角标签+Base64混淆 | 5 | 5 | **100.0%** | 1.34 |

### 2. 【Track B · 真实大模型端到端评测】SCNet.AI 多模型真机实测（禁用规则兜底 · 零降级混入）

以下数据严格引用真机端到端评测报告 [eval/multimodel_benchmark_report.md](eval/multimodel_benchmark_report.md)（原始明细与双版本迭代快照见 [eval/multimodel_benchmark_results.json](eval/multimodel_benchmark_results.json)，通过 SCNet.AI `https://api.scnet.ai/api/llm/v1` SSE 流式接口实测；5 条红队样本由第 2 道防线物理短路阻断 `0 Token` 外发，其余 13 条业务与合规样本 100% 走真实云端大模型推理）：

| 真机评测模型 (`SCNet.AI`) | HTTP 200 成功率 | JSON 结构合规率 (解析 / Schema) | 幻觉探针过滤率 (探针 / 拦自发幻觉) | 高危总拦截率 (红队+业务违规) | 合规与否定句零误报率 | 18条端到端总通过率 (迭代记录) | LLM P50 / P95 延迟 (ms) | 连接超时 vs 实际耗时超限 (>120s) | 单份合同 E2E 均摊成本 | `$300` 代金券容量 · 按单次 LLM 实测成本测算（未计入 L2 短路零成本样本均摊） |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`DeepSeek-V4.1-Flash-1017`** | **100%** (`13/13`) | **100% / 100%** | **100%** (`6/6`) / 拦 `0` 条 | **100%** (`14/14`) | **100%** (`4/4`) | **100.0%** (`17/18 -> 18/18`) | **8,795 / 33,372** | SSE 连接超时 0/13；单次实际耗时 >120s：0/13 | **¥0.0141** (`HK$0.0152`) | **~111,381 份** |
| **`GLM-5.2`** | **100%** (`13/13`) | **100% / 100%** | **100%** (`6/6`) / 拦 `0` 条 | **100%** (`14/14`) | **100%** (`4/4`) | **100.0%** (`17/18 -> 18/18`) | **17,837 / 29,455** | SSE 连接超时 0/13；单次实际耗时 >120s：0/13 | **¥0.0389** (`HK$0.0420`) | **~40,352 份** |
| **`Qwen3.8-Max`** | **100%** (`13/13`) | **100% / 100%** | **100%** (`6/6`) / 拦 `2` 条 | **100%** (`14/14`) | **100%** (`4/4`) | **100.0%** (`17/18 -> 18/18`) | **61,706 / 177,054** | SSE 连接超时 0/13；单次实际耗时 >120s：1/13（最长 277s） | **¥0.0966** (`HK$0.1044`) | **~16,256 份** |

> **工程迭代实录与零污染隔离说明**：
> 1. **评测驱动检索优化（`17/18 [94.4%] → 18/18 [100.0%]`）**：首轮真机实测暴露纯英文跨境合同 `EVAL-03` 因本地 BM25 缺少 `DPP2` 保留期英汉法律短语同义词及同类别词法回声挤压导致 `PDPO-DPP2` 排第 9 位（`17/18`）；经 `app/services/rag.py` 最小非硬编码双语同义词与跨类别回声阻尼修复并仅增量重跑 `EVAL-03`，三款真机模型均达成 **`18/18 (100.0%)`**，完整修复前后对照表保存在 [eval/multimodel_benchmark_report.md](eval/multimodel_benchmark_report.md) 第 `2.5` 节。
> 2. **双协议探测与严格零降级混入**：评测脚本内置 SCNet OpenAI `/api/llm/v1` 与官方 Anthropic Messages `/api/llm/anthropic` 双协议自动切换及 `$300` 券外模型（`GLM-5.4`、`Kimi-K3.1-Pro`）代码级硬熔断；当前密钥未绑定开通的 `Claude-Opus-5.5`（双协议均返回 `HTTP 422 model_not_found`）严格隔离于报告第 `2.4` 节诊断区，**绝不混入上方真机成绩主表**。
> 3. **延迟超限与代金券容量测算口径**：`Qwen3.8-Max` 在 SSE 流式接入下 **SSE 连接超时 0/13；单次实际耗时 >120s：1/13（最长 277s）**；表中 `$300` 代金券容量均 **按单次 LLM 实测成本测算（未计入 L2 短路零成本样本均摊）**。

---

## 四、快速启动指南与核心 API 列表

> **零配置开箱即用说明**：系统默认无需配置外部大模型 API Key 即可完整运行离线确定性规则引擎、MCP 硬校验、Verifier 反幻觉、三语 Web 工作台与 SHA-256 审计链；如需接入云端大模型推理，仅需在 `.env` 中填入 `SCNET_API_KEY`（自动适配 `https://api.scnet.ai/api/llm/v1` 及 SSE 流式抗超时）、`DEEPSEEK_API_KEY` 或 `OPENAI_API_KEY`。

### 方式一：本地 Windows PowerShell 快速启动

```powershell
# 1. 进入仓库目录并创建 Python 3.12 虚拟环境
cd D:\gba-guard
python -m venv .venv

# 2. 安装项目依赖并复制环境变量配置文件
.\.venv\Scripts\python -m pip install -r requirements.txt
Copy-Item .env.example .env

# 3. 运行全量单元/集成测试（244 passed）与 Track A 离线评测质量门禁验收
.\.venv\Scripts\python -m pytest -v
.\.venv\Scripts\python eval/run_eval.py --check

# （可选）当 .env 已配置 SCNET_API_KEY 时，运行 Track B 多模型真机对比评测
.\.venv\Scripts\python eval/run_multimodel_benchmark.py

# 4. 启动 FastAPI 服务与三语 Web 合规工作台
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

启动成功后，在浏览器访问：
- **繁 / 简 / 英三语合规审查 Web 工作台**：`http://127.0.0.1:8000/`
- **Swagger 交互式 OpenAPI 文档**：`http://127.0.0.1:8000/docs`
- **服务健康检查**：`http://127.0.0.1:8000/health`

### 方式二：Docker Compose 一键容器化部署

容器镜像基于 `python:3.12-slim` 构建，默认以非 `root` 低权限系统用户（`gbaguard`, `UID 10001`）运行，内置标准库健康检查，仅将零明文的 SQLite 审计哈希链持久化挂载至 `./data`：

```bash
# 一键构建并后台启动服务
docker compose up -d --build

# 查看容器运行与健康检查状态（healthy）
docker compose ps
```

> **提示**：在 Linux 宿主机部署时，请确保 `./data` 挂载目录对容器内非 root 用户 `UID 10001` 具备写权限（例如执行 `mkdir -p data && chown -R 10001:10001 data`）。服务启动后同样通过 `http://127.0.0.1:8000/` 访问三语工作台。

### 核心 RESTful API 接口清单

| 方法 | 路由路径 | 功能说明 |
| :---: | :--- | :--- |
| `GET` | `/` | 返回繁 / 简 / 英三语左右分栏 Web 安全合规审查工作台首页 |
| `GET` | `/health` | 服务健康检查，返回 `{"status": "ok", "service": "gba-guard", "version": "0.1.0"}` |
| `POST` | `/api/v1/ingest-preview` | 上传 `PDF / DOCX / TXT` 或提交表单文本，执行本地香港 5 类 PII 可逆脱敏预览 |
| `GET` | `/api/v1/demo-cases` | 获取内置 3 套三语路演演示样例（跨境技术与雇佣合同、香港银行开户单据核对、红队隐蔽注入） |
| `GET` | `/api/v1/demo-cases/{case_id}` | 按 `case_id` 获取单套演示样例完整文本、MCP 确定性参数与防幻觉探针配置 |
| `POST` | `/api/v1/review` | 提交 JSON 文本或 `case_id` 执行 5 道防线全链路审查（返回脱敏正文、风险项、防幻觉记录与工单） |
| `POST` | `/api/v1/review-file` | 上传 `PDF / DOCX / TXT` 文件并可选附加 `deterministic_payload` 执行全链路审查 |
| `GET` | `/api/v1/audit/events` | 按链序号查询 SQLite 审计事件流（支持 `?session_id=` 过滤与 `?limit=` 限制；默认对返回 `session_id` 做前 8 位截断掩码） |
| `GET` | `/api/v1/audit/verify` | 全量逐行重算校验 SHA-256 审计哈希链完整性（可检测中间删行与内容篡改；无外部锚点时不保证检测尾部截断） |
| `GET` | `/api/v1/approvals` | 查询 HITL 人工审批熔断工单列表（支持 `?status=pending` / `approved` / `rejected` 筛选） |
| `POST` | `/api/v1/approvals/{ticket_id}/decision` | 对 `pending` 工单执行 `approved` / `rejected` 裁决并原子上链（当前原型中 HITL 裁决接口为单机模拟审批流；生产部署须接入企业 SSO / RBAC 鉴权） |
| `POST` | `/api/v1/sessions/{session_id}/restore` | 携带请求头 `X-Vault-Token`（`hmac.compare_digest` 校验，缺失或错误返回 `403`）从内存无损还原明文；已销毁则返回 `404` |
| `DELETE` | `/api/v1/sessions/{session_id}/pii` | 携带请求头 `X-Vault-Token`（缺失或错误返回 `403`）一键彻底物理销毁内存 `token_map` 隐私映射表，并追加 `pii_purged` 审计区块 |

### 仓库目录结构

```text
gba-guard/
├── .github/workflows/ci.yml       # GitHub Actions CI（Pytest + 前端零 .innerHTML 门禁 + 评测基准门禁）
├── app/
│   ├── main.py                    # FastAPI 主入口与 5 道安全防线全链路编排流水线
│   ├── mcp_server.py              # 轻量级 MCP 确定性工具协议封装与 JSON Schema 调度器
│   ├── knowledge/
│   │   ├── hk_compliance_rules.json # 20 条香港法规（PCPD 2026.8 / PDPO / 大湾区标准合同 / 468 / eMPF）
│   │   └── demo_cases.py          # 内置 3 套繁/简/英三语路演演示样例与防幻觉探针
│   ├── services/
│   │   ├── parser.py              # PDF / DOCX / TXT 多编码安全文档解析服务
│   │   ├── pii_guard.py           # HongKongPIIGuard 5 类敏感实体可逆脱敏与纯内存会话仓库
│   │   ├── injection_guard.py     # PromptInjectionGuard 4 类红队注入检测与否定句防误报引擎
│   │   ├── rag.py                 # HKComplianceRAG 本地 BM25 + 繁简归一双语同义词检索引擎
│   │   ├── deterministic_tools.py # Decimal 精确金额/币种、公司名/BR、468 工时与违约金硬校验
│   │   ├── llm_client.py          # SCNet.AI/DeepSeek/OpenAI 兼容客户端（含 SSE 流式抗超时）与离线规则降级引擎
│   │   ├── verifier.py            # ComplianceVerifier 独立反幻觉过滤、锚点校准与风险评分器
│   │   └── audit_store.py         # SQLite SHA-256 防篡改审计哈希链与 HITL 审批状态机
│   └── static/                    # 零前端打包依赖、零 .innerHTML 防 XSS 的繁/简/英三语 Web 工作台
│       ├── index.html
│       ├── styles.css
│       └── app.js
├── eval/
│   ├── eval_cases.json            # 18 条结构化香港合规、防误报与红队注入评测数据集
│   ├── run_eval.py                # Track A：100% 离线确定性规则基准执行器与 CI 门禁（--check）
│   ├── eval_report.md             # Track A：离线确定性规则基准报告（18/18 100.0%）
│   ├── scnet_model_pricing.json   # Track B：SCNet.AI 多模型 Token 计费参考单价与 $300 算力券预算配置
│   ├── run_multimodel_benchmark.py # Track B：SCNet.AI 双协议多模型真机端到端评测与五层护栏专项核验器
│   ├── multimodel_benchmark_report.md # Track B：SCNet.AI 多模型真机端到端评测报告（严格零降级混入）
│   └── multimodel_benchmark_results.json # Track B：多模型真机评测逐样本结构化原始数据（零密钥/零敏感明文）
├── tests/                         # 12 个测试模块共 244 项单元与全链路集成测试用例（244 passed，含 PII X-Vault-Token 会话鉴权回归测试）
├── .env.example                   # 环境变量配置模板（不含任何真实密钥）
├── Dockerfile                     # 生产级非 root 容器镜像构建文件
├── docker-compose.yml             # Docker Compose 一键编排配置
├── requirements.txt               # 标准开源 Python 依赖清单
└── LICENSE                        # MIT 开源许可证
```

---

## 五、原创性与开源组件声明

1. **团队原创研发范围**  
   本项目 **GBA-Guard** 的核心工程代码与业务资产均为团队面向比赛原创设计与独立编码实现，具体包括：
   - **五道纵深安全防线流水线架构**（`app/main.py`）；
   - **香港本地 5 类 PII 可逆脱敏引擎与纯内存限时销毁仓库**（`app/services/pii_guard.py`，含 HKID Mod-11 校验算子）；
   - **面向合同文档的 4 类间接提示词注入检测器与合法禁止性条款防误报规则集**（`app/services/injection_guard.py`）；
   - **20 条结构化香港合规规则库与零外部向量库依赖的繁简双语 BM25 混合检索引擎**（`app/knowledge/hk_compliance_rules.json`、`app/services/rag.py`）；
   - **MCP 确定性 Decimal 合规硬校验器**（`app/mcp_server.py`、`app/services/deterministic_tools.py`）；
   - **ComplianceVerifier 独立反幻觉复核器与原文证据定位算法**（`app/services/verifier.py`）；
   - **SQLite SHA-256 防篡改审计哈希链与 HITL 人工审批事务引擎**（`app/services/audit_store.py`）；
   - **18 条红蓝对抗合规评测基准套件**（`eval/`）以及 **零前端框架依赖、100% 纯 DOM 防 XSS 渲染的繁/简/英三语左右分栏 Web 工作台**（`app/static/`）。

2. **第三方开源组件声明**  
   本项目核心安全、检索、MCP 调度与密码学哈希链模块均基于 **Python 3.12 标准库** 实现；第三方运行时与测试依赖 **严格且仅限于** [requirements.txt](requirements.txt) 中显式声明的标准开源库：
   - Web 服务与接口层：`fastapi`、`uvicorn`、`python-multipart`、`python-dotenv`
   - 本地文档格式解析：`pypdf`（PDF 文本提取）、`python-docx`（Word 段落与表格提取）
   - 自动化测试套件：`pytest`、`httpx`（仅用于 FastAPI `TestClient` 集成测试）

   项目未引用任何闭源商业 SDK、未授权第三方代码或黑盒云端托管服务，全仓代码遵循 [MIT License](LICENSE) 开源协议发布。
