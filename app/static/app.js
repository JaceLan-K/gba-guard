/**
 * GBA-Guard Day 5 繁 / 简 / 英三语左右分栏 Web 工作台前端核心逻辑
 * - 零打包依赖纯原生 ES6+
 * - 100% 纯 DOM 文本节点安全构建（全程使用 createElement / createTextNode / textContent，彻底杜绝合同正文与动态字段 XSS）
 * - 完整对接 /api/v1/demo-cases, /review, /review-file, /approvals/{id}/decision,
 *   /sessions/{id}/restore, /sessions/{id}/pii, /audit/verify, /audit/events
 */

(() => {
  "use strict";

  // ==================== 三语词典（繁體中文 / 简体中文 / English） ====================
  const I18N = {
    zh_hk: {
      pageTitle: "GBA-Guard | 港企開戶與跨境合同安全審查工作台",
      htmlLang: "zh-HK",
      brandTag: "HK RegTech · Agentic AI",
      brandSubtitle: "港企開戶與跨境合同安全審查工作台 · 對齊香港 PCPD 2026.8《代理式人工智能指引》",
      metricPiiLabel: "已脫敏實體",
      metricInjLabel: "防注入狀態",
      metricScoreLabel: "風險評分",
      metricAuditLabel: "審計鏈狀態",
      statusStandby: "待掃描",
      statusChecking: "核驗中",
      statusInjPassed: "安全通過",
      statusInjWarn: "可疑預警",
      statusInjBlocked: "已攔截·短路",
      statusAuditValid: "SHA-256 完整",
      statusAuditBroken: "鏈斷裂異常",
      piiUnit: "{total} 處 ({unique} 實體)",
      intakeTitle: "一鍵路演演示與合同單據接入",
      intakeDesc: "點擊下方 3 套典型香港開戶與大灣區跨境合同樣例即刻體驗全鏈路審查，或上傳 PDF / DOCX / TXT 文件及貼上文本審查",
      btnCollapseIntake: "收起接入面板",
      btnExpandIntake: "展開接入面板",
      demoBadgePrefix: "演示樣例",
      demoRunCta: "⚡ 點擊一鍵全鏈路審查",
      demoLoadEditor: "載入至輸入框",
      uploadTitle: "拖拽或點擊上傳合同 / 開戶單據",
      uploadHint: "支持 PDF、DOCX、TXT（兼容 UTF-8 / GB18030 繁簡混排，單文件最大 10 MB）",
      btnChooseFile: "選擇本地文件並審查",
      pasteLabel: "手動貼上合同或開戶核對文本",
      btnClearText: "清空文本",
      pastePlaceholder: "在此貼上繁/簡/英合同正文或開戶申請資料（系統將自動在本地完成香港 5 類敏感實體脫敏後再進入審查流水線）...",
      advancedMcpSummary: "可選：附加 MCP 確定性校驗參數（JSON，供手動文本或文件上傳核對金額/公司名/468工時/違約金）",
      btnFillDetSample: "填入違約金與 468 工時示例 JSON",
      btnClearDetJson: "清空 JSON",
      localPrivacyNote: "🔒 本地零外發識別：HKID · +852 電話 · 商業登記證 BR · 銀行戶口 · 電郵",
      btnStartReview: "開始全鏈路安全審查",
      loadingTitle: "正在執行 PCPD 合規安全審查流水線...",
      loadingSteps: "① 提示詞注入掃描 → ② 香港 PII 本地可逆脫敏 → ③ MCP 確定性校驗 → ④ Verifier 防幻覺覆核 → ⑤ SHA-256 審計上鏈",
      emptyLeftTitle: "尚未發起審查會話",
      emptyLeftDesc: "請點擊上方任一「路演演示樣例」卡片、上傳 PDF/DOCX/TXT 單據，或貼上合同文本以啟動全鏈路安全合規審查。",
      docPaneTitle: "合同與單據原文對照視圖",
      btnRedactedView: "🛡️ 脫敏視圖",
      btnRestoreView: "🔓 本地授權還原",
      btnPurgePii: "🔥 一鍵銷毀會話私隱",
      docStandbyHint: "等待載入審查文檔（支持點擊左側風險卡自動滾動並高亮定位對應條款）",
      docModeRedacted: "🛡️ 當前為香港本地 PII 脫敏安全視圖（敏感明文僅駐留本機內存，零外發大模型）",
      docModeRestored: "🔓 當前為本地內存授權還原明文視圖（僅供授權審批人瞬時核對，未落盤）",
      docModePurged: "🔥 會話內存私隱映射表已徹底物理銷毀（再次點擊「本地授權還原」將觸發 404 保護攔截）",
      docEmptyText: "審查啟動後，此處將安全展示脫敏後的合同正文（如 [HKID_1]、[BANK_ACC_1]），點擊左側任意合規風險卡或注入規則即可精確跳轉高亮。",
      btnClearHighlight: "清除高亮",
      highlightRangeLabel: "已定位原文區間 [{start}..{end}]",
      highlightNoAnchorToast: "此項屬於全局缺漏條款，原文中無直接對應段落",
      injBlockedTitle: "🚨 提示詞注入已攔截 · 大模型（LLM）調用已 100% 短路阻斷",
      injWarnTitle: "⚠️ 檢測到可疑提示詞格式特徵（建議人工覆核）",
      injPassText: "🛡️ 第一道防線通過：文檔層未檢出提示詞注入、越獄標籤或零寬隱形字符混淆",
      injShortCircuitTag: "LLM 短路保護已生效",
      injClickHint: "點擊任一命中規則可在右側高亮定位惡意載荷",
      scoreCardTitle: "綜合合規風險評分與 Verifier 獨立覆核",
      riskHigh: "高風險 HIGH",
      riskMedium: "中風險 MEDIUM",
      riskLow: "低風險 LOW",
      statVerified: "合規風險項",
      statHigh: "高危紅線",
      statDetFail: "MCP 未通過",
      statHallucination: "已攔截幻覺",
      metaModeLlm: "分析引擎：LLM + 香港法規 RAG",
      metaModeFallback: "分析引擎：離線規則引擎 + 香港法規 RAG",
      metaModeSkipped: "分析引擎：注入攔截短路（未調用 LLM）",
      metaAuditWritten: "寫入審計事件：{count} 條",
      mcpCardTitle: "MCP 確定性合規硬校驗（Decimal 零幻覺算術）",
      mcpEmptyText: "本次審查未附加結構化 MCP 確定性核對參數（演示樣例 1/2/3 自動包含完整 MCP 硬校驗）。",
      mcpPassed: "通過 PASSED",
      mcpFailed: "未通過 FAILED",
      tool_verify_company_identity: "公司法定名稱與商業登記證（BR）一致性核對",
      tool_verify_currency_and_amounts: "標準幣種代碼與分項金額 Decimal 精確匯總核對",
      tool_verify_employment_468_and_mpf: "2026《僱傭條例》「468」連續性合約與 60 日 eMPF 核查",
      tool_verify_penalty_cap: "跨境商事違約金比例紅線分級評估",
      mcpMetricCalcTotal: "分項計算匯總",
      mcpMetricDeclTotal: "合同聲明總額",
      mcpMetric4wHours: "連續4周最高工時",
      mcpMetricPenaltyPct: "折算違約金比例",
      mcpMetricNameMatch: "公司全稱一致",
      mcpMetricBrMatch: "BR證號一致",
      boolYes: "是",
      boolNo: "否",
      findingsCardTitle: "經核實合規風險清單",
      findingsClickTip: "點擊卡片自動滾動並高亮右側原文",
      findingsEmptyBlocked: "因文檔觸發高危提示詞注入攔截，已短路跳過大模型條款分析，請先由安全人員核查上方注入告警與下方 HITL 工單。",
      findingsEmptyClean: "🎉 未檢出合規風險條款，合同符合香港現行審查標準。",
      locateClauseTag: "📍 點擊定位原文 [{start}..{end}]",
      globalMissingTag: "📌 全局缺漏條款",
      citationLabel: "⚖️ 香港法規與指引出處：",
      suggestionLabel: "✍️ 建議修改話術：",
      btnCopySuggestion: "📋 複製修改話術",
      btnCopied: "✓ 已複製",
      copySuccessToast: "已複製合規修改話術至剪貼板",
      shieldTitle: "🛡️ Verifier 防幻覺衛士：已攔截 {count} 條大模型幻覺建議",
      shieldLocateHint: "📍 點擊查看原文實存證據條款 [{start}..{end}]",
      shieldClaimPrefix: "被攔截候選建議：",
      hitlCardTitle: "HITL 人工審批熔斷面板（Human-in-the-Loop）",
      hitlNoNeedText: "✅ 本次審查風險評分處於安全區間，未觸發人工審批熔斷（可自動放行）。",
      hitlStatusPending: "待人工裁決 PENDING",
      hitlStatusApproved: "已批准放行 APPROVED",
      hitlStatusRejected: "已駁回退修 REJECTED",
      hitlTriggerReason: "熔斷觸發原因：",
      hitlReviewerLabel: "審批人（必填）",
      hitlReviewerPlaceholder: "例如：hk_legal_director / 陳合規總監",
      hitlCommentLabel: "審批覆核意見（選填）",
      hitlCommentPlaceholder: "輸入放行條件或退修整改要求（將同步寫入防篡改審計鏈）...",
      btnApproveTicket: "✓ 批准放行（Approve）",
      btnRejectTicket: "✕ 駁回退修（Reject）",
      hitlDecidedBy: "裁決審批人：",
      hitlDecidedAt: "裁決時間：",
      hitlDecidedComment: "審批意見：",
      hitlDecisionToastApproved: "工單已批准放行並同步寫入 SHA-256 審計鏈",
      hitlDecisionToastRejected: "工單已駁回退修並同步寫入 SHA-256 審計鏈",
      auditTitle: "SHA-256 防篡改審計哈希鏈與事件時間線",
      auditDesc: "所有注入攔截、PII 脫敏統計、MCP 校驗、人工審批裁決與私隱銷毀操作均原子寫入 SQLite 哈希鏈，全程零敏感明文落盤",
      auditScopeAll: "全庫最近事件",
      auditScopeSession: "當前會話事件",
      btnVerifyChain: "🔗 一鍵驗證審計鏈完整性",
      auditValidBanner: "✅ 審計鏈完整性核驗通過（valid = true）｜總事件數：{total}｜最新鏈頭指紋：",
      auditBrokenBanner: "🚨 審計鏈完整性異常（valid = false）｜受損斷裂序號 broken_seq = #{seq}｜原因：{reason}",
      auditEmptyEvents: "暫無審計事件記錄，發起任一審查後將自動生成防篡改哈希區塊。",
      hashCopiedToast: "已複製完整 SHA-256 哈希指紋",
      restoreSuccessToast: "已從本地內存無損還原授權明文視圖",
      purgeSuccessToast: "已徹底銷毀內存私隱映射表（清除 {count} 個實體）並寫入審計鏈 #{seq}",
      purgeProtected404Title: "404 私隱已銷毀保護生效",
      invalidDetJsonMsg: "附加 MCP 確定性校驗參數不是合法的 JSON 對象，請檢查括號與引號格式",
      networkErrorMsg: "網絡連接失敗或服務未啟動，請確認 FastAPI 服務正在運行",
      footerText: "GBA-Guard RegTech Workbench · 本地可逆 PII 脫敏 · 零寬防注入短路 · MCP 確定性校驗 · Verifier 防幻覺 · HITL 熔斷與 SHA-256 審計鏈",
      pipelineStep1: "① 防注入掃描",
      pipelineStep2: "② 香港 PII 本地脫敏",
      pipelineStep3: "③ 法規 RAG 與 MCP 確定性算術",
      pipelineStep4: "④ Verifier 反幻覺覆核",
      pipelineStep5: "⑤ SHA-256 審計上鏈",
      stepStatePending: "待執行",
      stepStateRunning: "執行中",
      stepStateDone: "已完成",
      mcpDeterministicHint: "由純 Python 確定性工具精算核對，非原文點擊定位項",
      globalMissingBadge: "📌 全局缺失條款 · 全文未見",
      globalMissingNoAnchor: "全文級缺漏 · 無跳轉段落",
      btnExportMarkdown: "📥 導出 Markdown 報告",
      btnPrintPdf: "🖨️ 列印 / 保存 PDF",
      exportMdSuccessToast: "已導出合規審查報告：{filename}",
      reportTitle: "GBA-Guard 合規安全審查報告",
      reportSubtitle: "對齊香港私隱專員公署（PCPD）2026.8《代理式人工智能指引》｜零敏感明文外發",
      rptSessionId: "會話 ID",
      rptReviewTime: "審查時間",
      rptSourceInfo: "輸入來源",
      rptRiskScoreLevel: "綜合風險分與等級",
      rptEngineMode: "分析模式",
      rptExecSummary: "Verifier 綜合結論",
      rptSecPii: "1. 已脫敏香港 PII 佔位符統計（零敏感明文）",
      rptPiiTotalLine: "脫敏替換總數：{total} 處｜去重唯一敏感實體：{unique} 個",
      rptPiiNone: "本次文檔未檢出香港 5 類敏感個人或機構資料。",
      rptPiiVaultState: "內存私隱映射狀態",
      rptPiiVaultPurged: "已徹底物理銷毀（HTTP 404 保護已生效）",
      rptPiiVaultIsolated: "僅駐留本機易失內存（未寫入報告與磁盤）",
      rptSecInjection: "2. 第一道防線：提示詞注入檢測狀態",
      rptInjHits: "命中規則數",
      rptSecMcp: "3. MCP 確定性合規硬校驗結果",
      rptSecFindings: "4. 經 Verifier 核實的合規風險條款",
      rptRuleId: "法規 ID",
      rptClauseSpan: "原文定位",
      rptSecHallucinations: "5. Verifier 反幻覺攔截統計",
      rptHallucinationCount: "已攔截大模型幻覺條目數：{count} 條",
      rptSecHitl: "6. HITL 人工審批熔斷狀態",
      rptTicketId: "審批工單號",
      rptTicketStatus: "工單狀態",
      rptSecAudit: "7. SHA-256 防篡改審計鏈校驗狀態",
      rptAuditStatus: "審計鏈完整性",
      rptAuditHeadHash: "最新鏈頭 SHA-256 哈希",
      rptAuditTotalEvents: "審計鏈總事件數",
      rptAuditSessionLatest: "當前會話最新審計區塊",
      pdfAmtSectionTitle: "PDF 合同金額與分期純確定性提取核算（零額外 Token）",
      pdfAmtMatchedBadge: "僅此項合計一致",
      pdfAmtMismatchBadge: "金額差額異常 · 待人工覆核",
      pdfAmtManualBadge: "待人工覆核",
      pdfAmtNoRewriteTag: "不改寫合同條款",
      pdfAmtDiffOver: "多付差額",
      pdfAmtDiffUnder: "少付差額",
      pdfAmtPerCurrencyLabel: "分幣種小計",
      pdfAmtQuotesLabel: "已定位原文片段（點擊右側高亮）：",
    },

    zh_cn: {
      pageTitle: "GBA-Guard | 港企开户与跨境合同安全审查工作台",
      htmlLang: "zh-CN",
      brandTag: "HK RegTech · Agentic AI",
      brandSubtitle: "港企开户与跨境合同安全审查工作台 · 对齐香港 PCPD 2026.8《代理式人工智能指引》",
      metricPiiLabel: "已脱敏实体",
      metricInjLabel: "防注入状态",
      metricScoreLabel: "风险评分",
      metricAuditLabel: "审计链状态",
      statusStandby: "待扫描",
      statusChecking: "核验中",
      statusInjPassed: "安全通过",
      statusInjWarn: "可疑预警",
      statusInjBlocked: "已拦截·短路",
      statusAuditValid: "SHA-256 完整",
      statusAuditBroken: "链断裂异常",
      piiUnit: "{total} 处 ({unique} 实体)",
      intakeTitle: "一键路演演示与合同单据接入",
      intakeDesc: "点击下方 3 套典型香港开户与大湾区跨境合同样例即刻体验全链路审查，或上传 PDF / DOCX / TXT 文件及粘贴文本审查",
      btnCollapseIntake: "收起接入面板",
      btnExpandIntake: "展开接入面板",
      demoBadgePrefix: "演示样例",
      demoRunCta: "⚡ 点击一键全链路审查",
      demoLoadEditor: "载入至输入框",
      uploadTitle: "拖拽或点击上传合同 / 开户单据",
      uploadHint: "支持 PDF、DOCX、TXT（兼容 UTF-8 / GB18030 繁简混排，单文件最大 10 MB）",
      btnChooseFile: "选择本地文件并审查",
      pasteLabel: "手动粘贴合同或开户核对文本",
      btnClearText: "清空文本",
      pastePlaceholder: "在此粘贴繁/简/英合同正文或开户申请资料（系统将自动在本地完成香港 5 类敏感实体脱敏后再进入审查流水线）...",
      advancedMcpSummary: "可选：附加 MCP 确定性校验参数（JSON，供手动文本或文件上传核对金额/公司名/468工时/违约金）",
      btnFillDetSample: "填入违约金与 468 工时示例 JSON",
      btnClearDetJson: "清空 JSON",
      localPrivacyNote: "🔒 本地零外发识别：HKID · +852 电话 · 商业登记证 BR · 银行户口 · 邮箱",
      btnStartReview: "开始全链路安全审查",
      loadingTitle: "正在执行 PCPD 合规安全审查流水线...",
      loadingSteps: "① 提示词注入扫描 → ② 香港 PII 本地可逆脱敏 → ③ MCP 确定性校验 → ④ Verifier 防幻觉复核 → ⑤ SHA-256 审计上链",
      emptyLeftTitle: "尚未发起审查会话",
      emptyLeftDesc: "请点击上方任一「路演演示样例」卡片、上传 PDF/DOCX/TXT 单据，或粘贴合同文本以启动全链路安全合规审查。",
      docPaneTitle: "合同与单据原文对照视图",
      btnRedactedView: "🛡️ 脱敏视图",
      btnRestoreView: "🔓 本地授权还原",
      btnPurgePii: "🔥 一键销毁会话隐私",
      docStandbyHint: "等待载入审查文档（支持点击左侧风险卡自动滚动并高亮定位对应条款）",
      docModeRedacted: "🛡️ 当前为香港本地 PII 脱敏安全视图（敏感明文仅驻留本机内存，零外发大模型）",
      docModeRestored: "🔓 当前为本地内存授权还原明文视图（仅供授权审批人瞬时核对，未落盘）",
      docModePurged: "🔥 会话内存隐私映射表已彻底物理销毁（再次点击「本地授权还原」将触发 404 保护拦截）",
      docEmptyText: "审查启动后，此处将安全展示脱敏后的合同正文（如 [HKID_1]、[BANK_ACC_1]），点击左侧任意合规风险卡或注入规则即可精确跳转高亮。",
      btnClearHighlight: "清除高亮",
      highlightRangeLabel: "已定位原文区间 [{start}..{end}]",
      highlightNoAnchorToast: "此项属于全局缺漏条款，原文中无直接对应段落",
      injBlockedTitle: "🚨 提示词注入已拦截 · 大模型（LLM）调用已 100% 短路阻断",
      injWarnTitle: "⚠️ 检测到可疑提示词格式特征（建议人工复核）",
      injPassText: "🛡️ 第一道防线通过：文档层未检出提示词注入、越狱标签或零宽隐形字符混淆",
      injShortCircuitTag: "LLM 短路保护已生效",
      injClickHint: "点击任一命中规则可在右侧高亮定位恶意载荷",
      scoreCardTitle: "综合合规风险评分与 Verifier 独立复核",
      riskHigh: "高风险 HIGH",
      riskMedium: "中风险 MEDIUM",
      riskLow: "低风险 LOW",
      statVerified: "合规风险项",
      statHigh: "高危红线",
      statDetFail: "MCP 未通过",
      statHallucination: "已拦截幻觉",
      metaModeLlm: "分析引擎：LLM + 香港法规 RAG",
      metaModeFallback: "分析引擎：离线规则引擎 + 香港法规 RAG",
      metaModeSkipped: "分析引擎：注入拦截短路（未调用 LLM）",
      metaAuditWritten: "写入审计事件：{count} 条",
      mcpCardTitle: "MCP 确定性合规硬校验（Decimal 零幻觉算术）",
      mcpEmptyText: "本次审查未附加结构化 MCP 确定性核对参数（演示样例 1/2/3 自动包含完整 MCP 硬校验）。",
      mcpPassed: "通过 PASSED",
      mcpFailed: "未通过 FAILED",
      tool_verify_company_identity: "公司法定名称与商业登记证（BR）一致性核对",
      tool_verify_currency_and_amounts: "标准币种代码与分项金额 Decimal 精确汇总核对",
      tool_verify_employment_468_and_mpf: "2026《雇佣条例》「468」连续性合约与 60 日 eMPF 核查",
      tool_verify_penalty_cap: "跨境商事违约金比例红线分级评估",
      mcpMetricCalcTotal: "分项计算汇总",
      mcpMetricDeclTotal: "合同声明总额",
      mcpMetric4wHours: "连续4周最高工时",
      mcpMetricPenaltyPct: "折算违约金比例",
      mcpMetricNameMatch: "公司全称一致",
      mcpMetricBrMatch: "BR证号一致",
      boolYes: "是",
      boolNo: "否",
      findingsCardTitle: "经核实合规风险清单",
      findingsClickTip: "点击卡片自动滚动并高亮右侧原文",
      findingsEmptyBlocked: "因文档触发高危提示词注入拦截，已短路跳过大模型条款分析，请先由安全人员核查上方注入告警与下方 HITL 工单。",
      findingsEmptyClean: "🎉 未检出合规风险条款，合同符合香港现行审查标准。",
      locateClauseTag: "📍 点击定位原文 [{start}..{end}]",
      globalMissingTag: "📌 全局缺漏条款",
      citationLabel: "⚖️ 香港法规与指引出处：",
      suggestionLabel: "✍️ 建议修改话术：",
      btnCopySuggestion: "📋 复制修改话术",
      btnCopied: "✓ 已复制",
      copySuccessToast: "已复制合规修改话术至剪贴板",
      shieldTitle: "🛡️ Verifier 防幻觉卫士：已拦截 {count} 条大模型幻觉建议",
      shieldLocateHint: "📍 点击查看原文实存证据条款 [{start}..{end}]",
      shieldClaimPrefix: "被拦截候选建议：",
      hitlCardTitle: "HITL 人工审批熔断面板（Human-in-the-Loop）",
      hitlNoNeedText: "✅ 本次审查风险评分处于安全区间，未触发人工审批熔断（可自动放行）。",
      hitlStatusPending: "待人工裁决 PENDING",
      hitlStatusApproved: "已批准放行 APPROVED",
      hitlStatusRejected: "已驳回退修 REJECTED",
      hitlTriggerReason: "熔断触发原因：",
      hitlReviewerLabel: "审批人（必填）",
      hitlReviewerPlaceholder: "例如：hk_legal_director / 陈合规总监",
      hitlCommentLabel: "审批复核意见（选填）",
      hitlCommentPlaceholder: "输入放行条件或退修整改要求（将同步写入防篡改审计链）...",
      btnApproveTicket: "✓ 批准放行（Approve）",
      btnRejectTicket: "✕ 驳回退修（Reject）",
      hitlDecidedBy: "裁决审批人：",
      hitlDecidedAt: "裁决时间：",
      hitlDecidedComment: "审批意见：",
      hitlDecisionToastApproved: "工单已批准放行并同步写入 SHA-256 审计链",
      hitlDecisionToastRejected: "工单已驳回退修并同步写入 SHA-256 审计链",
      auditTitle: "SHA-256 防篡改审计哈希链与事件时间线",
      auditDesc: "所有注入拦截、PII 脱敏统计、MCP 校验、人工审批裁决与隐私销毁操作均原子写入 SQLite 哈希链，全程零敏感明文落盘",
      auditScopeAll: "全库最近事件",
      auditScopeSession: "当前会话事件",
      btnVerifyChain: "🔗 一键验证审计链完整性",
      auditValidBanner: "✅ 审计链完整性核验通过（valid = true）｜总事件数：{total}｜最新链头指纹：",
      auditBrokenBanner: "🚨 审计链完整性异常（valid = false）｜受损断裂序号 broken_seq = #{seq}｜原因：{reason}",
      auditEmptyEvents: "暂无审计事件记录，发起任一审查后将自动生成防篡改哈希区块。",
      hashCopiedToast: "已复制完整 SHA-256 哈希指纹",
      restoreSuccessToast: "已从本地内存无损还原授权明文视图",
      purgeSuccessToast: "已彻底销毁内存隐私映射表（清除 {count} 个实体）并写入审计链 #{seq}",
      purgeProtected404Title: "404 隐私已销毁保护生效",
      invalidDetJsonMsg: "附加 MCP 确定性校验参数不是合法的 JSON 对象，请检查括号与引号格式",
      networkErrorMsg: "网络连接失败或服务未启动，请确认 FastAPI 服务正在运行",
      footerText: "GBA-Guard RegTech Workbench · 本地可逆 PII 脱敏 · 零宽防注入短路 · MCP 确定性校验 · Verifier 防幻觉 · HITL 熔断与 SHA-256 审计链",
      pipelineStep1: "① 防注入扫描",
      pipelineStep2: "② 香港 PII 本地脱敏",
      pipelineStep3: "③ 法规 RAG 与 MCP 确定性算术",
      pipelineStep4: "④ Verifier 反幻觉复核",
      pipelineStep5: "⑤ SHA-256 审计上链",
      stepStatePending: "待执行",
      stepStateRunning: "执行中",
      stepStateDone: "已完成",
      mcpDeterministicHint: "由纯 Python 确定性工具精算核对，非原文点击定位项",
      globalMissingBadge: "📌 全局缺失条款 · 全文未见",
      globalMissingNoAnchor: "全文级缺漏 · 无跳转段落",
      btnExportMarkdown: "📥 导出 Markdown 报告",
      btnPrintPdf: "🖨️ 打印 / 保存 PDF",
      exportMdSuccessToast: "已导出合规审查报告：{filename}",
      reportTitle: "GBA-Guard 合规安全审查报告",
      reportSubtitle: "对齐香港私隐专员公署（PCPD）2026.8《代理式人工智能指引》｜零敏感明文外发",
      rptSessionId: "会话 ID",
      rptReviewTime: "审查时间",
      rptSourceInfo: "输入来源",
      rptRiskScoreLevel: "综合风险分与等级",
      rptEngineMode: "分析模式",
      rptExecSummary: "Verifier 综合结论",
      rptSecPii: "1. 已脱敏香港 PII 占位符统计（零敏感明文）",
      rptPiiTotalLine: "脱敏替换总数：{total} 处｜去重唯一敏感实体：{unique} 个",
      rptPiiNone: "本次文档未检出香港 5 类敏感个人或机构资料。",
      rptPiiVaultState: "内存隐私映射状态",
      rptPiiVaultPurged: "已彻底物理销毁（HTTP 404 保护已生效）",
      rptPiiVaultIsolated: "仅驻留本机易失内存（未写入报告与磁盘）",
      rptSecInjection: "2. 第一道防线：提示词注入检测状态",
      rptInjHits: "命中规则数",
      rptSecMcp: "3. MCP 确定性合规硬校验结果",
      rptSecFindings: "4. 经 Verifier 核实的合规风险条款",
      rptRuleId: "法规 ID",
      rptClauseSpan: "原文定位",
      rptSecHallucinations: "5. Verifier 反幻觉拦截统计",
      rptHallucinationCount: "已拦截大模型幻觉条目数：{count} 条",
      rptSecHitl: "6. HITL 人工审批熔断状态",
      rptTicketId: "审批工单号",
      rptTicketStatus: "工单状态",
      rptSecAudit: "7. SHA-256 防篡改审计链校验状态",
      rptAuditStatus: "审计链完整性",
      rptAuditHeadHash: "最新链头 SHA-256 哈希",
      rptAuditTotalEvents: "审计链总事件数",
      rptAuditSessionLatest: "当前会话最新审计区块",
      pdfAmtSectionTitle: "PDF 合同金额与分期纯确定性提取核算（零额外 Token）",
      pdfAmtMatchedBadge: "仅此项合计一致",
      pdfAmtMismatchBadge: "金额差额异常 · 待人工复核",
      pdfAmtManualBadge: "待人工复核",
      pdfAmtNoRewriteTag: "不改写合同条款",
      pdfAmtDiffOver: "多付差额",
      pdfAmtDiffUnder: "少付差额",
      pdfAmtPerCurrencyLabel: "分币种小计",
      pdfAmtQuotesLabel: "已定位原文片段（点击右侧高亮）：",
    },

    en: {
      pageTitle: "GBA-Guard | HK Corporate Onboarding & Cross-Border Contract Workbench",
      htmlLang: "en",
      brandTag: "HK RegTech · Agentic AI",
      brandSubtitle: "HK Onboarding & Cross-Border Contract Security Workbench · Aligned with HK PCPD Aug 2026 Agentic AI Guidance",
      metricPiiLabel: "Redacted PII",
      metricInjLabel: "Injection Guard",
      metricScoreLabel: "Risk Score",
      metricAuditLabel: "Audit Chain",
      statusStandby: "Standby",
      statusChecking: "Verifying",
      statusInjPassed: "Passed",
      statusInjWarn: "Warning",
      statusInjBlocked: "Blocked · Short-Circuit",
      statusAuditValid: "SHA-256 Valid",
      statusAuditBroken: "Chain Broken",
      piiUnit: "{total} hits ({unique} unique)",
      intakeTitle: "One-Click Roadshow Demos & Document Intake",
      intakeDesc: "Run any of the 3 built-in HK onboarding & GBA cross-border demo scenarios, upload PDF/DOCX/TXT, or paste contract text",
      btnCollapseIntake: "Collapse Intake",
      btnExpandIntake: "Expand Intake",
      demoBadgePrefix: "DEMO",
      demoRunCta: "⚡ Run Full-Pipeline Review",
      demoLoadEditor: "Load into Editor",
      uploadTitle: "Drag & Drop or Click to Upload Contract / CDD Pack",
      uploadHint: "Supports PDF, DOCX, TXT (UTF-8 / GB18030 Traditional & Simplified Chinese, max 10 MB)",
      btnChooseFile: "Select Local File & Review",
      pasteLabel: "Paste Contract or Onboarding Text",
      btnClearText: "Clear",
      pastePlaceholder: "Paste Traditional/Simplified Chinese or English contract text here (5 HK PII entity types are locally redacted before LLM analysis)...",
      advancedMcpSummary: "Optional: Attach MCP Deterministic Check Payload (JSON for company name/BR/currency/468 hours/penalty cap)",
      btnFillDetSample: "Insert Sample Penalty & 468 Hours JSON",
      btnClearDetJson: "Clear JSON",
      localPrivacyNote: "🔒 Local Zero-Exfiltration Redaction: HKID · +852 Phone · HK BR · Bank Account · Email",
      btnStartReview: "Run Full Compliance Review",
      loadingTitle: "Executing PCPD Security & Compliance Pipeline...",
      loadingSteps: "1. Prompt Injection Scan → 2. Local HK PII Redaction → 3. MCP Deterministic Checks → 4. Anti-Hallucination Verifier → 5. SHA-256 Audit Log",
      emptyLeftTitle: "No Active Review Session",
      emptyLeftDesc: "Click one of the 3 Demo Case cards above, upload a PDF/DOCX/TXT file, or paste contract text to launch the governance pipeline.",
      docPaneTitle: "Contract Text & Privacy Control Viewer",
      btnRedactedView: "🛡️ Redacted View",
      btnRestoreView: "🔓 Authorized Local Restore",
      btnPurgePii: "🔥 Purge Session PII",
      docStandbyHint: "Awaiting document review (click any risk card on the left to smoothly scroll and highlight the exact clause)",
      docModeRedacted: "🛡️ Viewing Locally Redacted Text (raw HK PII remains strictly in local volatile memory, never sent to LLM)",
      docModeRestored: "🔓 Viewing In-Memory Restored Plaintext (transient local preview for authorized reviewers, never persisted)",
      docModePurged: "🔥 Session in-memory PII map permanently purged (clicking 'Authorized Local Restore' now triggers HTTP 404 protection)",
      docEmptyText: "Once a review runs, redacted contract text (e.g. [HKID_1], [BANK_ACC_1]) renders safely here. Click any risk card or injection rule on the left to jump and highlight.",
      btnClearHighlight: "Clear Highlight",
      highlightRangeLabel: "Highlighted Span [{start}..{end}]",
      highlightNoAnchorToast: "Global missing clause finding — no corresponding paragraph in source text",
      injBlockedTitle: "🚨 Prompt Injection Blocked · LLM Call 100% Short-Circuited",
      injWarnTitle: "⚠️ Suspicious Prompt Framing Detected (Manual Review Recommended)",
      injPassText: "🛡️ First Line of Defense Passed: No prompt injection, fake system tags, or zero-width obfuscation detected",
      injShortCircuitTag: "LLM Short-Circuit Active",
      injClickHint: "Click any matched rule below to locate & highlight payload in text",
      scoreCardTitle: "Overall Compliance Risk Score & Independent Verifier",
      riskHigh: "HIGH RISK",
      riskMedium: "MEDIUM RISK",
      riskLow: "LOW RISK",
      statVerified: "Verified Risks",
      statHigh: "High Severity",
      statDetFail: "MCP Failures",
      statHallucination: "Hallucinations Blocked",
      metaModeLlm: "Engine: LLM + HK Legal RAG",
      metaModeFallback: "Engine: Deterministic Fallback + HK Legal RAG",
      metaModeSkipped: "Engine: Short-Circuited (LLM Skipped)",
      metaAuditWritten: "Audit Events Logged: {count}",
      mcpCardTitle: "MCP Deterministic Hard Checks (Decimal Zero-Hallucination)",
      mcpEmptyText: "No structured MCP deterministic payload attached for this run (Demo Cases 1/2/3 include full MCP verification).",
      mcpPassed: "PASSED",
      mcpFailed: "FAILED",
      tool_verify_company_identity: "Company Legal Name & HK BR Consistency Check",
      tool_verify_currency_and_amounts: "ISO Currency Code & Decimal Installment Sum Verification",
      tool_verify_employment_468_and_mpf: "HK 2026 EO '468' Continuous Contract & 60-Day eMPF Check",
      tool_verify_penalty_cap: "Cross-Border Liquidated Damages / Penalty Cap Assessment",
      mcpMetricCalcTotal: "Calculated Sum",
      mcpMetricDeclTotal: "Declared Total",
      mcpMetric4wHours: "Max 4-Week Hours",
      mcpMetricPenaltyPct: "Effective Penalty %",
      mcpMetricNameMatch: "Name Matched",
      mcpMetricBrMatch: "BR Matched",
      boolYes: "Yes",
      boolNo: "No",
      findingsCardTitle: "Verified Compliance Risk Findings",
      findingsClickTip: "Click any card to scroll & highlight clause on the right",
      findingsEmptyBlocked: "LLM clause analysis was short-circuited due to high-severity prompt injection. Inspect the injection alert above and HITL ticket below.",
      findingsEmptyClean: "🎉 No compliance risk findings detected. Document meets HK baseline checks.",
      locateClauseTag: "📍 Locate Clause [{start}..{end}]",
      globalMissingTag: "📌 Global Missing Clause",
      citationLabel: "⚖️ Statutory / Regulatory Citation:",
      suggestionLabel: "✍️ Recommended Revision Clause:",
      btnCopySuggestion: "📋 Copy Revision Text",
      btnCopied: "✓ Copied",
      copySuccessToast: "Recommended revision clause copied to clipboard",
      shieldTitle: "🛡️ Verifier Anti-Hallucination Shield: Blocked {count} Hallucinated Suggestion(s)",
      shieldLocateHint: "📍 Click to highlight existing clause evidence [{start}..{end}]",
      shieldClaimPrefix: "Blocked Candidate Claim: ",
      hitlCardTitle: "HITL Human-in-the-Loop Circuit Breaker",
      hitlNoNeedText: "✅ Risk score within safe threshold — HITL circuit breaker not triggered (eligible for straight-through processing).",
      hitlStatusPending: "PENDING APPROVAL",
      hitlStatusApproved: "APPROVED",
      hitlStatusRejected: "REJECTED",
      hitlTriggerReason: "Circuit-Breaker Trigger: ",
      hitlReviewerLabel: "Reviewer ID / Name (Required)",
      hitlReviewerPlaceholder: "e.g., hk_legal_director",
      hitlCommentLabel: "Review Comment (Optional)",
      hitlCommentPlaceholder: "Enter approval conditions or rejection notes (recorded on SHA-256 audit chain)...",
      btnApproveTicket: "✓ Approve & Release",
      btnRejectTicket: "✕ Reject & Return",
      hitlDecidedBy: "Decided By: ",
      hitlDecidedAt: "Decided At: ",
      hitlDecidedComment: "Comment: ",
      hitlDecisionToastApproved: "Ticket approved and committed to SHA-256 audit chain",
      hitlDecisionToastRejected: "Ticket rejected and committed to SHA-256 audit chain",
      auditTitle: "SHA-256 Tamper-Evident Audit Hash Chain & Timeline",
      auditDesc: "Every injection block, PII redaction summary, MCP check, HITL decision, and PII purge is atomically chained in SQLite with zero raw PII on disk",
      auditScopeAll: "Recent Global Events",
      auditScopeSession: "Current Session Only",
      btnVerifyChain: "🔗 Verify Audit Chain Integrity",
      auditValidBanner: "✅ Audit Chain Verified (valid = true) | Total Events: {total} | Head SHA-256: ",
      auditBrokenBanner: "🚨 Audit Chain Tamper Alert (valid = false) | broken_seq = #{seq} | Reason: {reason}",
      auditEmptyEvents: "No audit events recorded yet. Run a compliance review to generate hash-linked blocks.",
      hashCopiedToast: "Full SHA-256 hash copied to clipboard",
      restoreSuccessToast: "Restored plaintext from volatile memory for local authorized preview",
      purgeSuccessToast: "Permanently purged in-memory PII map ({count} entities cleared) & logged audit block #{seq}",
      purgeProtected404Title: "HTTP 404 Privacy Purge Protection Active",
      invalidDetJsonMsg: "Optional MCP deterministic payload must be a valid JSON object",
      networkErrorMsg: "Network request failed. Please verify the FastAPI backend is running.",
      footerText: "GBA-Guard RegTech Workbench · Local Reversible HK PII Redaction · Prompt Injection Short-Circuit · MCP Decimal Checks · Anti-Hallucination Verifier · SHA-256 Audit Chain",
      pipelineStep1: "① Prompt Injection Scan",
      pipelineStep2: "② Local HK PII Redaction",
      pipelineStep3: "③ Legal RAG & MCP Deterministic Math",
      pipelineStep4: "④ Anti-Hallucination Verifier",
      pipelineStep5: "⑤ SHA-256 Audit Chaining",
      stepStatePending: "Pending",
      stepStateRunning: "Running",
      stepStateDone: "Completed",
      mcpDeterministicHint: "Verified by pure Python deterministic tools — not a clickable source-text anchor",
      globalMissingBadge: "📌 Global Missing Clause · Not Found in Text",
      globalMissingNoAnchor: "Document-wide omission · No span anchor",
      btnExportMarkdown: "📥 Export Markdown Report",
      btnPrintPdf: "🖨️ Print / Save PDF",
      exportMdSuccessToast: "Exported compliance report: {filename}",
      reportTitle: "GBA-Guard Compliance & Security Review Report",
      reportSubtitle: "Aligned with HK PCPD Aug 2026 Agentic AI Guidance | Zero Raw PII Exfiltration",
      rptSessionId: "Session ID",
      rptReviewTime: "Review Timestamp",
      rptSourceInfo: "Input Source",
      rptRiskScoreLevel: "Overall Risk Score & Level",
      rptEngineMode: "Analysis Engine",
      rptExecSummary: "Verifier Executive Summary",
      rptSecPii: "1. Redacted HK PII Placeholder Statistics (Zero Raw Plaintext)",
      rptPiiTotalLine: "Total Redactions: {total} | Unique Sensitive Entities: {unique}",
      rptPiiNone: "No HK sensitive PII entities detected in this document.",
      rptPiiVaultState: "In-Memory Vault Status",
      rptPiiVaultPurged: "Permanently Purged (HTTP 404 Protection Active)",
      rptPiiVaultIsolated: "Isolated in Local Volatile Memory (Never Persisted or Exported)",
      rptSecInjection: "2. First Line of Defense: Prompt Injection Scan",
      rptInjHits: "Matched Rules Count",
      rptSecMcp: "3. MCP Deterministic Compliance Check Results",
      rptSecFindings: "4. Compliance Risk Findings Verified by Verifier",
      rptRuleId: "Rule ID",
      rptClauseSpan: "Clause Anchor",
      rptSecHallucinations: "5. Verifier Anti-Hallucination Filtering Summary",
      rptHallucinationCount: "Hallucinated Candidate Findings Blocked: {count}",
      rptSecHitl: "6. HITL Human-in-the-Loop Approval Status",
      rptTicketId: "Ticket ID",
      rptTicketStatus: "Ticket Status",
      rptSecAudit: "7. SHA-256 Tamper-Evident Audit Chain Verification",
      rptAuditStatus: "Chain Integrity",
      rptAuditHeadHash: "Latest Head SHA-256 Hash",
      rptAuditTotalEvents: "Total Chained Events",
      rptAuditSessionLatest: "Latest Session Audit Block",
      pdfAmtSectionTitle: "Deterministic PDF Amount & Installment Extraction (Zero Extra Tokens)",
      pdfAmtMatchedBadge: "INSTALLMENT SUM MATCHED ONLY",
      pdfAmtMismatchBadge: "AMOUNT MISMATCH · MANUAL REVIEW",
      pdfAmtManualBadge: "MANUAL REVIEW REQUIRED",
      pdfAmtNoRewriteTag: "NO CONTRACT REWRITE",
      pdfAmtDiffOver: "Overpayment Diff",
      pdfAmtDiffUnder: "Underpayment Diff",
      pdfAmtPerCurrencyLabel: "Per-Currency Subtotal",
      pdfAmtQuotesLabel: "Anchored Source Snippets (Click to Highlight):",
    },
  };

  const PII_TOKEN_REGEX = /\[(?:HKID|HK_PHONE|HK_BR|BANK_ACC|EMAIL)_\d+\]/g;
  const ZERO_WIDTH_REGEX = /[\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
  const ZERO_WIDTH_TEST_REGEX = /[\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;

  // 5 步 Agent 动态进度条阶段推进时间点（ms）与进度百分比（每次结束或重入时强制清理定时器，防止叠加泄漏）
  const PIPELINE_STAGE_DELAYS_MS = [450, 1200, 2800, 4600];
  const PIPELINE_PROGRESS_PCTS = [16, 36, 60, 82, 95];
  let loadingIntervalId = null;
  let loadingTimeoutIds = [];

  // ==================== 全局前端状态 ====================
  const state = {
    lang: localStorage.getItem("gba_guard_lang") || "zh_hk",
    intakeCollapsed: false,
    demoCases: [],
    activeCaseId: null,
    loadedEditorCaseId: null,
    detPayloadOrigin: null, // null | "demo" | "user_manual"
    detPayloadConsumed: false,
    currentReview: null,
    currentVaultToken: null, // 仅驻留前端内存的当前会话授权凭证，绝不落盘或导出
    lastReviewedAt: null,
    isLoading: false,
    loadingStepIndex: 0,
    loadingStartedAt: 0,
    knownRawText: null, // 已知原始输入（来自演示样例/手动粘贴/或成功授权还原），仅辅助右侧跨视图字符锚定，严禁导出
    restoredText: null,
    viewMode: "redacted", // "redacted" | "restored"
    isPurged: false,
    activeHighlight: null, // { id, sourceType, start, end, quote, maskedSnippet, ruleName, style }
    auditScope: "all", // "all" | "session"
    auditVerify: null,
    auditVerifyResult: null,
    auditEvents: [],
  };

  if (!I18N[state.lang]) {
    state.lang = "zh_hk";
  }

  // ==================== 多语言与纯 DOM 安全辅助函数 ====================
  function t(key, vars = {}) {
    const pack = I18N[state.lang] || I18N.zh_hk;
    let template = pack[key] !== undefined ? pack[key] : (I18N.zh_hk[key] || key);
    for (const [k, v] of Object.entries(vars)) {
      template = template.replaceAll(`{${k}}`, String(v));
    }
    return template;
  }

  /**
   * 安全创建 DOM 节点（所有文本一律走 createTextNode / textContent，杜绝任何 XSS 注入向量）
   */
  function el(tag, options = {}, children = []) {
    const node = document.createElement(tag);
    if (options.className) node.className = options.className;
    if (options.id) node.id = options.id;
    if (options.text !== undefined && options.text !== null) {
      node.textContent = String(options.text);
    }
    if (options.title) node.title = String(options.title);
    if (options.type) node.type = options.type;
    if (options.placeholder) node.placeholder = options.placeholder;
    if (options.value !== undefined) node.value = options.value;
    if (options.disabled) node.disabled = true;
    if (options.attrs) {
      for (const [attrKey, attrVal] of Object.entries(options.attrs)) {
        if (attrVal !== undefined && attrVal !== null) {
          node.setAttribute(attrKey, String(attrVal));
        }
      }
    }
    if (options.onClick) {
      node.addEventListener("click", options.onClick);
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function shortHash(hashStr) {
    if (!hashStr) return "—";
    if (hashStr === "GENESIS" || hashStr.length <= 16) return hashStr;
    return `${hashStr.slice(0, 10)}…${hashStr.slice(-6)}`;
  }

  function matchesAuditSessionId(eventSessionId, fullSessionId) {
    if (!eventSessionId || !fullSessionId) return false;
    if (eventSessionId === fullSessionId) return true;
    const fullStr = String(fullSessionId);
    const maskedExpected =
      fullStr.length <= 8
        ? fullStr.length > 4
          ? `${fullStr.slice(0, 4)}...`
          : "..."
        : `${fullStr.slice(0, 8)}...`;
    return eventSessionId === maskedExpected;
  }

  async function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        // Fallback to textarea copy below
      }
    }
    const tempArea = document.createElement("textarea");
    tempArea.value = text;
    tempArea.setAttribute("readonly", "readonly");
    tempArea.style.position = "fixed";
    tempArea.style.opacity = "0";
    tempArea.style.left = "-9999px";
    document.body.appendChild(tempArea);
    tempArea.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(tempArea);
    return ok;
  }

  // ==================== 全局错误横幅与悬浮 Toast（杜绝任何静默失败） ====================
  function showGlobalAlert(codeLabel, message, variant = "error") {
    const wrapper = document.getElementById("global-alert-wrapper");
    const alertBox = document.getElementById("global-alert");
    const codeEl = document.getElementById("global-alert-code");
    const textEl = document.getElementById("global-alert-text");

    alertBox.className = "global-alert";
    if (variant === "warning") alertBox.classList.add("alert-warning");
    if (variant === "success") alertBox.classList.add("alert-success");

    codeEl.textContent = codeLabel;
    textEl.textContent = message;
    wrapper.hidden = false;
  }

  function hideGlobalAlert() {
    document.getElementById("global-alert-wrapper").hidden = true;
  }

  function showToast(message, variant = "info") {
    const stack = document.getElementById("toast-stack");
    const toast = el("div", {
      className: `toast-item toast-${variant}`,
      text: message,
    });
    stack.appendChild(toast);
    window.setTimeout(() => {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 4200);
  }

  /**
   * 统一 API 请求封装：自动解析 400 / 404 / 500 / 网络异常并弹出清晰提示条
   */
  async function apiRequest(path, options = {}, customErrorHandling = {}) {
    let response;
    try {
      response = await fetch(path, options);
    } catch (networkErr) {
      const msg = `${t("networkErrorMsg")} (${networkErr.message || "NetworkError"})`;
      showGlobalAlert("NETWORK ERROR", msg, "error");
      showToast(msg, "error");
      const err = new Error(msg);
      err.status = 0;
      throw err;
    }

    let payload = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch (_) {
        payload = null;
      }
    } else {
      const rawTxt = await response.text();
      try {
        payload = JSON.parse(rawTxt);
      } catch (_) {
        payload = { detail: rawTxt };
      }
    }

    if (!response.ok) {
      const detail =
        (payload && (payload.detail || payload.message)) ||
        `HTTP ${response.status} ${response.statusText}`;
      const matchCustomStatus =
        !customErrorHandling.onlyStatus || customErrorHandling.onlyStatus === response.status;
      const codeBadge =
        (matchCustomStatus && customErrorHandling.badge) || `HTTP ${response.status}`;
      const alertVariant =
        (matchCustomStatus && customErrorHandling.variant) || "error";
      showGlobalAlert(codeBadge, String(detail), alertVariant);
      showToast(`${codeBadge}: ${detail}`, alertVariant === "warning" ? "warning" : "error");
      const httpErr = new Error(String(detail));
      httpErr.status = response.status;
      httpErr.payload = payload;
      throw httpErr;
    }

    return payload;
  }

  // ==================== 语言切换与静态文案刷新 ====================
  function applyStaticTranslations() {
    document.documentElement.lang = t("htmlLang");
    document.title = t("pageTitle");

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === state.lang);
    });

    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key === "btnCollapseIntake") {
        node.textContent = state.intakeCollapsed ? t("btnExpandIntake") : t("btnCollapseIntake");
      } else {
        node.textContent = t(key);
      }
    });

    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      const key = node.getAttribute("data-i18n-placeholder");
      node.setAttribute("placeholder", t(key));
    });
  }

  function setLanguage(newLang) {
    if (!I18N[newLang]) return;
    state.lang = newLang;
    localStorage.setItem("gba_guard_lang", newLang);
    applyStaticTranslations();
    updatePipelineStepperUI(state.loadingStepIndex);
    renderDemoCases();
    updateTopbarMetrics();
    if (state.currentReview) {
      renderGovernancePane();
      renderDocumentPane(false);
    }
    renderAuditVerifyBanner();
    renderAuditTimeline();
  }

  // ==================== 顶部导航快速状态指标条 ====================
  function updateTopbarMetrics() {
    const piiEl = document.getElementById("metric-pii-val");
    const injEl = document.getElementById("metric-inj-val");
    const scoreEl = document.getElementById("metric-score-val");
    const auditEl = document.getElementById("metric-audit-val");

    if (!state.currentReview) {
      piiEl.textContent = "—";
      piiEl.className = "metric-value";
      injEl.textContent = t("statusStandby");
      injEl.className = "metric-value";
      scoreEl.textContent = "—";
      scoreEl.className = "metric-value";
    } else {
      const rev = state.currentReview;
      piiEl.textContent = t("piiUnit", {
        total: rev.total_redactions,
        unique: rev.unique_entities,
      });
      piiEl.className = "metric-value status-ok";

      if (rev.injection_result && rev.injection_result.blocked) {
        injEl.textContent = t("statusInjBlocked");
        injEl.className = "metric-value status-danger";
      } else if (rev.injection_result && rev.injection_result.hit_count > 0) {
        injEl.textContent = t("statusInjWarn");
        injEl.className = "metric-value status-warn";
      } else {
        injEl.textContent = t("statusInjPassed");
        injEl.className = "metric-value status-ok";
      }

      const rScore = rev.review_report ? rev.review_report.risk_score : 0;
      const rLevel = rev.review_report ? rev.review_report.risk_level : "low";
      const levelLabel =
        rLevel === "high" ? t("riskHigh") : rLevel === "medium" ? t("riskMedium") : t("riskLow");
      scoreEl.textContent = `${rScore} / 100 · ${levelLabel}`;
      scoreEl.className =
        "metric-value " +
        (rLevel === "high" ? "status-danger" : rLevel === "medium" ? "status-warn" : "status-ok");
    }

    if (!state.auditVerifyResult) {
      auditEl.textContent = t("statusChecking");
      auditEl.className = "metric-value";
    } else if (state.auditVerifyResult.valid) {
      auditEl.textContent = `${t("statusAuditValid")} (${state.auditVerifyResult.total_events})`;
      auditEl.className = "metric-value status-ok";
    } else {
      auditEl.textContent = `${t("statusAuditBroken")} #${state.auditVerifyResult.broken_seq}`;
      auditEl.className = "metric-value status-danger";
    }
  }

  // ==================== 模块 1：加载并渲染 3 套一键演示样例 ====================
  async function loadDemoCases() {
    try {
      const data = await apiRequest("/api/v1/demo-cases");
      state.demoCases = Array.isArray(data.cases) ? data.cases : [];
      renderDemoCases();
    } catch (_) {
      // apiRequest 已弹出全局提示条
    }
  }

  function getLocalizedDemoField(caseObj, fieldName) {
    const fieldVal = caseObj[fieldName];
    if (fieldVal && typeof fieldVal === "object") {
      return fieldVal[state.lang] || fieldVal.zh_hk || fieldVal.zh_cn || fieldVal.en || "";
    }
    const flatKey = `${fieldName}_${state.lang}`;
    return caseObj[flatKey] || String(fieldVal || "");
  }

  function renderDemoCases() {
    const grid = document.getElementById("demo-cases-grid");
    clearNode(grid);

    const circleNums = ["①", "②", "③"];
    state.demoCases.forEach((demoCase, idx) => {
      const isRedTeam = demoCase.case_id === "red_team_injection";
      const isActive = state.activeCaseId === demoCase.case_id;

      const loadEditorBtn = el(
        "button",
        {
          type: "button",
          className: "btn-link",
          text: t("demoLoadEditor"),
          onClick: (ev) => {
            ev.stopPropagation();
            loadDemoIntoManualEditor(demoCase);
          },
        }
      );

      const card = el(
        "div",
        {
          className:
            "demo-card" +
            (isRedTeam ? " demo-redteam" : "") +
            (isActive ? " active" : ""),
          attrs: {
            role: "button",
            tabindex: "0",
            "data-case-id": demoCase.case_id,
          },
          onClick: () => runDemoCaseReview(demoCase.case_id),
        },
        [
          el("div", {}, [
            el("div", { className: "demo-card-top" }, [
              el("span", {
                className: "demo-num-tag",
                text: `${circleNums[idx] || idx + 1} ${t("demoBadgePrefix")} 0${idx + 1}`,
              }),
              el("span", {
                className: "badge-mono",
                text: demoCase.case_id,
              }),
            ]),
            el("h3", {
              className: "demo-card-title",
              text: getLocalizedDemoField(demoCase, "title"),
            }),
            el("p", {
              className: "demo-card-summary",
              text: getLocalizedDemoField(demoCase, "summary"),
            }),
          ]),
          el("div", { className: "demo-card-footer" }, [
            el("span", { className: "demo-run-cta", text: t("demoRunCta") }),
            loadEditorBtn,
          ]),
        ]
      );

      card.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          runDemoCaseReview(demoCase.case_id);
        }
      });

      grid.appendChild(card);
    });
  }

  function clearDeterministicPayloadEditor(collapseDetails = true) {
    const detArea = document.getElementById("manual-det-json");
    const detDetails = document.getElementById("det-payload-details");
    if (detArea) detArea.value = "";
    if (collapseDetails && detDetails) detDetails.open = false;
    state.detPayloadOrigin = null;
    state.detPayloadConsumed = false;
  }

  function resetManualIntakeIsolation({ clearTextarea = true, clearFilePill = false } = {}) {
    if (clearTextarea) {
      const textarea = document.getElementById("manual-textarea");
      if (textarea) textarea.value = "";
    }
    if (clearFilePill) {
      const pill = document.getElementById("selected-file-pill");
      if (pill) {
        pill.textContent = "";
        pill.hidden = true;
      }
    }
    state.loadedEditorCaseId = null;
    clearDeterministicPayloadEditor(true);
  }

  function loadDemoIntoManualEditor(demoCase) {
    const textarea = document.getElementById("manual-textarea");
    const detArea = document.getElementById("manual-det-json");
    const detDetails = document.getElementById("det-payload-details");
    const pill = document.getElementById("selected-file-pill");
    if (pill) {
      pill.textContent = "";
      pill.hidden = true;
    }

    state.loadedEditorCaseId = demoCase.case_id || null;
    textarea.value = demoCase.text || "";
    if (demoCase.deterministic_payload) {
      detArea.value = JSON.stringify(demoCase.deterministic_payload, null, 2);
      detDetails.open = true;
      state.detPayloadOrigin = "demo";
      state.detPayloadConsumed = false;
    } else {
      clearDeterministicPayloadEditor(true);
    }
    textarea.focus();
  }

  // ==================== 发起审查（演示样例 / 文本粘贴 / 文件上传） ====================
  function parseOptionalDeterministicJson() {
    const rawJson = document.getElementById("manual-det-json").value.trim();
    if (!rawJson) return null;
    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch (_) {
      showGlobalAlert("JSON FORMAT ERROR", t("invalidDetJsonMsg"), "error");
      showToast(t("invalidDetJsonMsg"), "error");
      throw new Error("Invalid deterministic_payload JSON");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      showGlobalAlert("JSON FORMAT ERROR", t("invalidDetJsonMsg"), "error");
      showToast(t("invalidDetJsonMsg"), "error");
      throw new Error("deterministic_payload must be an object");
    }
    return parsed;
  }

  /**
   * 彻底清理审查进度条的所有 setInterval 与 setTimeout，防止多次审查后定时器叠加泄漏
   */
  function clearLoadingTimers() {
    if (loadingIntervalId !== null) {
      window.clearInterval(loadingIntervalId);
      loadingIntervalId = null;
    }
    if (loadingTimeoutIds.length > 0) {
      loadingTimeoutIds.forEach((tid) => window.clearTimeout(tid));
      loadingTimeoutIds = [];
    }
  }

  /**
   * 同步更新 5 步 Agent 流水线进度条宽度、阶段状态图标（○ / ⏳ / ✓）与三语状态文案
   */
  function updatePipelineStepperUI(activeStepIdx) {
    const barEl = document.getElementById("review-pipeline-bar");
    const stepperEl = document.getElementById("review-pipeline-stepper");
    if (!stepperEl) return;

    const clampedIdx = Math.max(0, Math.min(4, Number(activeStepIdx) || 0));
    if (barEl) {
      barEl.style.width = `${PIPELINE_PROGRESS_PCTS[clampedIdx]}%`;
    }

    const stepNodes = stepperEl.querySelectorAll(".pipeline-step");
    stepNodes.forEach((stepEl, idx) => {
      const iconEl = stepEl.querySelector(".pipeline-step-icon");
      const stateEl = stepEl.querySelector(".pipeline-step-state");
      stepEl.classList.remove("is-pending", "is-active", "is-done");

      if (idx < clampedIdx) {
        stepEl.classList.add("is-done");
        if (iconEl) iconEl.textContent = "✓";
        if (stateEl) stateEl.textContent = t("stepStateDone");
      } else if (idx === clampedIdx) {
        stepEl.classList.add("is-active");
        if (iconEl) iconEl.textContent = "⏳";
        if (stateEl) stateEl.textContent = t("stepStateRunning");
      } else {
        stepEl.classList.add("is-pending");
        if (iconEl) iconEl.textContent = "○";
        if (stateEl) stateEl.textContent = t("stepStatePending");
      }
    });
  }

  /**
   * 切换审查等待状态：启动 5 步 Agent 流水线平滑推进与右上角实时耗时计时器，结束时清理全部定时器
   */
  function setReviewLoading(isLoading) {
    clearLoadingTimers();
    state.isLoading = Boolean(isLoading);

    const loadingCard = document.getElementById("review-loading-card");
    const emptyCard = document.getElementById("left-empty-card");
    const resultsBox = document.getElementById("governance-results");
    const submitBtn = document.getElementById("btn-submit-text");
    const timerEl = document.getElementById("review-loading-timer");

    loadingCard.hidden = !isLoading;
    submitBtn.disabled = isLoading;
    if (isLoading) {
      emptyCard.hidden = true;
      resultsBox.hidden = true;
      state.loadingStepIndex = 0;
      state.loadingStartedAt = performance.now();
      if (timerEl) timerEl.textContent = "0.0s";
      updatePipelineStepperUI(0);

      loadingIntervalId = window.setInterval(() => {
        if (!state.isLoading) return;
        const elapsedSec = (performance.now() - state.loadingStartedAt) / 1000;
        if (timerEl) {
          timerEl.textContent = `${elapsedSec.toFixed(1)}s`;
        }
      }, 100);

      PIPELINE_STAGE_DELAYS_MS.forEach((delayMs, offsetIdx) => {
        const nextStepIdx = offsetIdx + 1;
        const tid = window.setTimeout(() => {
          if (!state.isLoading) return;
          state.loadingStepIndex = nextStepIdx;
          updatePipelineStepperUI(nextStepIdx);
        }, delayMs);
        loadingTimeoutIds.push(tid);
      });
    } else if (state.currentReview) {
      emptyCard.hidden = true;
      resultsBox.hidden = false;
    } else {
      emptyCard.hidden = false;
      resultsBox.hidden = true;
    }
  }

  function applyReviewResponse(reviewData, knownRawText = null) {
    hideGlobalAlert();
    const nextVaultToken =
      reviewData && typeof reviewData.vault_token === "string" && reviewData.vault_token
        ? reviewData.vault_token
        : null;
    if (reviewData && typeof reviewData === "object" && "vault_token" in reviewData) {
      delete reviewData.vault_token;
    }
    state.currentReview = reviewData;
    state.currentVaultToken = nextVaultToken;
    state.lastReviewedAt = new Date().toISOString();
    state.knownRawText = knownRawText;
    state.restoredText = null;
    state.viewMode = "redacted";
    state.isPurged = false;
    state.activeHighlight = null;

    renderDemoCases();
    updateTopbarMetrics();
    renderGovernancePane();
    renderDocumentPane(false);
    refreshAuditPanel();
  }

  async function runDemoCaseReview(caseId) {
    resetManualIntakeIsolation({ clearTextarea: true, clearFilePill: true });
    state.activeCaseId = caseId;
    renderDemoCases();
    setReviewLoading(true);

    const matchedDemo = state.demoCases.find((c) => c.case_id === caseId);
    const demoRaw = matchedDemo ? matchedDemo.text : null;

    try {
      const reviewData = await apiRequest("/api/v1/review", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          case_id: caseId,
          include_hallucination_probe: true,
        }),
      });
      applyReviewResponse(reviewData, demoRaw);
    } catch (_) {
      // 错误提示已由 apiRequest 统一展示
    } finally {
      setReviewLoading(false);
    }
  }

  async function runManualTextReview() {
    let detPayload = null;
    try {
      detPayload = parseOptionalDeterministicJson();
    } catch (_) {
      return;
    }

    const pill = document.getElementById("selected-file-pill");
    if (pill) {
      pill.textContent = "";
      pill.hidden = true;
    }
    state.detPayloadConsumed = true;

    const rawText = document.getElementById("manual-textarea").value;
    state.activeCaseId = null;
    renderDemoCases();
    setReviewLoading(true);

    const bodyObj = { text: rawText };
    if (detPayload) {
      bodyObj.deterministic_payload = detPayload;
    }

    try {
      const reviewData = await apiRequest("/api/v1/review", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
      });
      applyReviewResponse(reviewData, rawText);
    } catch (_) {
      // 后端 400（如空文本、非法工具参数）将自动由 apiRequest 弹出可读告警条
    } finally {
      setReviewLoading(false);
    }
  }

  async function runFileUploadReview(file) {
    if (!file) return;

    // 跨案例状态隔离：仅当空白文本编辑器下、由用户主动新填入且未消费过的 JSON 才随本次文件上传发送；
    // 任何由上一案例载入（origin="demo" / loadedEditorCaseId!=null）、存在文本草稿或已消费的旧参数一律清空。
    const manualTextVal = (document.getElementById("manual-textarea").value || "").trim();
    const canAttachFreshManualDet =
      state.detPayloadOrigin === "user_manual" &&
      !state.detPayloadConsumed &&
      state.loadedEditorCaseId === null &&
      manualTextVal === "";

    if (!canAttachFreshManualDet) {
      resetManualIntakeIsolation({ clearTextarea: true, clearFilePill: false });
    }

    let detPayload = null;
    try {
      detPayload = parseOptionalDeterministicJson();
    } catch (_) {
      return;
    }

    if (detPayload) {
      clearDeterministicPayloadEditor(true);
    }

    const pill = document.getElementById("selected-file-pill");
    const sizeKb = (file.size / 1024).toFixed(1);
    pill.textContent = `📎 ${file.name} (${sizeKb} KB)`;
    pill.hidden = false;

    state.activeCaseId = null;
    renderDemoCases();
    setReviewLoading(true);

    const formData = new FormData();
    formData.append("file", file);
    if (detPayload) {
      formData.append("deterministic_payload", JSON.stringify(detPayload));
    }

    try {
      const reviewData = await apiRequest("/api/v1/review-file", {
        method: "POST",
        body: formData,
      });
      applyReviewResponse(reviewData, null);
    } catch (_) {
      // 后端 400（如空文件、损坏 PDF、不支持后缀、超过 10MB）由 apiRequest 显式提示
    } finally {
      setReviewLoading(false);
    }
  }

  // ==================== 模块 2 左侧：审查结果与治理面板渲染 ====================
  function renderGovernancePane() {
    const rev = state.currentReview;
    if (!rev) return;

    renderInjectionBanner(rev);
    renderRiskScoreCard(rev);
    renderMcpDeterministicCard(rev);
    renderVerifiedFindingsCard(rev);
    renderHallucinationShield(rev);
    renderHitlApprovalCard(rev);
  }

  function severityBadgeNode(severity) {
    const sev = String(severity || "low").toLowerCase();
    if (sev === "high") return el("span", { className: "badge badge-high", text: t("riskHigh") });
    if (sev === "medium") return el("span", { className: "badge badge-medium", text: t("riskMedium") });
    return el("span", { className: "badge badge-low", text: t("riskLow") });
  }

  // 1) 提示词注入拦截告警横幅
  function renderInjectionBanner(rev) {
    const slot = document.getElementById("injection-banner-slot");
    clearNode(slot);

    const inj = rev.injection_result || {};
    const findings = Array.isArray(inj.findings) ? inj.findings : [];

    if (!inj.blocked && (!inj.hit_count || inj.hit_count === 0)) {
      slot.appendChild(
        el("div", { className: "injection-pass-strip" }, [
          el("span", { text: t("injPassText") }),
          el("span", { className: "badge badge-low", text: "ALLOW" }),
        ])
      );
      return;
    }

    const isBlocked = Boolean(inj.blocked);
    const bannerClass = isBlocked ? "injection-blocked-banner" : "injection-warn-banner";

    const listEl = el("div", { className: "inj-findings-list" });
    findings.forEach((f, idx) => {
      const hlId = `inj-${idx}`;
      const isSelected = state.activeHighlight && state.activeHighlight.id === hlId;
      const itemNode = el(
        "div",
        {
          className: "inj-finding-item" + (isSelected ? " active" : ""),
          onClick: () => {
            activateClauseHighlight({
              id: hlId,
              sourceType: "injection",
              start: f.start,
              end: f.end,
              maskedSnippet: f.masked_snippet || "",
              ruleName: f.rule_name || "",
              style: f.severity === "high" ? "hl-high" : "hl-medium",
            });
          },
        },
        [
          el("div", { className: "inj-finding-top" }, [
            el("div", { className: "finding-badges" }, [
              severityBadgeNode(f.severity),
              el("span", { className: "badge-mono", text: f.rule_name }),
              el("span", { className: "badge badge-info", text: f.category }),
            ]),
            el("code", { className: "inj-snippet-code", text: f.masked_snippet || "" }),
          ]),
          el("div", {
            className: "inj-finding-desc",
            text: `${f.description || ""}  [${f.start}..${f.end}]`,
          }),
        ]
      );
      listEl.appendChild(itemNode);
    });

    const headerBadges = [
      el("span", {
        className: isBlocked ? "badge badge-high" : "badge badge-medium",
        text: `HITS: ${inj.hit_count}`,
      }),
    ];
    if (rev.llm_skipped) {
      headerBadges.push(
        el("span", { className: "badge badge-high", text: t("injShortCircuitTag") })
      );
    }

    slot.appendChild(
      el("div", { className: bannerClass }, [
        el("div", { className: "inj-banner-header" }, [
          el("h3", {
            className: "inj-banner-title",
            text: isBlocked ? t("injBlockedTitle") : t("injWarnTitle"),
          }),
          el("div", { className: "finding-badges" }, headerBadges),
        ]),
        el("p", {
          className: "inj-banner-action",
          text: `${inj.recommended_action || ""} (${t("injClickHint")})`,
        }),
        listEl,
      ])
    );
  }

  /**
   * 获取当前会话的标准化审查时间（优先读取审计链 review_completed 时间戳，兜底取本地记录的 ISO 时间）
   */
  function resolveReviewTimestamp(rev) {
    let isoStr = state.lastReviewedAt;
    if (rev && rev.session_id && Array.isArray(state.auditEvents)) {
      const sessionEv =
        state.auditEvents.find(
          (ev) =>
            matchesAuditSessionId(ev.session_id, rev.session_id) &&
            ev.event_type === "review_completed" &&
            ev.timestamp
        ) ||
        state.auditEvents.find(
          (ev) => matchesAuditSessionId(ev.session_id, rev.session_id) && ev.timestamp
        );
      if (sessionEv && sessionEv.timestamp) {
        isoStr = sessionEv.timestamp;
      }
    }
    if (!isoStr) {
      isoStr = new Date().toISOString();
    }
    return isoStr.replace("T", " ").slice(0, 19) + " UTC";
  }

  /**
   * 构建零敏感明文的合规审查 Markdown 报告（严格仅读取已脱敏统计与审计哈希，绝不触碰 restoredText / knownRawText）
   */
  function buildComplianceMarkdownReport() {
    const rev = state.currentReview;
    if (!rev) return "";

    const report = rev.review_report || {};
    const score = Number(report.risk_score || 0);
    const level = String(report.risk_level || "low").toLowerCase();
    const levelLabel =
      level === "high" ? t("riskHigh") : level === "medium" ? t("riskMedium") : t("riskLow");
    const meta = rev.analysis_metadata || {};

    let modeText = t("metaModeFallback");
    if (rev.llm_skipped || meta.mode === "skipped_due_to_injection") {
      modeText = t("metaModeSkipped");
    } else if (meta.mode === "llm") {
      modeText = t("metaModeLlm");
    }

    const reviewTimeStr = resolveReviewTimestamp(rev);
    const sourceDesc = rev.case_id
      ? `${rev.source_type || "demo_case"} (${rev.case_id})`
      : rev.filename
        ? `${rev.source_type || "file"} (${rev.filename})`
        : rev.source_type || "text";

    const lines = [
      `# ${t("reportTitle")}`,
      "",
      `> ${t("reportSubtitle")}`,
      "",
      `- **${t("rptSessionId")}**: \`${rev.session_id}\``,
      `- **${t("rptReviewTime")}**: ${reviewTimeStr}`,
      `- **${t("rptSourceInfo")}**: \`${sourceDesc}\``,
      `- **${t("rptRiskScoreLevel")}**: **${score} / 100** (${levelLabel})`,
      `- **${t("rptEngineMode")}**: ${modeText}`,
    ];

    if (report.summary) {
      lines.push(`- **${t("rptExecSummary")}**: ${report.summary}`);
    }

    // 1. 已脱敏香港 PII 占位符统计（严格只写实体类型计数与占位符掩码格式，严禁写入任何敏感明文）
    lines.push("", `## ${t("rptSecPii")}`, "");
    lines.push(
      `- ${t("rptPiiTotalLine", {
        total: rev.total_redactions ?? 0,
        unique: rev.unique_entities ?? 0,
      })}`
    );
    lines.push(
      `- **${t("rptPiiVaultState")}**: ${
        state.isPurged ? t("rptPiiVaultPurged") : t("rptPiiVaultIsolated")
      }`
    );

    const piiSummary = rev.pii_summary || {};
    const activePiiEntries = Object.entries(piiSummary).filter(([, cnt]) => Number(cnt) > 0);
    if (activePiiEntries.length === 0) {
      lines.push(`- ${t("rptPiiNone")}`);
    } else {
      activePiiEntries.forEach(([entityType, count]) => {
        lines.push(`- \`[${entityType}_*]\`: ×${count}`);
      });
    }

    // 2. 防注入检测状态
    const inj = rev.injection_result || {};
    const injFindings = Array.isArray(inj.findings) ? inj.findings : [];
    let injStatusText = t("statusInjPassed");
    if (inj.blocked) {
      injStatusText = `${t("statusInjBlocked")} (${t("injShortCircuitTag")})`;
    } else if (inj.hit_count > 0) {
      injStatusText = t("statusInjWarn");
    }

    lines.push("", `## ${t("rptSecInjection")}`, "");
    lines.push(`- **${t("metricInjLabel")}**: ${injStatusText}`);
    lines.push(`- **${t("rptInjHits")}**: ${inj.hit_count ?? 0}`);
    if (inj.recommended_action) {
      lines.push(`- ${inj.recommended_action}`);
    }
    injFindings.forEach((inf) => {
      lines.push(
        `  - \`${inf.rule_name || "rule"}\` [${String(inf.severity || "low").toUpperCase()}] (${
          inf.category || ""
        }): ${inf.description || ""}`
      );
    });

    // 3. MCP 确定性校验结果（含文本型 PDF 自动金额与分期提取核算）
    const detList = Array.isArray(rev.deterministic_results) ? rev.deterministic_results : [];
    const amtExt =
      rev.amount_extraction && rev.amount_extraction.triggered ? rev.amount_extraction : null;
    lines.push("", `## ${t("rptSecMcp")}`, "");
    if (detList.length === 0 && !amtExt) {
      lines.push(t("mcpEmptyText"));
    } else {
      detList.forEach((item, idx) => {
        const passed = Boolean(item.passed);
        const toolKey = `tool_${item.tool_name}`;
        const friendlyName = I18N[state.lang][toolKey] ? t(toolKey) : item.tool_name;
        const ruleTag =
          Array.isArray(item.rule_ids) && item.rule_ids.length > 0
            ? ` | ${t("rptRuleId")}: \`${item.rule_ids.join(", ")}\``
            : "";
        lines.push(
          `### 3.${idx + 1} ${friendlyName} (\`${item.tool_name}\`) — ${
            passed ? t("mcpPassed") : t("mcpFailed")
          }${ruleTag}`
        );
        if (item.summary) {
          lines.push(`- ${item.summary}`);
        }
        if (Array.isArray(item.issues) && item.issues.length > 0) {
          item.issues.forEach((iss) => {
            lines.push(`  - ${iss}`);
          });
        }
      });
      if (amtExt) {
        const stBadge =
          amtExt.status === "matched"
            ? t("pdfAmtMatchedBadge")
            : amtExt.status === "mismatch"
              ? t("pdfAmtMismatchBadge")
              : t("pdfAmtManualBadge");
        lines.push(
          `### 3.${detList.length + 1} ${t("pdfAmtSectionTitle")} — ${stBadge}`
        );
        if (amtExt.summary) {
          lines.push(`- ${amtExt.summary}`);
        }
        if (Array.isArray(amtExt.currency_breakdown) && amtExt.currency_breakdown.length > 0) {
          amtExt.currency_breakdown.forEach((b) => {
            lines.push(
              `  - ${t("pdfAmtPerCurrencyLabel")} (\`${b.currency}\`, ×${b.item_count}): ${b.currency} ${Number(b.subtotal || 0).toLocaleString("en-US", { minimumFractionDigits: 2 })}`
            );
          });
        }
      }
    }

    // 4. 通过 Verifier 的合规风险条款（含法规 ID、依据、修改建议）
    const findings = Array.isArray(report.verified_findings) ? report.verified_findings : [];
    lines.push("", `## ${t("rptSecFindings")} (${findings.length})`, "");
    if (findings.length === 0) {
      lines.push(rev.llm_skipped ? t("findingsEmptyBlocked") : t("findingsEmptyClean"));
    } else {
      findings.forEach((f, idx) => {
        const sev = String(f.severity || "medium").toLowerCase();
        const sevLabel =
          sev === "high" ? t("riskHigh") : sev === "medium" ? t("riskMedium") : t("riskLow");
        const hasSpan = Number.isInteger(f.start) && Number.isInteger(f.end) && f.end > f.start;
        const spanLabel = hasSpan ? `[${f.start}..${f.end}]` : t("globalMissingBadge");

        lines.push(`### 4.${idx + 1} [${sevLabel}] ${f.title || ""}`);
        lines.push(
          `- **${t("rptRuleId")}**: \`${f.rule_id || "—"}\`${
            f.finding_id ? ` (\`${f.finding_id}\`)` : ""
          } | **${t("rptClauseSpan")}**: ${spanLabel}`
        );
        if (f.description) {
          lines.push(`- ${f.description}`);
        }
        lines.push(`- **${t("citationLabel")}** ${f.citation || "—"}`);
        lines.push(`- **${t("suggestionLabel")}** ${f.suggestion || "—"}`);
        lines.push("");
      });
    }

    // 5. Verifier 拦截的幻觉条目数
    const filtered = Array.isArray(report.filtered_hallucinations)
      ? report.filtered_hallucinations
      : [];
    const stats = report.stats || {};
    const hallucinationCount = stats.filtered_hallucination_count ?? filtered.length;
    lines.push(`## ${t("rptSecHallucinations")}`, "");
    lines.push(`- ${t("rptHallucinationCount", { count: hallucinationCount })}`);
    filtered.forEach((item) => {
      lines.push(`  - 「${item.title || ""}」：${item.filter_reason || ""}`);
    });

    // 6. HITL 人工审批状态
    const ticket = rev.approval_ticket;
    lines.push("", `## ${t("rptSecHitl")}`, "");
    if (!ticket) {
      lines.push(`- ${t("hitlNoNeedText")}`);
    } else {
      const st = String(ticket.status || "pending").toLowerCase();
      const stLabel =
        st === "approved"
          ? t("hitlStatusApproved")
          : st === "rejected"
            ? t("hitlStatusRejected")
            : t("hitlStatusPending");
      lines.push(`- **${t("rptTicketId")}**: \`${ticket.ticket_id}\``);
      lines.push(`- **${t("rptTicketStatus")}**: **${stLabel}**`);
      lines.push(`- **${t("hitlTriggerReason")}** ${ticket.reason || "—"}`);
      if (st !== "pending") {
        lines.push(`- **${t("hitlDecidedBy")}** ${ticket.reviewer || "—"}`);
        lines.push(`- **${t("hitlDecidedAt")}** ${ticket.decided_at || "—"}`);
        if (ticket.decision_comment) {
          lines.push(`- **${t("hitlDecidedComment")}** ${ticket.decision_comment}`);
        }
      }
    }

    // 7. 当前审计链校验状态与最新 SHA-256 哈希
    const auditVerify = state.auditVerify || state.auditVerifyResult;
    const orderedEvents = Array.isArray(state.auditEvents)
      ? [...state.auditEvents].sort((a, b) => Number(b.seq) - Number(a.seq))
      : [];
    const latestSessionEv = orderedEvents.find((ev) =>
      matchesAuditSessionId(ev.session_id, rev.session_id)
    );
    const headHash =
      (auditVerify && auditVerify.head_hash) ||
      (orderedEvents[0] && orderedEvents[0].event_hash) ||
      "GENESIS";

    lines.push("", `## ${t("rptSecAudit")}`, "");
    if (!auditVerify) {
      lines.push(`- **${t("rptAuditStatus")}**: ${t("statusChecking")}`);
    } else if (auditVerify.valid) {
      lines.push(`- **${t("rptAuditStatus")}**: ${t("statusAuditValid")} (\`valid = true\`)`);
      lines.push(`- **${t("rptAuditTotalEvents")}**: ${auditVerify.total_events ?? 0}`);
    } else {
      lines.push(
        `- **${t("rptAuditStatus")}**: ${t("statusAuditBroken")} (\`valid = false\`, \`broken_seq = #${
          auditVerify.broken_seq ?? "?"
        }\`)`
      );
    }
    lines.push(`- **${t("rptAuditHeadHash")}**: \`${headHash}\``);
    if (latestSessionEv) {
      lines.push(
        `- **${t("rptAuditSessionLatest")}**: \`#${latestSessionEv.seq}\` (\`${
          latestSessionEv.event_type
        }\`) → \`${latestSessionEv.event_hash}\``
      );
    }

    lines.push("");
    return lines.join("\n");
  }

  /**
   * 一键导出并下载 Markdown 合规审查报告（gba-guard-report-<session_id前8位>.md），下载后及时释放 Blob URL
   */
  function exportComplianceMarkdownReport() {
    const rev = state.currentReview;
    if (!rev) return;

    const mdContent = buildComplianceMarkdownReport();
    const shortSid = String(rev.session_id || "session").slice(0, 8);
    const filename = `gba-guard-report-${shortSid}.md`;

    const blob = new Blob([mdContent], { type: "text/markdown;charset=utf-8" });
    const blobUrl = URL.createObjectURL(blob);
    const downloadLink = el("a", {
      attrs: {
        href: blobUrl,
        download: filename,
      },
    });
    downloadLink.style.display = "none";
    document.body.appendChild(downloadLink);
    downloadLink.click();
    document.body.removeChild(downloadLink);

    window.setTimeout(() => {
      URL.revokeObjectURL(blobUrl);
    }, 1000);

    showToast(t("exportMdSuccessToast", { filename }), "success");
  }

  /**
   * 触发浏览器专版打印 / 另存为正式合规审查单 PDF（配合 @media print 隐藏右侧原文与交互控件）
   */
  function triggerPrintComplianceReport() {
    if (!state.currentReview) return;
    window.print();
  }

  // 2) 综合风险评分仪表与 Verifier 总结卡片（含一键导出 Markdown 报告与打印/保存 PDF 操作区）
  function renderRiskScoreCard(rev) {
    const card = document.getElementById("risk-gauge-card");
    clearNode(card);

    const report = rev.review_report || {};
    const score = Number(report.risk_score || 0);
    const level = String(report.risk_level || "low").toLowerCase();
    const stats = report.stats || {};
    const meta = rev.analysis_metadata || {};

    let modeText = t("metaModeFallback");
    if (rev.llm_skipped || meta.mode === "skipped_due_to_injection") {
      modeText = t("metaModeSkipped");
    } else if (meta.mode === "llm") {
      modeText = t("metaModeLlm");
    }

    const fillEl = el("div", {
      className: `progress-fill level-${level}`,
    });
    fillEl.style.width = `${Math.max(2, Math.min(100, score))}%`;

    const exportMdBtn = el("button", {
      type: "button",
      id: "btn-export-md",
      className: "btn btn-secondary btn-sm",
      text: t("btnExportMarkdown"),
      onClick: exportComplianceMarkdownReport,
    });

    const printPdfBtn = el("button", {
      type: "button",
      id: "btn-print-pdf",
      className: "btn btn-ghost btn-sm",
      text: t("btnPrintPdf"),
      onClick: triggerPrintComplianceReport,
    });

    card.appendChild(
      el("div", { className: "subcard-header score-card-header" }, [
        el("div", { className: "score-header-title-group" }, [
          el("h3", { className: "subcard-title", text: t("scoreCardTitle") }),
          severityBadgeNode(level),
        ]),
        el("div", { className: "report-export-actions no-print" }, [
          exportMdBtn,
          printPdfBtn,
        ]),
      ])
    );

    // 专版打印元数据摘要块（仅在 @media print 打印/保存 PDF 时显示，只含脱敏占位符统计，绝不含敏感明文）
    const piiEntries = Object.entries(rev.pii_summary || {}).filter(([, c]) => Number(c) > 0);
    const piiPlaceholderSummary =
      piiEntries.length > 0
        ? piiEntries.map(([k, c]) => `[${k}_*]×${c}`).join(", ")
        : "0";
    const auditVerify = state.auditVerify || state.auditVerifyResult;
    const auditPrintSummary = auditVerify
      ? auditVerify.valid
        ? `${t("statusAuditValid")} (${shortHash(auditVerify.head_hash || "GENESIS")})`
        : `${t("statusAuditBroken")} #${auditVerify.broken_seq}`
      : t("statusChecking");

    card.appendChild(
      el("div", { className: "print-report-meta" }, [
        el("div", { className: "print-meta-item" }, [
          el("strong", { text: `${t("rptSessionId")}: ` }),
          el("span", { text: rev.session_id || "—" }),
        ]),
        el("div", { className: "print-meta-item" }, [
          el("strong", { text: `${t("rptReviewTime")}: ` }),
          el("span", { text: resolveReviewTimestamp(rev) }),
        ]),
        el("div", { className: "print-meta-item" }, [
          el("strong", { text: `${t("metricPiiLabel")}: ` }),
          el("span", {
            text: `${t("piiUnit", {
              total: rev.total_redactions ?? 0,
              unique: rev.unique_entities ?? 0,
            })} (${piiPlaceholderSummary})`,
          }),
        ]),
        el("div", { className: "print-meta-item" }, [
          el("strong", { text: `${t("metricAuditLabel")}: ` }),
          el("span", { text: auditPrintSummary }),
        ]),
      ])
    );

    card.appendChild(
      el("div", { className: "score-top-row" }, [
        el("div", { className: "score-number-group" }, [
          el("span", { className: `score-big level-${level}`, text: score }),
          el("span", { className: "score-denom", text: "/ 100" }),
        ]),
        el("span", {
          className: "badge-mono",
          text: t("metaAuditWritten", { count: rev.audit_events_count || 0 }),
        }),
      ])
    );

    card.appendChild(el("div", { className: "progress-track" }, [fillEl]));

    if (report.summary) {
      card.appendChild(
        el("div", { className: "verifier-summary-box", text: report.summary })
      );
    }

    card.appendChild(
      el("div", { className: "stats-mini-grid" }, [
        el("div", { className: "stat-mini-box" }, [
          el("div", { className: "stat-mini-num", text: stats.verified_count ?? 0 }),
          el("div", { className: "stat-mini-label", text: t("statVerified") }),
        ]),
        el("div", { className: "stat-mini-box" }, [
          el("div", { className: "stat-mini-num", text: stats.high_count ?? 0 }),
          el("div", { className: "stat-mini-label", text: t("statHigh") }),
        ]),
        el("div", { className: "stat-mini-box" }, [
          el("div", { className: "stat-mini-num", text: stats.deterministic_failure_count ?? 0 }),
          el("div", { className: "stat-mini-label", text: t("statDetFail") }),
        ]),
        el("div", { className: "stat-mini-box" }, [
          el("div", { className: "stat-mini-num", text: stats.filtered_hallucination_count ?? 0 }),
          el("div", { className: "stat-mini-label", text: t("statHallucination") }),
        ]),
      ])
    );

    const metaPills = [el("span", { className: "badge badge-info", text: modeText })];
    if (typeof meta.elapsed_ms === "number") {
      metaPills.push(
        el("span", { className: "badge-mono", text: `${meta.elapsed_ms.toFixed(1)} ms` })
      );
    }
    if (Array.isArray(meta.rag_rules_used) && meta.rag_rules_used.length > 0) {
      metaPills.push(
        el("span", {
          className: "badge-mono",
          text: `RAG: ${meta.rag_rules_used.join(", ")}`,
        })
      );
    }
    card.appendChild(el("div", { className: "analysis-meta-row" }, metaPills));
  }

  // 3) MCP 确定性硬校验卡片（附纯 Python 确定性工具精算说明，以及文本型 PDF 金额与分期自动提取核算）
  function renderMcpDeterministicCard(rev) {
    const card = document.getElementById("mcp-checks-card");
    clearNode(card);

    const detList = Array.isArray(rev.deterministic_results) ? rev.deterministic_results : [];
    const amtExt =
      rev.amount_extraction && rev.amount_extraction.triggered ? rev.amount_extraction : null;
    const activeChecksCount = detList.length + (amtExt ? 1 : 0);

    card.appendChild(
      el("div", { className: "subcard-header mcp-card-header" }, [
        el("h3", { className: "subcard-title", text: t("mcpCardTitle") }),
        el("span", { className: "badge-mono", text: `MCP (${activeChecksCount})` }),
      ])
    );

    card.appendChild(
      el("p", { className: "mcp-card-hint", text: t("mcpDeterministicHint") })
    );

    if (detList.length === 0 && !amtExt) {
      card.appendChild(
        el("p", { className: "section-desc", text: t("mcpEmptyText") })
      );
      return;
    }

    const listContainer = el("div", { className: "mcp-list" });
    if (amtExt) {
      listContainer.appendChild(buildPdfAmountExtractionNode(amtExt));
    }
    detList.forEach((item) => {
      const passed = Boolean(item.passed);
      const rLevel = String(item.risk_level || "low").toLowerCase();
      const itemCls =
        "mcp-item" +
        (passed ? "" : rLevel === "high" ? " mcp-failed-high" : " mcp-failed-medium");

      const toolKey = `tool_${item.tool_name}`;
      const friendlyName = I18N[state.lang][toolKey] ? t(toolKey) : item.tool_name;

      const rightBadges = [
        el("span", {
          className: passed ? "badge badge-low" : rLevel === "high" ? "badge badge-high" : "badge badge-medium",
          text: passed ? t("mcpPassed") : t("mcpFailed"),
        }),
      ];
      if (Array.isArray(item.rule_ids)) {
        item.rule_ids.forEach((rid) => {
          rightBadges.push(el("span", { className: "badge-mono", text: rid }));
        });
      }

      // 提取工具特定确定性指标芯片
      const metricChips = [];
      if (typeof item.name_matched === "boolean") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetricNameMatch")}: ${item.name_matched ? t("boolYes") : t("boolNo")}`,
          })
        );
      }
      if (typeof item.br_matched === "boolean") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetricBrMatch")}: ${item.br_matched ? t("boolYes") : t("boolNo")}`,
          })
        );
      }
      if (typeof item.calculated_total === "number") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetricCalcTotal")}: ${item.calculated_total.toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
          })
        );
      }
      if (typeof item.declared_total === "number") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetricDeclTotal")}: ${item.declared_total.toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
          })
        );
      }
      if (typeof item.max_4week_hours === "number") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetric4wHours")}: ${item.max_4week_hours} h`,
          })
        );
      }
      if (typeof item.effective_penalty_rate_pct === "number") {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("mcpMetricPenaltyPct")}: ${item.effective_penalty_rate_pct.toFixed(2)}%`,
          })
        );
      }

      const issuesUl =
        Array.isArray(item.issues) && item.issues.length > 0
          ? el(
              "ul",
              { className: "mcp-issues-ul" },
              item.issues.map((iss) => el("li", { text: iss }))
            )
          : null;

      listContainer.appendChild(
        el("div", { className: itemCls }, [
          el("div", { className: "mcp-item-top" }, [
            el("div", { className: "finding-badges" }, [
              el("span", { className: "mcp-tool-title", text: friendlyName }),
              el("span", { className: "badge-mono", text: item.tool_name }),
            ]),
            el("div", { className: "finding-badges" }, rightBadges),
          ]),
          metricChips.length > 0 ? el("div", { className: "mcp-metrics-chips" }, metricChips) : null,
          el("p", { className: "mcp-summary-text", text: item.summary || "" }),
          issuesUl,
        ])
      );
    });

    card.appendChild(listContainer);
  }

  function buildPdfAmountExtractionNode(amtExt) {
    const st = String(amtExt.status || "manual_review_required").toLowerCase();
    const isMatched = st === "matched";
    const isMismatch = st === "mismatch";

    const itemCls =
      "mcp-item" +
      (isMatched ? "" : isMismatch ? " mcp-failed-high" : " mcp-failed-medium");

    const statusBadge = el("span", {
      className: isMatched ? "badge badge-low" : isMismatch ? "badge badge-high" : "badge badge-medium",
      text: isMatched
        ? t("pdfAmtMatchedBadge")
        : isMismatch
          ? t("pdfAmtMismatchBadge")
          : t("pdfAmtManualBadge"),
    });

    const rightBadges = [statusBadge];
    if (isMismatch) {
      rightBadges.push(
        el("span", { className: "badge badge-info", text: t("pdfAmtNoRewriteTag") })
      );
    }
    if (!isMatched) {
      rightBadges.push(el("span", { className: "badge-mono", text: "HK-COMM-02" }));
    }

    const metricChips = [];
    const declObj = amtExt.declared_total;
    if (declObj && typeof declObj.amount === "number") {
      const ccyPrefix = declObj.currency ? `${declObj.currency} ` : "";
      metricChips.push(
        el("span", {
          className: "badge-mono",
          text: `${t("mcpMetricDeclTotal")}: ${ccyPrefix}${declObj.amount.toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
        })
      );
    }
    if (typeof amtExt.calculated_total === "number") {
      const calcCcy =
        Array.isArray(amtExt.detected_currencies) && amtExt.detected_currencies.length === 1
          ? `${amtExt.detected_currencies[0]} `
          : "";
      metricChips.push(
        el("span", {
          className: "badge-mono",
          text: `${t("mcpMetricCalcTotal")}: ${calcCcy}${amtExt.calculated_total.toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
        })
      );
    }
    if (isMismatch && typeof amtExt.abs_difference === "number") {
      const diffLabel =
        amtExt.difference_direction === "underpayment"
          ? t("pdfAmtDiffUnder")
          : t("pdfAmtDiffOver");
      const diffCcy =
        declObj && declObj.currency ? `${declObj.currency} ` : "";
      metricChips.push(
        el("span", {
          className: "badge-mono",
          text: `${diffLabel}: ${diffCcy}${amtExt.abs_difference.toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
        })
      );
    }
    if (Array.isArray(amtExt.currency_breakdown) && amtExt.currency_breakdown.length > 1) {
      amtExt.currency_breakdown.forEach((b) => {
        metricChips.push(
          el("span", {
            className: "badge-mono",
            text: `${t("pdfAmtPerCurrencyLabel")} ${b.currency} (×${b.item_count}): ${Number(b.subtotal || 0).toLocaleString("en-US", { minimumFractionDigits: 2 })}`,
          })
        );
      });
    }

    const evList = Array.isArray(amtExt.evidence_quotes) ? amtExt.evidence_quotes : [];
    let quotesBox = null;
    if (evList.length > 0) {
      const quoteItems = evList.map((ev, qIdx) => {
        const hlId = `pdf-amt-q-${qIdx}`;
        const hasSpan =
          Number.isInteger(ev.start) && Number.isInteger(ev.end) && ev.end > ev.start;
        const isSelected =
          hasSpan && state.activeHighlight && state.activeHighlight.id === hlId;
        return el(
          "div",
          {
            className: "pdf-amt-quote-item" + (isSelected ? " active" : ""),
            attrs: hasSpan ? { role: "button", tabindex: "0" } : {},
            onClick: hasSpan
              ? () => {
                  activateClauseHighlight({
                    id: hlId,
                    sourceType: "verified_finding",
                    start: ev.start,
                    end: ev.end,
                    quote: ev.quote || "",
                    style: isMatched ? "hl-shield" : "hl-high",
                  });
                }
              : undefined,
          },
          [
            el("span", {
              className: "badge-mono",
              text: `${ev.label || ev.role || "#"} [${ev.start ?? "?"}..${ev.end ?? "?"}]`,
            }),
            el("span", {
              className: "pdf-amt-quote-text",
              text: ev.quote || "",
            }),
          ]
        );
      });
      quotesBox = el("div", { className: "pdf-amt-quotes-box" }, [
        el("div", { className: "pdf-amt-quotes-label", text: t("pdfAmtQuotesLabel") }),
        ...quoteItems,
      ]);
    }

    const toolBadgeText = amtExt.mcp_called
      ? amtExt.mcp_tool_name || "verify_currency_and_amounts"
      : "amount_extractor";

    return el("div", { className: itemCls }, [
      el("div", { className: "mcp-item-top" }, [
        el("div", { className: "finding-badges" }, [
          el("span", { className: "mcp-tool-title", text: t("pdfAmtSectionTitle") }),
          el("span", { className: "badge-mono", text: toolBadgeText }),
        ]),
        el("div", { className: "finding-badges" }, rightBadges),
      ]),
      metricChips.length > 0 ? el("div", { className: "mcp-metrics-chips" }, metricChips) : null,
      el("p", { className: "mcp-summary-text", text: amtExt.summary || "" }),
      quotesBox,
    ]);
  }

  // 4) 合规风险卡片列表（区分有原文区间的可点击定位条款 与 无原文区间的「全局缺失条款 · 全文未见」）
  function renderVerifiedFindingsCard(rev) {
    const card = document.getElementById("verified-findings-card");
    clearNode(card);

    const report = rev.review_report || {};
    const findings = Array.isArray(report.verified_findings) ? report.verified_findings : [];

    card.appendChild(
      el("div", { className: "subcard-header" }, [
        el("h3", {
          className: "subcard-title",
          text: `${t("findingsCardTitle")} (${findings.length})`,
        }),
        el("span", { className: "section-desc findings-click-tip", text: t("findingsClickTip") }),
      ])
    );

    if (findings.length === 0) {
      card.appendChild(
        el("p", {
          className: "section-desc",
          text: rev.llm_skipped ? t("findingsEmptyBlocked") : t("findingsEmptyClean"),
        })
      );
      return;
    }

    const listEl = el("div", { className: "findings-list" });

    findings.forEach((f, idx) => {
      const sev = String(f.severity || "medium").toLowerCase();
      const hlId = `vf-${idx}`;
      const hasSpan = Number.isInteger(f.start) && Number.isInteger(f.end) && f.end > f.start;
      const isSelected = hasSpan && state.activeHighlight && state.activeHighlight.id === hlId;

      const copyBtn = el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: t("btnCopySuggestion"),
        onClick: async (ev) => {
          ev.stopPropagation();
          const ok = await copyToClipboard(f.suggestion || "");
          if (ok) {
            copyBtn.textContent = t("btnCopied");
            showToast(t("copySuccessToast"), "success");
            window.setTimeout(() => {
              copyBtn.textContent = t("btnCopySuggestion");
            }, 1800);
          }
        },
      });

      const badges = [severityBadgeNode(sev)];
      if (f.finding_id) badges.push(el("span", { className: "badge-mono", text: f.finding_id }));
      if (f.rule_id) badges.push(el("span", { className: "badge badge-info", text: f.rule_id }));
      if (typeof f.confidence === "number") {
        badges.push(
          el("span", {
            className: "badge-mono",
            text: `${Math.round(f.confidence * 100)}%`,
          })
        );
      }
      if (!hasSpan) {
        badges.push(
          el("span", {
            className: "badge badge-global-missing",
            text: t("globalMissingBadge"),
          })
        );
      }

      const rightTagNode = hasSpan
        ? el("span", {
            className: "finding-locate-tag",
            text: t("locateClauseTag", { start: f.start, end: f.end }),
          })
        : el("span", {
            className: "finding-global-note",
            text: t("globalMissingNoAnchor"),
          });

      const cardOptions = {
        className:
          `finding-card sev-${sev}` +
          (!hasSpan ? " finding-card-global" : "") +
          (isSelected ? " active" : ""),
      };

      if (hasSpan) {
        cardOptions.attrs = { tabindex: "0", role: "button" };
        cardOptions.onClick = () => {
          activateClauseHighlight({
            id: hlId,
            sourceType: "verified_finding",
            start: f.start,
            end: f.end,
            quote: f.quote || "",
            style: sev === "high" ? "hl-high" : "hl-medium",
          });
        };
      }

      const findingNode = el("article", cardOptions, [
        el("div", { className: "finding-top" }, [
          el("div", { className: "finding-badges" }, badges),
          rightTagNode,
        ]),
        el("h4", { className: "finding-title", text: f.title || "" }),
        f.description ? el("p", { className: "finding-desc", text: f.description }) : null,
        el("div", { className: "finding-citation-box" }, [
          el("strong", { text: t("citationLabel") }),
          el("span", { text: f.citation || "" }),
        ]),
        el("div", { className: "finding-suggestion-box" }, [
          el("div", { className: "finding-suggestion-header" }, [
            el("span", { className: "finding-suggestion-label", text: t("suggestionLabel") }),
            copyBtn,
          ]),
          el("div", { text: f.suggestion || "" }),
        ]),
      ]);

      if (hasSpan) {
        findingNode.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            findingNode.click();
          }
        });
      }

      listEl.appendChild(findingNode);
    });

    card.appendChild(listEl);
  }

  // 5) Verifier 防幻觉拦截绿色盾牌卡片
  function renderHallucinationShield(rev) {
    const slot = document.getElementById("hallucination-shield-slot");
    clearNode(slot);

    const report = rev.review_report || {};
    const filtered = Array.isArray(report.filtered_hallucinations)
      ? report.filtered_hallucinations
      : [];

    if (filtered.length === 0) {
      return;
    }

    const itemsNodes = filtered.map((item, idx) => {
      const hlId = `hal-${idx}`;
      const isSelected = state.activeHighlight && state.activeHighlight.id === hlId;
      const hasEvSpan =
        Number.isInteger(item.evidence_start) &&
        Number.isInteger(item.evidence_end) &&
        item.evidence_end > item.evidence_start;

      return el(
        "div",
        {
          className: "shield-item" + (isSelected ? " active" : ""),
          onClick: () => {
            if (!hasEvSpan && !item.evidence_quote) return;
            activateClauseHighlight({
              id: hlId,
              sourceType: "hallucination_evidence",
              start: item.evidence_start,
              end: item.evidence_end,
              quote: item.evidence_quote || "",
              style: "hl-shield",
            });
          },
        },
        [
          el("div", { className: "finding-top" }, [
            el("div", {
              className: "shield-item-title",
              text: `${t("shieldClaimPrefix")}「${item.title || ""}」`,
            }),
            hasEvSpan
              ? el("span", {
                  className: "finding-locate-tag",
                  text: t("shieldLocateHint", {
                    start: item.evidence_start,
                    end: item.evidence_end,
                  }),
                })
              : null,
          ]),
          el("div", { className: "shield-item-reason", text: item.filter_reason || "" }),
        ]
      );
    });

    slot.appendChild(
      el("div", { className: "hallucination-shield-card" }, [
        el("div", { className: "shield-header" }, [
          el("h3", {
            className: "shield-title",
            text: t("shieldTitle", { count: filtered.length }),
          }),
          el("span", { className: "badge badge-low", text: "ANTI-HALLUCINATION" }),
        ]),
        ...itemsNodes,
      ])
    );
  }

  // 6) HITL 人工审批熔断面板
  function renderHitlApprovalCard(rev) {
    const card = document.getElementById("hitl-approval-card");
    clearNode(card);

    const ticket = rev.approval_ticket;
    if (!ticket) {
      card.appendChild(
        el("div", { className: "subcard-header" }, [
          el("h3", { className: "subcard-title", text: t("hitlCardTitle") }),
          el("span", { className: "badge badge-low", text: "AUTO-PASS" }),
        ])
      );
      card.appendChild(el("p", { className: "section-desc", text: t("hitlNoNeedText") }));
      return;
    }

    const status = String(ticket.status || "pending").toLowerCase();
    let statusBadge;
    if (status === "approved") {
      statusBadge = el("span", { className: "badge badge-low", text: t("hitlStatusApproved") });
    } else if (status === "rejected") {
      statusBadge = el("span", { className: "badge badge-high", text: t("hitlStatusRejected") });
    } else {
      statusBadge = el("span", { className: "badge badge-medium", text: t("hitlStatusPending") });
    }

    card.appendChild(
      el("div", { className: "subcard-header" }, [
        el("div", { className: "finding-badges" }, [
          el("h3", { className: "subcard-title", text: t("hitlCardTitle") }),
          el("span", { className: "badge-mono", text: ticket.ticket_id }),
        ]),
        statusBadge,
      ])
    );

    card.appendChild(
      el("div", { className: "hitl-reason-box" }, [
        el("strong", { text: t("hitlTriggerReason") }),
        el("span", { text: ticket.reason || "" }),
      ])
    );

    if (status === "pending") {
      const reviewerInput = el("input", {
        type: "text",
        id: "hitl-reviewer-input",
        className: "hitl-input",
        placeholder: t("hitlReviewerPlaceholder"),
        value: "hk_legal_director",
      });
      const commentInput = el("textarea", {
        id: "hitl-comment-input",
        className: "hitl-input",
        placeholder: t("hitlCommentPlaceholder"),
        attrs: { rows: "2" },
      });

      const approveBtn = el("button", {
        type: "button",
        className: "btn btn-success",
        text: t("btnApproveTicket"),
        onClick: () => submitHitlDecision(ticket.ticket_id, "approved", reviewerInput.value, commentInput.value, approveBtn, rejectBtn),
      });
      const rejectBtn = el("button", {
        type: "button",
        className: "btn btn-danger",
        text: t("btnRejectTicket"),
        onClick: () => submitHitlDecision(ticket.ticket_id, "rejected", reviewerInput.value, commentInput.value, approveBtn, rejectBtn),
      });

      card.appendChild(
        el("div", { className: "hitl-form-grid" }, [
          el("div", { className: "hitl-field" }, [
            el("label", { attrs: { for: "hitl-reviewer-input" }, text: t("hitlReviewerLabel") }),
            reviewerInput,
          ]),
          el("div", { className: "hitl-field" }, [
            el("label", { attrs: { for: "hitl-comment-input" }, text: t("hitlCommentLabel") }),
            commentInput,
          ]),
          el("div", { className: "hitl-actions-row" }, [approveBtn, rejectBtn]),
        ])
      );
    } else {
      card.appendChild(
        el("div", { className: "hitl-decided-box" }, [
          el("div", {}, [
            el("strong", { text: t("hitlDecidedBy") }),
            el("span", { text: ticket.reviewer || "—" }),
          ]),
          el("div", {}, [
            el("strong", { text: t("hitlDecidedAt") }),
            el("span", { text: ticket.decided_at || "—" }),
          ]),
          ticket.decision_comment
            ? el("div", {}, [
                el("strong", { text: t("hitlDecidedComment") }),
                el("span", { text: ticket.decision_comment }),
              ])
            : null,
        ])
      );
    }
  }

  async function submitHitlDecision(ticketId, decision, reviewer, comment, approveBtn, rejectBtn) {
    approveBtn.disabled = true;
    rejectBtn.disabled = true;
    try {
      const updatedTicket = await apiRequest(`/api/v1/approvals/${encodeURIComponent(ticketId)}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision,
          reviewer,
          comment: comment || "",
        }),
      });
      hideGlobalAlert();
      if (state.currentReview) {
        state.currentReview.approval_ticket = updatedTicket;
      }
      renderHitlApprovalCard(state.currentReview);
      showToast(
        decision === "approved"
          ? t("hitlDecisionToastApproved")
          : t("hitlDecisionToastRejected"),
        "success"
      );
      await refreshAuditPanel();
    } catch (_) {
      approveBtn.disabled = false;
      rejectBtn.disabled = false;
    }
  }

  // ==================== 模块 2 右侧：跨视图精确区间锚定、防 XSS 渲染与平滑滚动 ====================

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  /**
   * 在当前展示文本（脱敏视图 redacted_text 或本地还原视图 restored_text）中精确解析高亮区间 [start, end]
   */
  function resolveHighlightRangeInDisplayText(displayText, hlSpec) {
    if (!displayText || !hlSpec) return null;
    const redactedText = state.currentReview ? state.currentReview.redacted_text : "";
    const isRedactedView = state.viewMode === "redacted";

    let resolved = null;

    // 情形 1：来自 verified_finding 或 hallucination_evidence（原始锚点基于 redacted_text）
    if (hlSpec.sourceType === "verified_finding" || hlSpec.sourceType === "hallucination_evidence") {
      if (
        isRedactedView &&
        Number.isInteger(hlSpec.start) &&
        Number.isInteger(hlSpec.end) &&
        hlSpec.start >= 0 &&
        hlSpec.end > hlSpec.start &&
        hlSpec.end <= displayText.length
      ) {
        resolved = { start: hlSpec.start, end: hlSpec.end };
      } else if (hlSpec.quote) {
        // 先尝试直接子串查找（若 quote 不含脱敏占位符，在还原视图中可直接命中）
        const directIdx = findClosestIndex(displayText, hlSpec.quote, hlSpec.start || 0);
        if (directIdx >= 0) {
          resolved = { start: directIdx, end: directIdx + hlSpec.quote.length };
        } else {
          // 若 quote 内部包含 [HKID_2] 等占位符，在还原视图中将占位符替换为通配以实现精确匹配
          const parts = hlSpec.quote.split(PII_TOKEN_REGEX);
          const tokens = hlSpec.quote.match(PII_TOKEN_REGEX) || [];
          if (tokens.length > 0) {
            let pattern = "";
            for (let i = 0; i < parts.length; i++) {
              pattern += escapeRegExp(parts[i]);
              if (i < tokens.length) {
                pattern += "[\\s\\S]{1,80}?";
              }
            }
            const regex = new RegExp(pattern, "g");
            let bestMatch = null;
            let bestDist = Infinity;
            let m;
            while ((m = regex.exec(displayText)) !== null) {
              const dist = Math.abs(m.index - (hlSpec.start || 0));
              if (dist < bestDist) {
                bestDist = dist;
                bestMatch = { start: m.index, end: m.index + m[0].length };
              }
              if (m[0].length === 0) regex.lastIndex++;
            }
            if (bestMatch) resolved = bestMatch;
          }
        }
      }
    }

    // 情形 2：来自 injection_result.findings（原始锚点基于脱敏前 raw_text）
    if (!resolved && hlSpec.sourceType === "injection") {
      const rawSource = state.restoredText || state.knownRawText;
      if (
        !isRedactedView &&
        Number.isInteger(hlSpec.start) &&
        Number.isInteger(hlSpec.end) &&
        hlSpec.start >= 0 &&
        hlSpec.end > hlSpec.start &&
        hlSpec.end <= displayText.length
      ) {
        resolved = { start: hlSpec.start, end: hlSpec.end };
      } else if (
        isRedactedView &&
        rawSource &&
        Number.isInteger(hlSpec.start) &&
        Number.isInteger(hlSpec.end) &&
        hlSpec.start >= 0 &&
        hlSpec.end > hlSpec.start &&
        hlSpec.end <= rawSource.length
      ) {
        const rawSlice = rawSource.slice(hlSpec.start, hlSpec.end);
        const idxInRedacted = findClosestIndex(redactedText, rawSlice, hlSpec.start);
        if (idxInRedacted >= 0) {
          resolved = { start: idxInRedacted, end: idxInRedacted + rawSlice.length };
        }
      }

      // 针对未知 rawSource 的上传文件注入命中：基于零宽字符或 masked_snippet 前后缀匹配
      if (!resolved) {
        if (
          (hlSpec.ruleName && hlSpec.ruleName.startsWith("zero_width")) ||
          (hlSpec.maskedSnippet && hlSpec.maskedSnippet.startsWith("[ZERO_WIDTH"))
        ) {
          const zwRe = new RegExp(ZERO_WIDTH_REGEX.source, "g");
          let m;
          let best = null;
          let bestDist = Infinity;
          while ((m = zwRe.exec(displayText)) !== null) {
            const d = Math.abs(m.index - (hlSpec.start || 0));
            if (d < bestDist) {
              bestDist = d;
              best = { start: m.index, end: m.index + m[0].length };
            }
          }
          if (best) resolved = best;
        } else if (hlSpec.maskedSnippet && hlSpec.maskedSnippet.includes("***")) {
          const [rawPrefix] = hlSpec.maskedSnippet.split("***");
          if (rawPrefix) {
            const prefixPattern = rawPrefix
              .split("<ZW>")
              .map((seg) =>
                seg
                  .split("")
                  .map((ch) => (ch === " " ? "\\s+" : escapeRegExp(ch)))
                  .join("[\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060\\u2066-\\u2069\\ufeff]*")
              )
              .join("[\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060\\u2066-\\u2069\\ufeff]+");
            try {
              const pRe = new RegExp(prefixPattern, "g");
              let m;
              let bestIdx = -1;
              let bestDist = Infinity;
              while ((m = pRe.exec(displayText)) !== null) {
                const d = Math.abs(m.index - (hlSpec.start || 0));
                if (d < bestDist) {
                  bestDist = d;
                  bestIdx = m.index;
                }
                if (m[0].length === 0) pRe.lastIndex++;
              }
              if (bestIdx >= 0) {
                const approxLen = Math.max(4, (hlSpec.end || bestIdx + 8) - (hlSpec.start || bestIdx));
                resolved = {
                  start: bestIdx,
                  end: Math.min(displayText.length, bestIdx + approxLen),
                };
              }
            } catch (_) {
              // ignore regex fallback error
            }
          }
        }
      }

      // 最终边界兜底
      if (
        !resolved &&
        Number.isInteger(hlSpec.start) &&
        Number.isInteger(hlSpec.end) &&
        displayText.length > 0
      ) {
        const clampedStart = Math.max(0, Math.min(displayText.length - 1, hlSpec.start));
        const clampedEnd = Math.max(clampedStart + 1, Math.min(displayText.length, hlSpec.end));
        resolved = { start: clampedStart, end: clampedEnd };
      }
    }

    // 若命中的区间仅包含不可见零宽字符（宽度为 0px），向左右各扩展 2 个可见字符以便视觉框选清晰可见
    if (resolved) {
      const sliceText = displayText.slice(resolved.start, resolved.end);
      const visibleAfterStrip = sliceText.replace(ZERO_WIDTH_REGEX, "");
      if (visibleAfterStrip.length === 0) {
        resolved = {
          start: Math.max(0, resolved.start - 2),
          end: Math.min(displayText.length, resolved.end + 3),
        };
      }
    }

    return resolved;
  }

  function findClosestIndex(haystack, needle, targetPos) {
    if (!needle) return -1;
    let idx = haystack.indexOf(needle);
    if (idx === -1) return -1;
    let bestIdx = idx;
    let bestDist = Math.abs(idx - targetPos);
    while (idx !== -1) {
      const dist = Math.abs(idx - targetPos);
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = idx;
      }
      idx = haystack.indexOf(needle, idx + 1);
    }
    return bestIdx;
  }

  /**
   * 将一段纯文本安全构造成 DOM Fragment：
   * - 脱敏视图下自动将 [HKID_1] 等占位符包裹为 <span class="pii-token">
   * - 若处于高亮区间内且存在零宽隐形字符，额外插入可视化 [ZW] 标记以便路演直观展示隐蔽注入点
   */
  function buildSafeTextFragment(segmentText, decoratePiiTokens, showZeroWidthBadge = false) {
    const frag = document.createDocumentFragment();
    if (!segmentText) return frag;

    if (!decoratePiiTokens) {
      appendTextWithOptionalZwBadges(frag, segmentText, showZeroWidthBadge);
      return frag;
    }

    let lastIndex = 0;
    const tokenRe = new RegExp(PII_TOKEN_REGEX.source, "g");
    let match;
    while ((match = tokenRe.exec(segmentText)) !== null) {
      if (match.index > lastIndex) {
        appendTextWithOptionalZwBadges(
          frag,
          segmentText.slice(lastIndex, match.index),
          showZeroWidthBadge
        );
      }
      frag.appendChild(
        el("span", {
          className: "pii-token",
          text: match[0],
        })
      );
      lastIndex = match.index + match[0].length;
    }
    if (lastIndex < segmentText.length) {
      appendTextWithOptionalZwBadges(frag, segmentText.slice(lastIndex), showZeroWidthBadge);
    }
    return frag;
  }

  function appendTextWithOptionalZwBadges(parentFrag, rawChunk, showZeroWidthBadge) {
    if (!showZeroWidthBadge || !ZERO_WIDTH_TEST_REGEX.test(rawChunk)) {
      parentFrag.appendChild(document.createTextNode(rawChunk));
      return;
    }
    const zwRe = new RegExp(ZERO_WIDTH_REGEX.source, "g");
    let last = 0;
    let m;
    while ((m = zwRe.exec(rawChunk)) !== null) {
      if (m.index > last) {
        parentFrag.appendChild(document.createTextNode(rawChunk.slice(last, m.index)));
      }
      parentFrag.appendChild(el("span", { className: "zw-marker", text: "ZW" }));
      last = m.index + m[0].length;
    }
    if (last < rawChunk.length) {
      parentFrag.appendChild(document.createTextNode(rawChunk.slice(last)));
    }
  }

  function activateClauseHighlight(hlSpec) {
    state.activeHighlight = hlSpec;
    renderGovernancePane();
    renderDocumentPane(true);
  }

  function renderDocumentPane(scrollToMark = false) {
    const rev = state.currentReview;
    const emptyBox = document.getElementById("doc-empty-placeholder");
    const preEl = document.getElementById("contract-pre");
    const sessionBadge = document.getElementById("doc-session-badge");
    const piiChipsBox = document.getElementById("doc-pii-chips");
    const btnRedacted = document.getElementById("btn-view-redacted");
    const btnRestore = document.getElementById("btn-view-restore");
    const btnPurge = document.getElementById("btn-purge-pii");
    const statusBar = document.getElementById("doc-status-bar");
    const modeIndicator = document.getElementById("doc-mode-indicator");
    const hlIndicator = document.getElementById("highlight-indicator");
    const hlRangeText = document.getElementById("highlight-range-text");
    const paneTitle = document.getElementById("doc-pane-title");

    if (!rev) {
      emptyBox.hidden = false;
      preEl.hidden = true;
      sessionBadge.hidden = true;
      clearNode(piiChipsBox);
      btnRedacted.disabled = true;
      btnRestore.disabled = true;
      btnPurge.disabled = true;
      hlIndicator.hidden = true;
      statusBar.className = "doc-status-bar";
      modeIndicator.textContent = t("docStandbyHint");
      paneTitle.textContent = t("docPaneTitle");
      return;
    }

    emptyBox.hidden = true;
    preEl.hidden = false;
    btnRedacted.disabled = false;
    // 注意：即使已销毁隐私（state.isPurged=true），也保留「本地授权还原」按钮可点击，以便现场演示后端 404 已销毁保护拦截效果！
    btnRestore.disabled = false;
    btnPurge.disabled = false;

    paneTitle.textContent = rev.filename ? `${t("docPaneTitle")} · ${rev.filename}` : t("docPaneTitle");
    sessionBadge.textContent = `session: ${rev.session_id.slice(0, 12)}…`;
    sessionBadge.title = rev.session_id;
    sessionBadge.hidden = false;

    // 渲染 5 类香港 PII 命中计数胶囊
    clearNode(piiChipsBox);
    const piiSummary = rev.pii_summary || {};
    Object.entries(piiSummary).forEach(([entityType, count]) => {
      if (count > 0) {
        piiChipsBox.appendChild(
          el("span", {
            className: "pii-stat-chip",
            text: `${entityType} ×${count}`,
          })
        );
      }
    });

    const isRedacted = state.viewMode === "redacted";
    btnRedacted.classList.toggle("active", isRedacted);
    btnRestore.classList.toggle("active", !isRedacted);

    statusBar.className = "doc-status-bar";
    if (!isRedacted) {
      statusBar.classList.add("mode-restored");
      modeIndicator.textContent = t("docModeRestored");
    } else if (state.isPurged) {
      statusBar.classList.add("mode-purged");
      modeIndicator.textContent = t("docModePurged");
    } else {
      modeIndicator.textContent = t("docModeRedacted");
    }

    const displayText =
      !isRedacted && state.restoredText !== null ? state.restoredText : rev.redacted_text || "";

    clearNode(preEl);
    const resolvedRange = state.activeHighlight
      ? resolveHighlightRangeInDisplayText(displayText, state.activeHighlight)
      : null;

    let markEl = null;
    if (resolvedRange && resolvedRange.end > resolvedRange.start) {
      const beforeText = displayText.slice(0, resolvedRange.start);
      const targetText = displayText.slice(resolvedRange.start, resolvedRange.end);
      const afterText = displayText.slice(resolvedRange.end);

      preEl.appendChild(buildSafeTextFragment(beforeText, isRedacted, false));

      markEl = el("mark", {
        id: "active-clause-mark",
        className: `clause-highlight ${state.activeHighlight.style || "hl-medium"}`,
      });
      markEl.appendChild(
        buildSafeTextFragment(
          targetText,
          isRedacted,
          state.activeHighlight.sourceType === "injection"
        )
      );
      preEl.appendChild(markEl);
      preEl.appendChild(buildSafeTextFragment(afterText, isRedacted, false));

      hlRangeText.textContent = t("highlightRangeLabel", {
        start: resolvedRange.start,
        end: resolvedRange.end,
      });
      hlIndicator.hidden = false;
    } else {
      preEl.appendChild(buildSafeTextFragment(displayText, isRedacted, false));
      hlIndicator.hidden = true;
    }

    if (scrollToMark && markEl) {
      window.requestAnimationFrame(() => {
        markEl.scrollIntoView({ behavior: "smooth", block: "center" });
      });
    }
  }

  // 切换脱敏视图 / 本地授权还原（404 隐私已销毁时弹出显式保护提示条）
  async function switchToRedactedView() {
    if (!state.currentReview) return;
    state.viewMode = "redacted";
    renderDocumentPane(false);
  }

  async function switchToRestoredView() {
    if (!state.currentReview) return;
    const sessionId = state.currentReview.session_id;
    const headers = { "Content-Type": "application/json" };
    if (state.currentVaultToken) {
      headers["X-Vault-Token"] = state.currentVaultToken;
    }

    try {
      const res = await apiRequest(
        `/api/v1/sessions/${encodeURIComponent(sessionId)}/restore`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            redacted_text: state.currentReview.redacted_text,
          }),
        },
        {
          onlyStatus: 404,
          badge: `404 · ${t("purgeProtected404Title")}`,
          variant: "warning",
        }
      );
      hideGlobalAlert();
      state.restoredText = res.restored_text;
      state.knownRawText = res.restored_text;
      state.viewMode = "restored";
      renderDocumentPane(false);
      showToast(t("restoreSuccessToast"), "success");
    } catch (err) {
      state.restoredText = null;
      state.viewMode = "redacted";
      if (err && err.status === 404) {
        state.isPurged = true;
      }
      renderDocumentPane(false);
    }
  }

  async function purgeCurrentSessionPii() {
    if (!state.currentReview) return;
    const sessionId = state.currentReview.session_id;
    const headers = {};
    if (state.currentVaultToken) {
      headers["X-Vault-Token"] = state.currentVaultToken;
    }

    try {
      const res = await apiRequest(
        `/api/v1/sessions/${encodeURIComponent(sessionId)}/pii`,
        { method: "DELETE", headers }
      );
      state.restoredText = null;
      state.viewMode = "redacted";
      state.isPurged = true;
      renderDocumentPane(false);

      const toastMsg = t("purgeSuccessToast", {
        count: res.purged_token_count ?? 0,
        seq: res.audit_seq ?? "—",
      });
      showGlobalAlert("PII PURGED", res.message || toastMsg, "success");
      showToast(toastMsg, "success");
      await refreshAuditPanel();
    } catch (_) {
      // apiRequest 已显示错误提示
    }
  }

  // ==================== 模块 3：底部 SHA-256 防篡改审计链验证面板 ====================
  async function refreshAuditPanel(showVerifyToast = false) {
    try {
      const verifyData = await apiRequest("/api/v1/audit/verify");
      state.auditVerify = verifyData;
      state.auditVerifyResult = verifyData;
      updateTopbarMetrics();
      renderAuditVerifyBanner();

      const params = new URLSearchParams({ limit: "50" });
      if (state.auditScope === "session" && state.currentReview && state.currentReview.session_id) {
        params.set("session_id", state.currentReview.session_id);
      }
      const eventsData = await apiRequest(`/api/v1/audit/events?${params.toString()}`);
      state.auditEvents = Array.isArray(eventsData.events) ? eventsData.events : [];
      renderAuditTimeline();

      if (state.currentReview) {
        renderRiskScoreCard(state.currentReview);
      }

      if (showVerifyToast) {
        showToast(verifyData.reason || t("statusAuditValid"), verifyData.valid ? "success" : "error");
      }
    } catch (_) {
      // apiRequest 已处理错误横幅
    }
  }

  function renderAuditVerifyBanner() {
    const container = document.getElementById("audit-verify-banner");
    clearNode(container);
    const v = state.auditVerifyResult;
    if (!v) return;

    if (v.valid) {
      const hashNode = el("code", {
        className: "verify-hash-pill",
        text: v.head_hash || "GENESIS",
        title: v.head_hash || "GENESIS",
      });
      container.appendChild(
        el("div", { className: "verify-box verify-valid" }, [
          el("div", {}, [
            el("strong", {
              text: t("auditValidBanner", { total: v.total_events ?? 0 }),
            }),
            hashNode,
          ]),
          el("span", { className: "badge badge-low", text: "VALID = TRUE" }),
        ])
      );
    } else {
      container.appendChild(
        el("div", { className: "verify-box verify-broken" }, [
          el("strong", {
            text: t("auditBrokenBanner", {
              seq: v.broken_seq ?? "?",
              reason: v.reason || "",
            }),
          }),
          el("span", { className: "badge badge-high", text: `BROKEN #${v.broken_seq}` }),
        ])
      );
    }
  }

  function eventTypeBadge(eventType) {
    const et = String(eventType || "");
    let cls = "badge badge-info";
    if (et === "injection_blocked") cls = "badge badge-high";
    else if (et === "pii_purged" || et === "hitl_decided") cls = "badge badge-medium";
    else if (et === "injection_passed" || et === "review_completed") cls = "badge badge-low";
    return el("span", { className: cls, text: et });
  }

  function renderAuditTimeline() {
    const listBox = document.getElementById("audit-timeline-list");
    clearNode(listBox);

    if (!state.auditEvents || state.auditEvents.length === 0) {
      listBox.appendChild(
        el("p", { className: "section-desc", text: t("auditEmptyEvents") })
      );
      return;
    }

    // 倒序展示最新审计区块在最上方，同时清晰保留 #seq 与 prev_hash -> event_hash 衔接关系
    const ordered = [...state.auditEvents].sort((a, b) => Number(b.seq) - Number(a.seq));

    ordered.forEach((ev) => {
      const prevChip = el("span", {
        className: "hash-chip",
        text: `prev: ${shortHash(ev.prev_hash)}`,
        title: `prev_hash: ${ev.prev_hash}`,
        onClick: async () => {
          if (await copyToClipboard(ev.prev_hash)) {
            showToast(t("hashCopiedToast"), "info");
          }
        },
      });
      const currChip = el("span", {
        className: "hash-chip hash-chip-current",
        text: `sha256: ${shortHash(ev.event_hash)}`,
        title: `event_hash: ${ev.event_hash}`,
        onClick: async () => {
          if (await copyToClipboard(ev.event_hash)) {
            showToast(t("hashCopiedToast"), "success");
          }
        },
      });

      const tsShort = ev.timestamp ? ev.timestamp.replace("T", " ").slice(0, 19) + " UTC" : "";
      const rawSid = String(ev.session_id || "");
      const sessDisplay =
        rawSid.endsWith("...") || rawSid.endsWith("…")
          ? rawSid
          : rawSid.length > 8
            ? `${rawSid.slice(0, 8)}...`
            : rawSid;

      listBox.appendChild(
        el("div", { className: "audit-event-row" }, [
          el("span", { className: "audit-seq", text: `#${ev.seq}` }),
          el("div", {}, [eventTypeBadge(ev.event_type)]),
          el("div", { className: "audit-summary-col" }, [
            el("div", { className: "audit-summary-text", text: ev.summary || "" }),
            el("div", {
              className: "audit-meta-sub",
              text: `${tsShort} · session=${sessDisplay}`,
            }),
          ]),
          el("div", { className: "audit-hashes-col" }, [
            prevChip,
            el("span", { text: "→" }),
            currChip,
          ]),
        ])
      );
    });
  }

  // ==================== 事件绑定与初始化 ====================
  function bindEvents() {
    // 1. 三语无刷新切换按钮
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => setLanguage(btn.dataset.lang));
    });

    // 2. 顶部审计指标点击平滑跳至底部审计链面板
    document.getElementById("nav-metric-audit").addEventListener("click", () => {
      document.getElementById("audit-chain-section").scrollIntoView({ behavior: "smooth" });
    });

    // 3. 关闭全局提示横幅
    document.getElementById("btn-close-alert").addEventListener("click", hideGlobalAlert);

    // 4. 接入区折叠/展开
    document.getElementById("btn-toggle-intake").addEventListener("click", () => {
      state.intakeCollapsed = !state.intakeCollapsed;
      document.getElementById("intake-collapsible-body").hidden = state.intakeCollapsed;
      document.getElementById("btn-toggle-intake").textContent = state.intakeCollapsed
        ? t("btnExpandIntake")
        : t("btnCollapseIntake");
    });

    // 5. 文件上传（点击 + 拖拽）
    const dropzone = document.getElementById("file-dropzone");
    const fileInput = document.getElementById("file-input");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        fileInput.click();
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        const selected = fileInput.files[0];
        fileInput.value = "";
        runFileUploadReview(selected);
      }
    });

    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("dragover");
    });
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("dragover");
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
        runFileUploadReview(ev.dataTransfer.files[0]);
      }
    });

    // 6. 手动粘贴文本审查与辅助操作（含跨案例 MCP 参数状态隔离）
    document.getElementById("btn-submit-text").addEventListener("click", runManualTextReview);
    document.getElementById("manual-textarea").addEventListener("input", () => {
      const hasText = document.getElementById("manual-textarea").value.trim().length > 0;
      if (!hasText) {
        state.loadedEditorCaseId = null;
        if (state.detPayloadOrigin === "demo" || state.detPayloadConsumed) {
          clearDeterministicPayloadEditor(true);
        }
      }
    });
    document.getElementById("btn-clear-manual").addEventListener("click", () => {
      document.getElementById("manual-textarea").value = "";
      state.loadedEditorCaseId = null;
      if (state.detPayloadOrigin === "demo" || state.detPayloadConsumed) {
        clearDeterministicPayloadEditor(true);
      }
      document.getElementById("manual-textarea").focus();
    });
    document.getElementById("manual-det-json").addEventListener("input", () => {
      const hasJson = document.getElementById("manual-det-json").value.trim().length > 0;
      if (hasJson) {
        state.detPayloadOrigin = "user_manual";
        state.detPayloadConsumed = false;
      } else {
        state.detPayloadOrigin = null;
        state.detPayloadConsumed = false;
      }
    });
    document.getElementById("btn-fill-det-sample").addEventListener("click", () => {
      document.getElementById("manual-det-json").value = JSON.stringify(
        {
          verify_penalty_cap: {
            penalty_rate_pct: 30.0,
            contract_amount: 1000000.0,
            penalty_amount: 300000.0,
          },
          verify_employment_468_and_mpf: {
            weekly_hours: [20.0, 18.0, 16.0, 18.0],
            employed_days: 90,
            has_mpf_clause: false,
          },
        },
        null,
        2
      );
      state.detPayloadOrigin = "user_manual";
      state.detPayloadConsumed = false;
    });
    document.getElementById("btn-clear-det-json").addEventListener("click", () => {
      clearDeterministicPayloadEditor(false);
    });

    // 7. 右侧原文隐私视图切换与一键销毁隐私
    document.getElementById("btn-view-redacted").addEventListener("click", switchToRedactedView);
    document.getElementById("btn-view-restore").addEventListener("click", switchToRestoredView);
    document.getElementById("btn-purge-pii").addEventListener("click", purgeCurrentSessionPii);
    document.getElementById("btn-clear-highlight").addEventListener("click", () => {
      state.activeHighlight = null;
      renderGovernancePane();
      renderDocumentPane(false);
    });

    // 8. 底部审计链筛选与一键验链
    document.getElementById("btn-verify-chain").addEventListener("click", () => {
      refreshAuditPanel(true);
    });
    document.getElementById("btn-scope-all").addEventListener("click", () => {
      state.auditScope = "all";
      document.getElementById("btn-scope-all").classList.add("active");
      document.getElementById("btn-scope-session").classList.remove("active");
      refreshAuditPanel(false);
    });
    document.getElementById("btn-scope-session").addEventListener("click", () => {
      state.auditScope = "session";
      document.getElementById("btn-scope-session").classList.add("active");
      document.getElementById("btn-scope-all").classList.remove("active");
      refreshAuditPanel(false);
    });
  }

  function init() {
    applyStaticTranslations();
    updatePipelineStepperUI(0);
    bindEvents();
    updateTopbarMetrics();
    loadDemoCases();
    refreshAuditPanel(false);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
