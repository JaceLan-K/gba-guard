# GBA-Guard（智赋香江 · 港企开户与跨境合同安全审查 Agent）

> **当前进度：Day 1 基础骨架**  
> 包含 FastAPI 基础服务、多格式文档解析器（PDF / DOCX / TXT）与香港本地可逆隐私脱敏（PII Guard）模块。暂不包含大模型调用与前端页面。

## 核心能力（Day 1）

1. **多格式文档解析（`app/services/parser.py`）**
   - 支持 `.pdf`（基于 `pypdf`）、`.docx`（基于 `python-docx`，自动按顺序提取段落与表格文本）、`.txt`（自动兼容 `UTF-8`、`UTF-8-SIG` 与 `GB18030` 繁简混排）。
   - 自动拦截空文件、空白扫描件、加密 PDF、伪装二进制文件与损坏文件，统一返回可读的 `400` JSON 错误。
2. **香港本地可逆隐私脱敏（`app/services/pii_guard.py`）**
   - 本地零外发识别并替换 5 类高频敏感实体：
     - `[HKID_n]`：香港身份证号（支持半角/全角括号、单双字母前缀及无括号 Mod-11 校验）
     - `[HK_PHONE_n]`：`+852` / `(+852)` / `00852` 手机号与座机号，以及带电话语境的 8 位香港号码
     - `[HK_BR_n]`：香港商业登记证号（16 位完整登记证、11 位分行号及带语境的 8 位登记证号）
     - `[BANK_ACC_n]`：香港主流银行分段账号（如汇丰/恒生 `3-6-3`、中银香港 `3-3-8` 等）及跨境银联/对公账号
     - `[EMAIL_n]`：电子邮箱（兼容中文紧邻无空格混排与纯数字前缀邮箱）
   - **同文档一致性**：同一敏感明文在同一文档中始终映射为相同占位符（如均替换为 `[HKID_1]`）。
   - **内存无损还原**：提供 `HongKongPIIGuard.restore(text, token_map)` 与线程安全的纯内存仓库 `InMemoryPIIVault`（绝不落盘）。
   - **日志零明文泄露**：所有日志仅输出文件后缀、字节长度与实体命中统计，严禁打印任何原始敏感明文。

## 目录结构

```text
gba-guard/
├── app/
│   ├── __init__.py
│   ├── main.py                # FastAPI 入口（/health 与 /api/v1/ingest-preview）
│   └── services/
│       ├── __init__.py
│       ├── parser.py          # PDF / DOCX / TXT 文档解析服务
│       └── pii_guard.py       # HongKongPIIGuard 可逆隐私脱敏与内存会话仓库
├── tests/
│   ├── __init__.py
│   ├── test_api.py            # FastAPI 接口与日志安全集成测试
│   ├── test_parser.py         # 文档解析器单元测试（正常/空文件/损坏文件）
│   └── test_pii_guard.py      # 香港 PII 脱敏单元测试（正常/空输入/防误伤边界）
├── .env.example               # 环境变量模板
├── .gitignore
├── requirements.txt
└── README.md
```

## Windows 快速安装与启动指南（PowerShell）

### 1. 创建并激活虚拟环境

```powershell
cd D:\gba-guard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> 若 PowerShell 提示执行策略限制，可先在当前终端执行：  
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`  
> 或在 `cmd.exe` 中执行：`.\.venv\Scripts\activate.bat`

### 2. 安装依赖并配置环境变量

```powershell
pip install -r requirements.txt
Copy-Item .env.example .env
```

### 3. 运行单元测试（pytest）

```powershell
pytest -v
```

### 4. 启动 FastAPI 服务

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

启动后可在浏览器打开交互式接口文档验证：
- Swagger UI：`http://127.0.0.1:8000/docs`
- 健康检查：`http://127.0.0.1:8000/health`

### 5. PowerShell 命令行快速调试示例

```powershell
# 1) 健康检查（加 --noproxy 127.0.0.1 避免本机开启系统代理时拦截回环地址）
curl.exe --noproxy 127.0.0.1 http://127.0.0.1:8000/health

# 2) 提交表单纯文本进行脱敏预览
curl.exe --noproxy 127.0.0.1 -X POST "http://127.0.0.1:8000/api/v1/ingest-preview" `
  -F "text=董事陳大文（HKID: A123456(3)），電話 +852 9123 4567，商業登記證號 38492011-000-05-26-A，收款賬號 808-123456-838，郵箱 chan@hkco.com.hk"

# 3) 上传本地 PDF / DOCX / TXT 文件进行解析与脱敏预览
curl.exe --noproxy 127.0.0.1 -X POST "http://127.0.0.1:8000/api/v1/ingest-preview" `
  -F "file=@D:\path\to\sample_contract.pdf"
```
