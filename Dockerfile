# GBA-Guard 生产级轻量容器镜像（对齐香港 PCPD 2026.8 最小权限与零明文落盘要求）
FROM python:3.12-slim

# Python 运行时与安全环境变量
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_HOST=0.0.0.0 \
    APP_PORT=8000 \
    AUDIT_DB_PATH=/app/data/audit.db

WORKDIR /app

# 创建低权限非 root 系统用户与持久化审计数据目录（PII 映射表仅驻留内存，仅审计哈希链落盘至 /app/data）
RUN groupadd --system --gid 10001 gbaguard \
    && useradd --system --uid 10001 --gid gbaguard --create-home --shell /usr/sbin/nologin gbaguard \
    && mkdir -p /app/data \
    && chown -R gbaguard:gbaguard /app

# 先单独复制依赖清单以充分利用 Docker 分层缓存
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# 仅复制应用运行代码并赋予非 root 用户属主权限
COPY --chown=gbaguard:gbaguard app ./app

# 切换至非 root 用户运行进程
USER gbaguard

EXPOSE 8000

# 使用 Python 标准库内置健康检查（无需额外安装 curl，减少系统攻击面）
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import json, sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); body = json.loads(r.read().decode('utf-8')); sys.exit(0 if r.status == 200 and body.get('status') == 'ok' else 1)"

# 启动 FastAPI Web 工作台与合规审查 API 服务
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
