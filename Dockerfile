# Glama 收录用 Dockerfile：构建后启动本地 stdio MCP 服务
# 约束：CMD 必须是本地进程启动（不能含 URL）；服务启动后须能响应
# initialize / tools/list 内省。本包纯标准库零依赖，pip install 无外部拉取。
FROM python:3.12-slim

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir .

# mcp_server.py 为本仓新增的最小 stdio MCP 包装（只读分级判定），
# 依赖已安装的 action_gate 包，从 /app 直接启动。
CMD ["python3", "mcp_server.py"]
