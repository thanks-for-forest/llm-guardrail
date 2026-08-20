#!/usr/bin/env bash
# 一键启动：中间件（Docker Compose）+ guardrail-api（uvicorn）
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/3] 启动中间件（ollama/redis/prometheus/grafana）..."
docker compose up -d

echo "[2/3] 等待 Ollama 就绪..."
until curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1; do sleep 2; done
echo "      Ollama OK: $(curl -s http://127.0.0.1:11434/api/tags | python3 -c 'import json,sys; print([m[\"name\"] for m in json.load(sys.stdin)[\"models\"]])')"

echo "[3/3] 启动 guardrail-api (uvicorn :8000)..."
exec .venv/bin/uvicorn src.main:app --host 0.0.0.0 --port 8000
