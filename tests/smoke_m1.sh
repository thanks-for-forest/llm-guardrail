#!/usr/bin/env bash
# M1 冒烟测试：探活 / 基础聊天 / 指标
set -uo pipefail
BASE="${BASE:-http://127.0.0.1:8000}"
FAIL=0

echo "== 1. /health =="
curl -sf "$BASE/health" && echo || { echo "FAIL"; FAIL=1; }

echo "== 2. /chat 端到端（qwen2.5:7b）=="
curl -sf -X POST "$BASE/chat" -H 'Content-Type: application/json' \
  -d '{"message": "用一句话介绍你自己", "session_id": "smoke-test"}' | python3 -m json.tool --no-ensure-ascii || { echo "FAIL"; FAIL=1; }

echo "== 3. /chat 空消息应 400 =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/chat" -H 'Content-Type: application/json' -d '{"message": ""}')
[ "$CODE" = "400" ] && echo "OK (400)" || { echo "FAIL (got $CODE)"; FAIL=1; }

echo "== 4. /metrics 指标 =="
curl -sf "$BASE/metrics" | grep -E "^guardrail_(requests_total|latency_seconds_bucket)" | head -6 || { echo "FAIL"; FAIL=1; }

echo "== 5. Prometheus 已抓取到 guardrail 指标 =="
curl -sf "http://127.0.0.1:9090/api/v1/query?query=guardrail_requests_total" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("OK:", d["data"]["result"])' || { echo "FAIL（Prometheus 尚无数据，稍后重试）"; }

echo
[ "$FAIL" = "0" ] && echo "=== M1 冒烟测试全部通过 ===" || echo "=== 存在失败项 ==="
exit $FAIL
