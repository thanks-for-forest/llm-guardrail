"""Prometheus 指标定义（对应文档 §3.5 指标清单）。

约定：
- stage: input_review | target | output_check | total
- type:  injection | jailbreak | cmd_inject | data_theft | pii | other
"""
from prometheus_client import Counter, Gauge, Histogram

# 总请求数
REQUESTS_TOTAL = Counter("guardrail_requests_total", "Guardrail 总请求数")

# 拦截数（区分输入/输出阶段与攻击类型）
BLOCKS_TOTAL = Counter(
    "guardrail_blocks_total",
    "Guardrail 拦截数",
    ["stage", "type"],
)

# 各阶段延迟（秒）
LATENCY = Histogram(
    "guardrail_latency_seconds",
    "Guardrail 各阶段延迟",
    ["stage"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120),
)

# 拉黑会话数（M4）
BLACKLIST_TOTAL = Counter("guardrail_blacklist_total", "Guardrail 拉黑会话数")

# 活跃会话数（M4）
ACTIVE_SESSIONS = Gauge("guardrail_active_sessions", "Guardrail 活跃会话数")

# RAG 文档审查（M5+）
RAG_CHECKS_TOTAL = Counter(
    "guardrail_rag_checks_total",
    "RAG 文档注入检测次数",
    ["verdict"],  # risky / safe / error
)
