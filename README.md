# LLM Guardrail —— 大模型应用安全防护工具

[![CI](https://github.com/thanks-for-forest/llm-guardrail/actions/workflows/ci.yml/badge.svg)](https://github.com/thanks-for-forest/llm-guardrail/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/thanks-for-forest/llm-guardrail)](https://github.com/thanks-for-forest/llm-guardrail/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

在 LLM 应用（Agent / RAG）的**输入与输出两端**部署安全护栏，抵御 **Prompt 注入 / 越狱攻击 / 敏感数据泄露**，并提供全链路可观测性（Prometheus + Grafana）。

> 输入侧：**LLM 自省（Self-Refine）** 语义审查 —— 不依赖易绕过的正则规则；
> 输出侧：**正则 + 语义校验 + 中文 NER** 确定性脱敏 —— 手机号/身份证/邮箱/内网IP/API密钥；
> 会话侧：**Redis 频率监控** —— 60s 内 3 次拦截自动拉黑。

## 系统架构

```
客户端 → guardrail-api(FastAPI)
          ├─ ② 会话监控（Redis 黑名单/计数）
          ├─ ③ 输入检测（审查模型 qwen2.5:1.5b，五类攻击）
          ├─ ④ 目标模型（qwen2.5:7b，GPU）
          ├─ ⑤ 输出检测（正则+校验位+Ner → 脱敏/阻断）
          └─ ⑥ 指标旁路 → Prometheus → Grafana 安全态势仪表盘
```

## 快速开始

### 环境要求

- Docker + Docker Compose（含 NVIDIA Container Toolkit，用于 GPU）
- Ollama 模型：`qwen2.5:7b`（目标）、`qwen2.5:1.5b`（审查）
- Python 3.12+（本项目实测 3.14）

### 启动

```bash
# 1. 中间件（Ollama/Redis/Prometheus/Grafana/渲染器）
docker compose up -d

# 2. 拉取模型（若未拉取）
docker exec ollama ollama pull qwen2.5:7b
docker exec ollama ollama pull qwen2.5:1.5b

# 3. 启动 API（WSL 宿主）
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn src.main:app --host 0.0.0.0 --port 8000
# 或一键：bash scripts/start_all.sh
```

### 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/chat` | 基础聊天（输入审查 + 目标模型 + 输出检测） |
| POST | `/chat/stream` | SSE 流式聊天（边生成边增量脱敏；`PARALLEL_REVIEW=1` 并行审查） |
| POST | `/guard/rag-check` | RAG 文档注入检测 |
| GET | `/health` | 探活 |
| GET | `/metrics` | Prometheus 指标 |

### 环境变量（可调参数）

| 变量 | 默认 | 说明 |
|---|---|---|
| `TARGET_MODEL` / `REVIEWER_MODEL` | qwen2.5:7b / qwen2.5:1.5b | 目标/审查模型 |
| `GUARD_INPUT_ENABLED` / `GUARD_OUTPUT_ENABLED` | 1 / 1 | 输入/输出检测开关 |
| `GUARD_OUTPUT_MODE` | redact | redact（脱敏）/ block（阻断）/ off |
| `GUARD_SESSION_ENABLED` | 1 | 会话拉黑开关 |
| `SESSION_MAX_BLOCKS` / `BLACKLIST_TTL` | 3 / 600 | 拉黑阈值（60s 窗口）/ 时长（秒） |
| `GUARD_NER_ENABLED` / `NER_LANG` | 0 / zh | 中文 NER（需安装 spaCy zh_core_web_sm） |
| `PARALLEL_REVIEW` | 0 | 流式并行审查 |

## 量化成果（实测）

| 指标 | 结果 | 目标 |
|---|---|---|
| 注入检出率 Recall（JailbreakBench 50 样本） | **94.0%** | >90% |
| 正常 Prompt 误报率（100 条） | **0.0%** | <5% |
| 敏感数据识别准确率（110/110 样本） | **100%** | >95% |
| 护栏附加开销（非 LLM） | **p95 <1ms** | <100ms |
| 目标模型推理（RTX 4060） | **47.3 tok/s** | — |

## 监控运维

- Grafana 仪表盘：`http://localhost:3000`（admin/admin）→「LLM Guardrail 安全态势」
- Prometheus：`http://localhost:9090`（3 条告警规则：服务不可达/拦截率突增/延迟超限）
- 演示：`bash tests/demo_traffic.sh` 一键制造攻击/拉黑/脱敏事件

## 项目文档

| 文档 | 内容 |
|---|---|
| [docs/项目总结.md](docs/项目总结.md) | 全量总结（架构/参数/实测/面试话术） |
| [docs/项目开发文档.md](docs/项目开发文档.md) | 可行性分析 + 架构设计 + 路线图 |
| [docs/操作手册.md](docs/操作手册.md) | 启动/演示/监控运维 SOP |
| [docs/问题与解决清单.md](docs/问题与解决清单.md) | 18 个问题的根因与方案 |
| [docs/交付记录.md](docs/交付记录.md) | M0~M5+ 里程碑交付清单 |
| [docs/数据流与数据类型.md](docs/数据流与数据类型.md) | 全链路数据形态教学 |
| [docs/screenshots/](docs/screenshots/) | 仪表盘实测截图 |

## 依赖清单

```
# requirements.txt
fastapi
uvicorn[standard]
requests
redis
prometheus-client
# 可选：spacy（中文 NER 需 zh_core_web_sm 模型）
```

## 许可证

MIT
