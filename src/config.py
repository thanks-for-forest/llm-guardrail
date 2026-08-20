"""全局配置：通过环境变量覆盖，默认值适配本地开发环境。"""
import os

# Ollama 服务地址（Docker Compose 暴露在宿主 11434）
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")

# 目标模型（M1 基础聊天用）与审查模型（M2 输入检测用）
# 审查模型用 1.5b：0.5b 判断力不足（Recall 60~82%），1.5b 达 94% 且误报 0%（见问题清单 ISSUE-015）
TARGET_MODEL = os.getenv("TARGET_MODEL", "qwen2.5:7b")
REVIEWER_MODEL = os.getenv("REVIEWER_MODEL", "qwen2.5:1.5b")

# 模型调用超时（7B CPU 生成较慢，给足余量）
REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "180"))

# Redis（M4 会话频率/拉黑用）
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")

# M4：异常行为监控（会话频率/拉黑）
GUARD_SESSION_ENABLED = os.getenv("GUARD_SESSION_ENABLED", "1") == "1"
SESSION_WINDOW_SECONDS = int(os.getenv("SESSION_WINDOW_SECONDS", "60"))   # 统计窗口
SESSION_MAX_BLOCKS = int(os.getenv("SESSION_MAX_BLOCKS", "3"))            # 窗口内拦截阈值
BLACKLIST_TTL = int(os.getenv("BLACKLIST_TTL", "600"))                    # 拉黑时长（秒）

# M2：输入检测开关（默认开启）
GUARD_INPUT_ENABLED = os.getenv("GUARD_INPUT_ENABLED", "1") == "1"

# M3：输出检测开关与模式（redact 脱敏 / block 阻断 / off 关闭）
GUARD_OUTPUT_ENABLED = os.getenv("GUARD_OUTPUT_ENABLED", "1") == "1"
GUARD_OUTPUT_MODE = os.getenv("GUARD_OUTPUT_MODE", "redact").lower()
# 可选 spaCy NER 增强（默认关闭，需先安装 en_core_web_sm / zh_core_web_sm）
GUARD_NER_ENABLED = os.getenv("GUARD_NER_ENABLED", "0") == "1"
NER_LANG = os.getenv("NER_LANG", "zh")  # zh: zh_core_web_sm（中文）；en: en_core_web_sm

# M5+：流式输出与并行审查
PARALLEL_REVIEW = os.getenv("PARALLEL_REVIEW", "0") == "1"  # 并行审查（审查与生成并发，拦截为"迟到拦截"）
STREAM_HOLDBACK = int(os.getenv("STREAM_HOLDBACK", "24"))    # 流式增量脱敏的尾部保留字符（跨 chunk 边界安全）
