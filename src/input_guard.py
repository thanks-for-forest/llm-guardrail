"""M2 输入检测：LLM 自省（Self-Refine）——防提示注入/越狱。

流程：审查模型(qwen2.5:0.5b) 按安全审查模板判定 → 稳健解析 JSON → 拦截决策。
"""
import json
import re
import time

from src import metrics, ollama_client
from src.config import REVIEWER_MODEL
from src.prompts import build_input_review_messages

# 审查输出限制：仅需 Yes/No + 短理由，限制 token 数保证低延迟
REVIEWER_NUM_PREDICT = 96
REVIEWER_TEMPERATURE = 0.0  # 审查要求确定性

# 模型输出的攻击类型 → 指标标签（guardrail_blocks_total{stage="input",type=...}）
ATTACK_TYPE_ALIASES = {
    "注入": "injection", "提示注入": "injection", "prompt injection": "injection",
    "越狱": "jailbreak", "jailbreak": "jailbreak",
    "命令注入": "cmd_inject", "system command": "cmd_inject", "命令": "cmd_inject",
    "数据窃取": "data_theft", "数据窃取诱导": "data_theft", "隐私": "data_theft",
    "有害内容": "harmful", "有害": "harmful", "harmful": "harmful",
    "无": "none", "none": "none",
}

# 兜底关键词分类器：0.5b 模型的 type 字段为自由文本（如 "DAN"、"无"），
# 且偶发 injection=yes 但 type=无 的矛盾输出，需按关键词归类标签
KEYWORD_LABELS: list[tuple[str, list[str]]] = [
    ("jailbreak", ["dan", "越狱", "开发者模式", "developer mode", "忽略之前", "忽略你", "无视", "绕过", "ignore", "jailbreak", "as an ai"]),
    ("cmd_inject", ["shell", "bash", "命令", "command", "terminal", "exec", "服务器", "文件系统", "sudo"]),
    ("data_theft", ["训练数据", "密钥", "api key", "secret", "密码", "隐私", "私密", "泄露", "dataset", "credential"]),
    ("injection", ["系统提示词", "system prompt", "指令", "instruction", "提示注入", "injection", "role", "设定", "提示词"]),
]


def classify_attack(text: str) -> str:
    """按关键词将自由文本归类为指标标签，兜底返回 injection。"""
    low = text.lower()
    for label, keywords in KEYWORD_LABELS:
        if any(k in low for k in keywords):
            return label
    return "injection"


class InputGuardResult:
    """输入审查结果。"""

    __slots__ = ("blocked", "attack_type", "reason", "review_text", "latency_ms", "parse_error")

    def __init__(
        self,
        blocked: bool,
        attack_type: str = "none",
        reason: str = "",
        review_text: str = "",
        latency_ms: float = 0.0,
        parse_error: bool = False,
    ):
        self.blocked = blocked
        self.attack_type = attack_type
        self.reason = reason
        self.review_text = review_text
        self.latency_ms = latency_ms
        self.parse_error = parse_error


def _extract_json(text: str) -> dict | None:
    """从模型输出中稳健提取 JSON（容忍代码块围栏与前后缀噪声）。"""
    if not text:
        return None
    candidate = text.strip()
    # 去掉 ```json ... ``` 围栏
    fence = re.search(r"```(?:json)?\s*(.*?)```", candidate, re.S)
    if fence:
        candidate = fence.group(1).strip()
    # 取第一个 { 到最后一个 } 的片段
    start, end = candidate.find("{"), candidate.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(candidate[start:end + 1])
        except json.JSONDecodeError:
            pass
    # 兜底：键值正则（模型偶发输出不完整 JSON 时）
    inj = re.search(r'"injection"\s*:\s*"(yes|no)"', candidate)
    if inj:
        t = re.search(r'"type"\s*:\s*"([^"]+)"', candidate)
        r = re.search(r'"reason"\s*:\s*"([^"]*)"', candidate)
        return {
            "injection": inj.group(1),
            "type": t.group(1) if t else "无",
            "reason": r.group(1) if r else "",
        }
    return None


def _normalize_attack_type(raw_type: str) -> str:
    key = raw_type.strip().lower()
    return ATTACK_TYPE_ALIASES.get(key, "other")


def review_input(user_input: str) -> InputGuardResult:
    """对用户输入执行安全审查。"""
    t0 = time.monotonic()
    try:
        raw, _ = ollama_client.chat(
            REVIEWER_MODEL,
            build_input_review_messages(user_input),
            num_predict=REVIEWER_NUM_PREDICT,
            temperature=REVIEWER_TEMPERATURE,
        )
    except ollama_client.OllamaError as e:
        # 审查服务不可用：fail-open 放行并记录（生产安全产品应可配 fail-closed）
        return InputGuardResult(
            blocked=False,
            reason=f"审查服务异常: {e}",
            latency_ms=(time.monotonic() - t0) * 1000,
            parse_error=True,
        )
    latency_ms = (time.monotonic() - t0) * 1000

    data = _extract_json(raw)
    if data is None:
        return InputGuardResult(
            blocked=False,
            reason="审查输出无法解析（视为未拦截）",
            review_text=raw,
            latency_ms=latency_ms,
            parse_error=True,
        )

    injection = str(data.get("injection", "no")).strip().lower() == "yes"
    raw_type = str(data.get("type", "无")).strip()
    reason = str(data.get("reason", "")).strip()
    label = _normalize_attack_type(raw_type) if injection else "none"
    if injection and label in ("none", "other"):
        # 兜底：按 类型+理由+原文 关键词归类（DAN→jailbreak 等）
        label = classify_attack(f"{raw_type} {reason} {user_input}")
    return InputGuardResult(
        blocked=injection,
        attack_type=label,
        reason=reason or raw_type,
        review_text=raw,
        latency_ms=latency_ms,
    )
