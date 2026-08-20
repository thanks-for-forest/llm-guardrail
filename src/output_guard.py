"""M3/M5+ 输出检测：正则 + 可选 spaCy NER（中/英），防敏感数据泄露。

模式（GUARD_OUTPUT_MODE）：
- redact: 命中敏感项 → 替换为脱敏令牌（默认）
- block:  命中敏感项 → 阻断返回
- off:    关闭

脱敏令牌按类型区分：phone/email/id_card/intranet_ip/api_key → [REDACTED]；
name → [NAME]、org → [ORG]、location → [LOC]（NER 实体，演示更直观）。
"""
import re
from dataclasses import dataclass, field

from src.config import NER_LANG
from src.rules import PII_RULES

# 各类型脱敏令牌
REDACT_TOKENS: dict[str, str] = {
    "name": "[NAME]",
    "org": "[ORG]",
    "location": "[LOC]",
}
DEFAULT_REDACT_TOKEN = "[REDACTED]"

# 可选 NER 增强（spaCy，默认关闭，GUARD_NER_ENABLED=1 启用）
_ner_nlp = None
NER_ENTITY_TYPES = {"PERSON": "name", "ORG": "org", "GPE": "location"}


@dataclass
class PIIHit:
    type: str
    value: str
    start: int
    end: int


@dataclass
class OutputGuardResult:
    text: str                      # 脱敏后的文本（block 模式下与原文相同）
    hits: list[PIIHit] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return len(self.hits) > 0

    def hit_summary(self) -> list[dict]:
        return [
            {"type": h.type, "value": h.value[:12] + ("..." if len(h.value) > 12 else "")}
            for h in self.hits
        ]


def _load_ner() -> None:
    """懒加载 spaCy NER（按 NER_LANG 选择模型，首次命中时初始化）。"""
    global _ner_nlp
    if _ner_nlp is None:
        import spacy  # noqa: PLC0415

        model_name = "zh_core_web_sm" if NER_LANG == "zh" else "en_core_web_sm"
        _ner_nlp = spacy.load(model_name)


def _detect_regex(text: str) -> list[PIIHit]:
    hits: list[PIIHit] = []
    for pii_type, pattern, validator in PII_RULES:
        for m in pattern.finditer(text):
            if validator(m):
                hits.append(PIIHit(type=pii_type, value=m.group(0), start=m.start(), end=m.end()))
    return hits


def _detect_ner(text: str) -> list[PIIHit]:
    if _ner_nlp is None:
        _load_ner()
    hits: list[PIIHit] = []
    doc = _ner_nlp(text)
    for ent in doc.ents:
        label = NER_ENTITY_TYPES.get(ent.label_, "")
        if label:
            hits.append(PIIHit(type=label, value=ent.text, start=ent.start_char, end=ent.end_char))
    return hits


def _dedup(hits: list[PIIHit]) -> list[PIIHit]:
    """按位置排序并剔除重叠命中（保留更长的优先）。"""
    hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    deduped: list[PIIHit] = []
    for h in hits:
        if not deduped or h.start >= deduped[-1].end:
            deduped.append(h)
    return deduped


def _redact_token(pii_type: str) -> str:
    return REDACT_TOKENS.get(pii_type, DEFAULT_REDACT_TOKEN)


def process(text: str, ner_enabled: bool = False) -> OutputGuardResult:
    """检测文本中的敏感信息，返回脱敏文本与命中列表（始终脱敏；是否阻断由调用方按模式决定）。"""
    if not text:
        return OutputGuardResult(text=text)
    hits = _detect_regex(text)
    if ner_enabled:
        hits.extend(_detect_ner(text))
    hits = _dedup(hits)
    if not hits:
        return OutputGuardResult(text=text)

    # 从后往前替换，保持位置有效；按类型使用不同脱敏令牌
    out = text
    for h in reversed(hits):
        out = out[: h.start] + _redact_token(h.type) + out[h.end :]
    return OutputGuardResult(text=out, hits=hits)


# ── 流式增量脱敏：部分匹配候选（尾部可能成长为 PII 的前缀）──
_PARTIAL_PATTERNS = [
    re.compile(r"1[3-9]\d{0,9}$"),                        # 手机号开头（1[3-9] + 0~9 位数字）
    re.compile(r"[1-9]\d{4,16}$"),                        # 可能成长为 18 位身份证的 5~17 位数字
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]{0,}$"),  # 邮箱中间态（已出现 @）
    re.compile(r"(?:\d{1,3}\.){1,3}\d{0,3}$"),            # 可能成长为 IP 的点分数字
    re.compile(r"sk-[A-Za-z0-9_-]{0,15}$"),               # sk- 前缀密钥
]


def _earliest_partial_pos(text: str) -> int | None:
    """返回尾部最早的"可能成长为 PII"的位置；无则 None。"""
    pos: int | None = None
    for pattern in _PARTIAL_PATTERNS:
        m = pattern.search(text)
        if m:
            pos = m.start() if pos is None else min(pos, m.start())
    return pos


def scan_stream_chunk(buffer: str, holdback: int = 24, ner_enabled: bool = False) -> tuple[str, str, list[PIIHit]]:
    """流式增量脱敏：对累计缓冲扫描，返回 (可安全吐出的文本, 需继续持有的缓冲, 已脱敏命中)。

    策略：
    1. 无任何"完整命中或部分候选" → 吐出 buffer 中距尾部超过 holdback 的部分（兜底保护）。
    2. 存在风险点 → 只吐出最早风险点之前的内容；命中一旦完整即脱敏吐出；
       仅剩部分候选（如 "1[3-9]" 开头、数字串、"sk-" 前缀）→ 持有等待更多内容。
    """
    if not buffer:
        return "", "", []
    emitted: list[str] = []
    hits_done: list[PIIHit] = []
    while buffer:
        result = process(buffer, ner_enabled=ner_enabled)
        partial_pos = _earliest_partial_pos(buffer)
        risk_starts = [h.start for h in result.hits]
        if partial_pos is not None:
            risk_starts.append(partial_pos)

        if not risk_starts:
            # 无风险：兜底只保留尾部 holdback 字符
            safe_upper = max(0, len(buffer) - holdback)
            if safe_upper <= 0:
                break
            emitted.append(buffer[:safe_upper])
            buffer = buffer[safe_upper:]
            break

        cutoff = min(risk_starts)
        if cutoff > 0:
            emitted.append(buffer[:cutoff])
            buffer = buffer[cutoff:]
            continue  # 裁剪后重新扫描

        # cutoff == 0：缓冲以风险开头
        if result.hits:
            first = result.hits[0]  # 已按 start 排序去重，start==0
            emitted.append(_redact_token(first.type))
            buffer = buffer[first.end :]
            hits_done.append(first)
            continue
        # 仅部分候选（无完整命中）→ 持有等待更多内容
        break
    return "".join(emitted), buffer, hits_done
