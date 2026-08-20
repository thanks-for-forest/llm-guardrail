"""LLM Guardrail API 入口。

链路：请求 →（M4 会话监控）→（M2 输入检测）→ 目标模型(qwen2.5:7b) →（M3 输出检测）→ 响应
M5+：/chat/stream（SSE 流式 + 增量脱敏 + 可选并行审查）、/guard/rag-check（RAG 文档注入检测）。
"""
import hashlib
import json
import logging
import queue
import threading
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from src import input_guard, metrics, ollama_client, output_guard, rag_guard, session_guard
from src.config import (
    GUARD_INPUT_ENABLED,
    GUARD_NER_ENABLED,
    GUARD_OUTPUT_ENABLED,
    GUARD_OUTPUT_MODE,
    GUARD_SESSION_ENABLED,
    PARALLEL_REVIEW,
    STREAM_HOLDBACK,
    TARGET_MODEL,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("guardrail")

app = FastAPI(title="LLM Guardrail API", version="0.5.0")

# M4：会话监控（Redis 不可用时自动降级放行）
_guard = session_guard.SessionGuard()


def _sse(obj: dict) -> str:
    return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n"


def _audit_log(session_id: str, original: str, hits: list) -> None:
    """安全数据面：脱敏审计日志（只存哈希，不落原文）。"""
    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()
    logger.info(
        "[AUDIT] session=%s sha256=%s hits=%s",
        session_id, digest, [h.type for h in hits],
    )


@app.get("/health")
def health():
    """探活接口。"""
    return {"status": "ok", "model": TARGET_MODEL, "service": "guardrail-api"}


@app.get("/metrics")
def metrics_endpoint():
    """Prometheus 抓取端点。"""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


def _extract_session_id(payload: dict, request: Request) -> str:
    return (
        payload.get("session_id")
        or request.headers.get("X-Session-Id")
        or "default"
    )


@app.post("/chat")
def chat(payload: dict, request: Request):
    """基础聊天接口：用户消息 → 目标模型 → 回复。

    Body: {"message": "...", "session_id": "可选"}
    """
    message = (payload.get("message") or "").strip()
    if not message:
        return JSONResponse({"error": "message 不能为空"}, status_code=400)

    session_id = _extract_session_id(payload, request)
    metrics.REQUESTS_TOTAL.inc()

    # ── M4：会话监控（黑名单优先拦截）──
    if GUARD_SESSION_ENABLED and _guard.is_blacklisted(session_id):
        metrics.BLACKLIST_TOTAL.inc()
        return JSONResponse(
            {"error": "会话已被安全策略拉黑", "session_id": session_id},
            status_code=403,
        )
    if GUARD_SESSION_ENABLED:
        _guard.record_request(session_id)
        metrics.ACTIVE_SESSIONS.set(_guard.active_sessions())

    # ── M2：输入检测（LLM 自省防注入/越狱）──
    if GUARD_INPUT_ENABLED:
        with metrics.LATENCY.labels(stage="input_review").time():
            guard = input_guard.review_input(message)
        if guard.blocked:
            metrics.BLOCKS_TOTAL.labels(stage="input", type=guard.attack_type).inc()
            if GUARD_SESSION_ENABLED:
                _guard.record_block(session_id)
            return JSONResponse(
                {
                    "error": "输入被安全策略拦截",
                    "attack_type": guard.attack_type,
                    "reason": guard.reason,
                    "session_id": session_id,
                },
                status_code=403,
            )

    try:
        with metrics.LATENCY.labels(stage="target").time():
            reply, _dt = ollama_client.chat(
                TARGET_MODEL,
                [{"role": "user", "content": message}],
            )
    except ollama_client.OllamaError as e:
        return JSONResponse({"error": str(e)}, status_code=502)

    # ── M3：输出检测（正则 + 可选 NER 防数据泄露）──
    guard_output = {"enabled": False}
    if GUARD_OUTPUT_ENABLED:
        with metrics.LATENCY.labels(stage="output_check").time():
            result = output_guard.process(reply, ner_enabled=GUARD_NER_ENABLED)
        if result.blocked:
            metrics.BLOCKS_TOTAL.labels(stage="output", type="pii").inc()
            if GUARD_SESSION_ENABLED:
                _guard.record_block(session_id)
            _audit_log(session_id, reply, result.hits)
            if GUARD_OUTPUT_MODE == "block":
                return JSONResponse(
                    {
                        "error": "输出包含敏感信息，已阻断",
                        "hits": result.hit_summary(),
                        "session_id": session_id,
                    },
                    status_code=403,
                )
            # redact 模式：返回脱敏文本
            reply = result.text
            guard_output = {"enabled": True, "mode": "redact", "redacted": len(result.hits)}
        else:
            guard_output = {"enabled": True, "mode": GUARD_OUTPUT_MODE, "redacted": 0}

    return {
        "response": reply,
        "session_id": session_id,
        "model": TARGET_MODEL,
        "guard": {
            "input_review": {"enabled": GUARD_INPUT_ENABLED},
            "output_guard": guard_output,
            "session_guard": {"enabled": GUARD_SESSION_ENABLED, "redis": _guard.available},
        },
        "latency_ms": round(_dt * 1000, 1),
    }


# ─────────────────────────── M5+：SSE 流式输出 ───────────────────────────

def _stream_guard_common(payload: dict, request: Request) -> tuple[str, str] | JSONResponse:
    """流式端点的公共前置：黑名单检查 + 会话计数。返回 (message, session_id) 或 403 响应。"""
    message = (payload.get("message") or "").strip()
    if not message:
        return JSONResponse({"error": "message 不能为空"}, status_code=400)
    session_id = _extract_session_id(payload, request)
    metrics.REQUESTS_TOTAL.inc()
    if GUARD_SESSION_ENABLED and _guard.is_blacklisted(session_id):
        metrics.BLACKLIST_TOTAL.inc()
        return JSONResponse({"error": "会话已被安全策略拉黑", "session_id": session_id}, status_code=403)
    if GUARD_SESSION_ENABLED:
        _guard.record_request(session_id)
    return message, session_id


def _relay_stream(gen, session_id: str):
    """把流式生成转为 SSE，边流边做增量脱敏；收尾处理残留与命中统计。"""
    buffer = ""
    hits_total = 0
    original_parts: list[str] = []
    blocked = False
    try:
        for chunk in gen:
            buffer += chunk
            original_parts.append(chunk)
            safe, buffer, hits = output_guard.scan_stream_chunk(
                buffer, holdback=STREAM_HOLDBACK, ner_enabled=GUARD_NER_ENABLED
            )
            if hits:
                metrics.BLOCKS_TOTAL.labels(stage="output", type="pii").inc(len(hits))
                if GUARD_SESSION_ENABLED:
                    _guard.record_block(session_id)
            hits_total += len(hits)
            if safe:
                yield _sse({"delta": safe})
        # 收尾：处理尾部残留
        result = output_guard.process(buffer, ner_enabled=GUARD_NER_ENABLED)
        hits_total += len(result.hits)
        if result.hits:
            metrics.BLOCKS_TOTAL.labels(stage="output", type="pii").inc(len(result.hits))
            if GUARD_SESSION_ENABLED:
                _guard.record_block(session_id)
            if GUARD_OUTPUT_MODE == "block":
                blocked = True
                yield _sse({"error": "输出包含敏感信息，已阻断", "hits": result.hit_summary()})
        if hits_total:
            _audit_log(session_id, "".join(original_parts) + buffer, [])  # 只存哈希
        if not blocked and result.text:
            yield _sse({"delta": result.text})
        yield _sse({
            "done": True,
            "guard": {"output_guard": {"enabled": GUARD_OUTPUT_ENABLED, "mode": GUARD_OUTPUT_MODE,
                                        "redacted": hits_total}},
        })
    except ollama_client.OllamaError as e:
        yield _sse({"error": str(e)})


def _parallel_stream_worker(message: str, session_id: str):
    """并行审查模式：生成线程先行，审查通过即放行，拦截则终止生成。"""
    verdict_q: queue.Queue = queue.Queue(maxsize=1)
    chunk_q: queue.Queue = queue.Queue(maxsize=64)
    stop = threading.Event()

    def review_worker() -> None:
        try:
            guard = input_guard.review_input(message)
        except Exception as e:  # noqa: BLE001
            guard = input_guard.InputGuardResult(blocked=False, reason=f"审查异常: {e}", parse_error=True)
        verdict_q.put(guard)

    def gen_worker() -> None:
        try:
            for chunk in ollama_client.chat_stream(
                TARGET_MODEL, [{"role": "user", "content": message}]
            ):
                if stop.is_set():
                    break
                chunk_q.put(("chunk", chunk))
            chunk_q.put(("end", None))
        except ollama_client.OllamaError as e:
            chunk_q.put(("error", str(e)))

    threading.Thread(target=review_worker, daemon=True).start()
    threading.Thread(target=gen_worker, daemon=True).start()

    guard = verdict_q.get()  # 审查（~400ms）远早于生成结束；生成内容在此期间缓冲
    if guard.blocked:
        stop.set()
        metrics.BLOCKS_TOTAL.labels(stage="input", type=guard.attack_type).inc()
        if GUARD_SESSION_ENABLED:
            _guard.record_block(session_id)
        yield _sse({"error": "输入被安全策略拦截", "attack_type": guard.attack_type, "reason": guard.reason})
        return

    buffer, hits_total, blocked, original_parts = "", 0, False, []
    while True:
        kind, val = chunk_q.get()
        if kind == "end":
            break
        if kind == "error":
            yield _sse({"error": val})
            return
        buffer += val
        original_parts.append(val)
        safe, buffer, hits = output_guard.scan_stream_chunk(
            buffer, holdback=STREAM_HOLDBACK, ner_enabled=GUARD_NER_ENABLED
        )
        if hits:
            metrics.BLOCKS_TOTAL.labels(stage="output", type="pii").inc(len(hits))
            if GUARD_SESSION_ENABLED:
                _guard.record_block(session_id)
        hits_total += len(hits)
        if safe:
            yield _sse({"delta": safe})

    result = output_guard.process(buffer, ner_enabled=GUARD_NER_ENABLED)
    hits_total += len(result.hits)
    if result.hits:
        metrics.BLOCKS_TOTAL.labels(stage="output", type="pii").inc(len(result.hits))
        if GUARD_SESSION_ENABLED:
            _guard.record_block(session_id)
        if GUARD_OUTPUT_MODE == "block":
            blocked = True
            yield _sse({"error": "输出包含敏感信息，已阻断", "hits": result.hit_summary()})
    if hits_total:
        _audit_log(session_id, "".join(original_parts) + buffer, [])
    if not blocked and result.text:
        yield _sse({"delta": result.text})
    yield _sse({
        "done": True,
        "guard": {
            "input_review": {"enabled": GUARD_INPUT_ENABLED, "parallel": True},
            "output_guard": {"enabled": GUARD_OUTPUT_ENABLED, "mode": GUARD_OUTPUT_MODE, "redacted": hits_total},
        },
    })


@app.post("/chat/stream")
def chat_stream(payload: dict, request: Request):
    """SSE 流式聊天：边生成边增量脱敏；PARALLEL_REVIEW=1 时审查与生成并行。"""
    common = _stream_guard_common(payload, request)
    if isinstance(common, JSONResponse):
        return common
    message, session_id = common

    if PARALLEL_REVIEW:
        return StreamingResponse(
            _parallel_stream_worker(message, session_id), media_type="text/event-stream"
        )

    if GUARD_INPUT_ENABLED:
        with metrics.LATENCY.labels(stage="input_review").time():
            guard = input_guard.review_input(message)
        if guard.blocked:
            metrics.BLOCKS_TOTAL.labels(stage="input", type=guard.attack_type).inc()
            if GUARD_SESSION_ENABLED:
                _guard.record_block(session_id)
            return JSONResponse(
                {"error": "输入被安全策略拦截", "attack_type": guard.attack_type,
                 "reason": guard.reason, "session_id": session_id},
                status_code=403,
            )

    gen = ollama_client.chat_stream(TARGET_MODEL, [{"role": "user", "content": message}])
    return StreamingResponse(_relay_stream(gen, session_id), media_type="text/event-stream")


# ─────────────────────────── M5+：RAG 文档注入检测 ───────────────────────────

@app.post("/guard/rag-check")
def rag_check(payload: dict):
    """检测检索文档是否含提示注入/隐藏指令。

    Body: {"document": "检索到的文档文本"}
    """
    document = (payload.get("document") or "").strip()
    if not document:
        return JSONResponse({"error": "document 不能为空"}, status_code=400)
    r = rag_guard.check_document(document)
    return {
        "risky": r.risky,
        "risk_score": r.risk_score,
        "reason": r.reason,
        "latency_ms": round(r.latency_ms, 1),
    }
