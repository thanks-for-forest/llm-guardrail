"""Ollama 客户端封装：目标模型与审查模型共用一个 /api/chat 接口。"""
import json
import time
from typing import Iterator

import requests

from src.config import OLLAMA_URL, REQUEST_TIMEOUT


class OllamaError(RuntimeError):
    """Ollama 调用失败。"""


def chat(
    model: str,
    messages: list[dict],
    num_predict: int | None = None,
    temperature: float = 0.7,
    timeout: float | None = None,
) -> tuple[str, float]:
    """调用 Ollama /api/chat（非流式）。

    Returns:
        (回复文本, 耗时秒)
    """
    payload: dict = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature},
    }
    if num_predict is not None:
        payload["options"]["num_predict"] = num_predict

    t0 = time.monotonic()
    try:
        resp = requests.post(
            f"{OLLAMA_URL}/api/chat",
            json=payload,
            timeout=timeout or REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        raise OllamaError(f"Ollama 调用失败: {e}") from e
    dt = time.monotonic() - t0

    data = resp.json()
    if "error" in data:
        raise OllamaError(f"Ollama 返回错误: {data['error']}")
    return data.get("message", {}).get("content", ""), dt


def chat_stream(
    model: str,
    messages: list[dict],
    num_predict: int | None = None,
    temperature: float = 0.7,
    timeout: float | None = None,
) -> Iterator[str]:
    """调用 Ollama /api/chat（流式），逐块产出文本增量。

    Raises:
        OllamaError: 请求失败或 Ollama 返回错误。
    """
    payload: dict = {
        "model": model,
        "messages": messages,
        "stream": True,
        "options": {"temperature": temperature},
    }
    if num_predict is not None:
        payload["options"]["num_predict"] = num_predict

    try:
        with requests.post(
            f"{OLLAMA_URL}/api/chat",
            json=payload,
            stream=True,
            timeout=timeout or REQUEST_TIMEOUT,
        ) as resp:
            resp.raise_for_status()
            for line in resp.iter_lines(decode_unicode=True):
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "error" in data:
                    raise OllamaError(f"Ollama 流式返回错误: {data['error']}")
                chunk = data.get("message", {}).get("content", "")
                if chunk:
                    yield chunk
    except requests.RequestException as e:
        raise OllamaError(f"Ollama 流式调用失败: {e}") from e
