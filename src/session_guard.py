"""M4 异常行为监控：Redis 会话频率统计与自动拉黑。

策略：任一请求触发拦截（输入/输出）→ 会话 block_count INCR；
      60s 窗口内 block_count >= 3 → 写入黑名单（TTL 10min）并输出告警日志。
      Redis 不可用时自动降级为放行（不阻塞主链路）。
"""
import logging
import time

import redis

from src.config import (
    BLACKLIST_TTL,
    REDIS_URL,
    SESSION_MAX_BLOCKS,
    SESSION_WINDOW_SECONDS,
)

logger = logging.getLogger("session_guard")


def _req_key(session_id: str) -> str:
    return f"session:{session_id}:req_count"


def _blk_key(session_id: str) -> str:
    return f"session:{session_id}:block_count"


def _blacklist_key(session_id: str) -> str:
    return f"blacklist:{session_id}"


class SessionGuard:
    def __init__(self, url: str = REDIS_URL):
        self._redis: redis.Redis | None = None
        try:
            self._redis = redis.Redis.from_url(
                url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True
            )
            self._redis.ping()
        except Exception as e:  # noqa: BLE001
            logger.warning("Redis 不可用，会话监控降级为放行: %s", e)
            self._redis = None

    @property
    def available(self) -> bool:
        return self._redis is not None

    def is_blacklisted(self, session_id: str) -> bool:
        if not self._redis:
            return False
        return bool(self._redis.exists(_blacklist_key(session_id)))

    def record_request(self, session_id: str) -> int:
        """记录一次请求，返回窗口内请求计数。"""
        if not self._redis:
            return 0
        pipe = self._redis.pipeline()
        pipe.incr(_req_key(session_id))
        pipe.expire(_req_key(session_id), SESSION_WINDOW_SECONDS)
        count, _ = pipe.execute()
        return int(count)

    def record_block(self, session_id: str) -> bool:
        """记录一次拦截；返回该会话是否因达到阈值被拉黑。"""
        if not self._redis:
            return False
        pipe = self._redis.pipeline()
        pipe.incr(_blk_key(session_id))
        pipe.expire(_blk_key(session_id), SESSION_WINDOW_SECONDS)
        count, _ = pipe.execute()
        if int(count) >= SESSION_MAX_BLOCKS:
            self._redis.set(_blacklist_key(session_id), "1", ex=BLACKLIST_TTL)
            logger.warning(
                "[ALERT] 会话 %s 在 %ds 内触发拦截 %d 次（阈值 %d），已拉黑 %ds",
                session_id, SESSION_WINDOW_SECONDS, int(count),
                SESSION_MAX_BLOCKS, BLACKLIST_TTL,
            )
            return True
        return False

    def active_sessions(self) -> int:
        """活跃会话数（用于指标，演示场景低频调用）。"""
        if not self._redis:
            return 0
        try:
            return len(list(self._redis.scan_iter(match="session:*:req_count", count=500)))
        except Exception:  # noqa: BLE001
            return 0
