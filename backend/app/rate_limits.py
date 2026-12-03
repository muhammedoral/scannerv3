import hashlib
from collections.abc import Sequence

from fastapi import HTTPException, status
from redis import Redis
from redis.exceptions import RedisError

from app.config import settings

redis_client = Redis.from_url(settings.redis_url, decode_responses=True)

CHECK_AND_INCREMENT_WINDOWS = """
for i = 1, #KEYS do
  local count = tonumber(redis.call('GET', KEYS[i]) or '0')
  local limit = tonumber(ARGV[(i - 1) * 2 + 1])
  if count >= limit then
    return {i, redis.call('TTL', KEYS[i])}
  end
end
for i = 1, #KEYS do
  local count = redis.call('INCR', KEYS[i])
  if count == 1 then
    redis.call('EXPIRE', KEYS[i], ARGV[(i - 1) * 2 + 2])
  end
end
return {0, 0}
"""

DAILY_SCAN_LIMIT = settings.daily_scan_limit
DAILY_SCAN_WINDOW_SECONDS = 24 * 60 * 60


def enforce_rate_limits(
    rules: Sequence[tuple[str, str, int, int]],
) -> None:
    if not settings.rate_limits_enabled or not rules:
        return

    keys = [
        f"scanner:rate:{action}:{hashlib.sha256(identity.encode()).hexdigest()}"
        for action, identity, _, _ in rules
    ]
    arguments = [
        str(value)
        for _, _, limit, window_seconds in rules
        for value in (limit, window_seconds)
    ]

    try:
        failed_rule, ttl = redis_client.eval(
            CHECK_AND_INCREMENT_WINDOWS,
            len(keys),
            *keys,
            *arguments,
        )
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="İstek sınırı servisine ulaşılamıyor; işlem güvenlik nedeniyle durduruldu.",
        ) from exc

    if int(failed_rule) > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Çok fazla istek gönderildi. Bir süre sonra tekrar deneyin.",
            headers={"Retry-After": str(max(int(ttl), 1))},
        )