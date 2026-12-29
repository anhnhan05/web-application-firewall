from redis.asyncio import Redis

redis_client = Redis(
    host="127.0.0.1",
    port=6380,
    decode_responses=True,
    socket_connect_timeout=1,
    socket_timeout=1
)

RATE_LIMIT_SCRIPT = """
local blocked = redis.call("TTL", KEYS[2])

if blocked >= 0 then
    return {0, math.max(1, blocked)}
end

local count = redis.call("INCR", KEYS[1])

if count == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[2])
end

if count > tonumber(ARGV[1]) then
    redis.call("SET", KEYS[2], "1", "EX", ARGV[3])
    redis.call("DEL", KEYS[1])

    return {0, tonumber(ARGV[3])}
end

return {1, 0}
"""


async def check_rate_limit(ip, scope, limit, window, block_time):

    counter_key = f"waf:counter:{scope}:{ip}"
    block_key = f"waf:blocked:{scope}:{ip}"

    result = await redis_client.eval(
        RATE_LIMIT_SCRIPT,
        2,
        counter_key,
        block_key,
        limit,
        window,
        block_time
    )

    allowed = bool(result[0])
    retry_after = int(result[1])

    return allowed, retry_after

