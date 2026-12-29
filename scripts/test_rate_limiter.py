import asyncio
from uuid import uuid4

from src.rate_limiter import check_rate_limit, redis_client


async def main():

    ip = "test-client"
    scope = f"test-{uuid4().hex}"
    concurrent_scope = f"{scope}-concurrent"

    try:
        # Test 1: Allow requests within the limit
        for _ in range(3):
            allowed, _ = await check_rate_limit(
                ip, scope, 3, 10, 3
            )

            assert allowed

        print("PASS: Normal requests allowed")

        # Test 2: Block requests exceeding the limit
        allowed, retry_after = await check_rate_limit(
            ip, scope, 3, 10, 3
        )

        assert not allowed
        assert retry_after > 0

        print("PASS: Rate limit enforced")

        # Test 3: Maintain temporary blocking
        allowed, _ = await check_rate_limit(
            ip, scope, 3, 10, 3
        )

        assert not allowed

        print("PASS: Temporary block maintained")

        # Test 4: Automatically remove the block
        await asyncio.sleep(4)

        allowed, _ = await check_rate_limit(
            ip, scope, 3, 10, 3
        )

        assert allowed

        print("PASS: Automatic unblock")

        # Test 5: Concurrent request handling
        results = await asyncio.gather(
            *[
                check_rate_limit(
                    ip, concurrent_scope, 3, 10, 3
                )
                for _ in range(8)
            ]
        )

        allowed_count = sum(
            allowed for allowed, _ in results
        )

        assert allowed_count == 3

        print("PASS: Concurrent request handling")

        print("\nAll 5 rate limiter tests passed!")

    finally:
        # Remove only keys created by this test
        for test_scope in (scope, concurrent_scope):
            await redis_client.delete(
                f"waf:counter:{test_scope}:{ip}",
                f"waf:blocked:{test_scope}:{ip}"
            )

        await redis_client.aclose()


if __name__ == "__main__":
    asyncio.run(main())
