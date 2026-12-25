package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖重放缓存的时间窗、去重、容量与过期清理。 */
class BridgeReplayCacheTest {
    private var now = 1_000_000L
    private val cache = BridgeReplayCache(nowMs = { now })

    private fun requestId(index: Int): String =
        String.format("%032x", index.toLong() + 1L)

    private fun nonce(index: Int): ByteArray =
        MessageDigest.getInstance("SHA-256").digest("nonce-$index".toByteArray()).copyOf(16)

    @Test
    fun acceptsFirstRequestAndRejectsRequestIdAndNonceReplay() {
        val first = cache.checkAndRemember("client", requestId(0), nonce(0), now)
        assertEquals(BridgeReplayDecision.ACCEPTED, first)
        assertEquals(
            BridgeReplayDecision.REPLAY,
            cache.checkAndRemember("client", requestId(0), nonce(9), now),
        )
        assertEquals(
            BridgeReplayDecision.REPLAY,
            cache.checkAndRemember("client", requestId(5), nonce(0), now),
        )
        // 不同调用方身份互不影响
        assertEquals(
            BridgeReplayDecision.ACCEPTED,
            cache.checkAndRemember("other-client", requestId(0), nonce(0), now),
        )
    }

    @Test
    fun rejectsRequestsOutsideClockSkewAndAllowsWithinWindow() {
        assertEquals(
            BridgeReplayDecision.TIME_INVALID,
            cache.checkAndRemember("client", requestId(1), nonce(1), now + MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS + 1),
        )
        assertEquals(
            BridgeReplayDecision.TIME_INVALID,
            cache.checkAndRemember("client", requestId(2), nonce(2), now - MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS - 1),
        )
        assertEquals(
            BridgeReplayDecision.ACCEPTED,
            cache.checkAndRemember("client", requestId(3), nonce(3), now + MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS),
        )
    }

    @Test
    fun replayOfEarliestRequestAfterSixHundredRequestsIsRejected() {
        val firstId = requestId(0)
        val firstNonce = nonce(0)
        assertEquals(BridgeReplayDecision.ACCEPTED, cache.checkAndRemember("client", firstId, firstNonce, now))
        for (index in 1..600) {
            assertEquals(
                BridgeReplayDecision.ACCEPTED,
                cache.checkAndRemember("client", requestId(index), nonce(index), now),
            )
        }
        assertEquals(
            BridgeReplayDecision.REPLAY,
            cache.checkAndRemember("client", firstId, nonce(1000), now),
        )
        assertEquals("缓存条目必须在窗口内保留", 601, cache.size("client"))
    }

    @Test
    fun capacityIsEnforcedWithoutPrematureEviction() {
        val capacity = MonicaBridgeContract.REPLAY_CACHE_CAPACITY
        for (index in 0 until capacity) {
            assertEquals(
                BridgeReplayDecision.ACCEPTED,
                cache.checkAndRemember("client", requestId(index), nonce(index), now),
            )
        }
        assertEquals(
            BridgeReplayDecision.CAPACITY_EXCEEDED,
            cache.checkAndRemember("client", requestId(capacity), nonce(capacity), now),
        )
        // 窗口内第一条仍不可重放
        assertEquals(
            BridgeReplayDecision.REPLAY,
            cache.checkAndRemember("client", requestId(0), nonce(capacity + 1), now),
        )
        // 窗口过期后清理，允许新请求且旧 requestId 可再次使用
        now += MonicaBridgeContract.REPLAY_CACHE_TTL_MS + 1
        assertEquals(0, cache.size("client"))
        assertEquals(
            BridgeReplayDecision.ACCEPTED,
            cache.checkAndRemember("client", requestId(capacity), nonce(capacity), now),
        )
    }

    @Test
    fun clearEmptiesAllClientState() {
        cache.checkAndRemember("client", requestId(0), nonce(0), now)
        cache.clear()
        assertEquals(0, cache.size("client"))
        assertEquals(
            BridgeReplayDecision.ACCEPTED,
            cache.checkAndRemember("client", requestId(0), nonce(0), now),
        )
    }
}

/** 覆盖协议速率：总敏感调用 10/s、取密码 5/s、每会话 20 条。 */
class BridgeRateLimiterTest {
    private var now = 5_000_000L
    private val limiter = BridgeRateLimiter(nowMs = { now })

    @Test
    fun enforcesTenSensitiveCallsPerSecondPerCaller() {
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
            assertTrue(limiter.tryAcquire("client", null, BridgeRateLimitKind.SENSITIVE))
        }
        assertFalse(limiter.tryAcquire("client", null, BridgeRateLimitKind.SENSITIVE))
        assertTrue(limiter.tryAcquire("other", null, BridgeRateLimitKind.SENSITIVE))
        now += MonicaBridgeContract.RATE_LIMIT_WINDOW_MS + 1
        assertTrue(limiter.tryAcquire("client", null, BridgeRateLimitKind.SENSITIVE))
    }

    @Test
    fun enforcesFiveSecretsPerSecondAndCountsThemAsSensitive() {
        repeat(MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW) {
            assertTrue(limiter.tryAcquire("client", "session", BridgeRateLimitKind.SECRET))
        }
        assertFalse(limiter.tryAcquire("client", "session", BridgeRateLimitKind.SECRET))
        // 同窗口剩余 5 个总敏感配额可继续搜索
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW - MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW) {
            assertTrue(limiter.tryAcquire("client", null, BridgeRateLimitKind.SENSITIVE))
        }
        assertFalse(limiter.tryAcquire("client", null, BridgeRateLimitKind.SENSITIVE))
    }

    @Test
    fun enforcesTwentySecretsPerSessionAcrossWindows() {
        var acquired = 0
        repeat(6) { window ->
            repeat(MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW) {
                if (limiter.tryAcquire("client", "session-1", BridgeRateLimitKind.SECRET)) acquired++
            }
            now += MonicaBridgeContract.RATE_LIMIT_WINDOW_MS + 1
        }
        assertEquals(MonicaBridgeContract.MAX_SECRET_CALLS_PER_SESSION, acquired)
        assertFalse(limiter.tryAcquire("client", "session-1", BridgeRateLimitKind.SECRET))
        // 新会话拥有独立 20 条额度
        assertTrue(limiter.tryAcquire("client", "session-2", BridgeRateLimitKind.SECRET))
    }

    @Test
    fun secretWithoutSessionIsRejected() {
        assertFalse(limiter.tryAcquire("client", null, BridgeRateLimitKind.SECRET))
    }

    @Test
    fun forgetSessionReleasesPerSessionQuota() {
        var acquired = 0
        repeat(4) {
            repeat(MonicaBridgeContract.MAX_SECRET_CALLS_PER_WINDOW) {
                if (limiter.tryAcquire("client", "session", BridgeRateLimitKind.SECRET)) acquired++
            }
            now += MonicaBridgeContract.RATE_LIMIT_WINDOW_MS + 1
        }
        assertEquals(20, acquired)
        limiter.forgetSession("session")
        assertTrue(limiter.tryAcquire("client", "session", BridgeRateLimitKind.SECRET))
    }
    @Test
    fun authLaunchTokenAttemptsUseSensitiveWindowPerCallerPackage() {
        val key = "auth-launch|org.fcitx.fcitx5.android"
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
            assertTrue(limiter.tryAcquire(key, null, BridgeRateLimitKind.SENSITIVE))
        }
        assertFalse(limiter.tryAcquire(key, null, BridgeRateLimitKind.SENSITIVE))
        assertTrue(limiter.tryAcquire("auth-launch|other.package", null, BridgeRateLimitKind.SENSITIVE))
    }

}
