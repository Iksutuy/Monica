package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖 authToken 一次性/120s/取消重试/原子兑换与 sessionToken 60s/复用/关闭/过期。 */
class BridgeSessionStoreTest {
    private var now = 10_000_000L
    private val store = BridgeSessionStore(nowMs = { now })
    private val caller = testCaller()
    private val clientKeys = testKeyPair()
    private val clientPublicKey = clientKeys.publicKeyDer
    private val handshakeId = "0123456789abcdef0123456789abcdef"

    private fun newAuthToken(scope: Int = MonicaBridgeContract.SCOPE_ALL): BridgeAuthTokenIssue =
        requireNotNull(store.issueAuthToken(handshakeId, caller, clientPublicKey, scope))

    private fun authorizedToken(scope: Int = MonicaBridgeContract.SCOPE_ALL): BridgeAuthTokenIssue {
        val issue = newAuthToken(scope)
        assertNull(
            store.markAuthorized(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask)
        )
        return issue
    }

    @Test
    fun authTokenHasProtocolShapeAndIsBoundToCallerAndHandshake() {
        val issue = newAuthToken()
        assertTrue(BridgeSessionStore.isValidAuthToken(issue.authToken))
        assertEquals(MonicaBridgeContract.AUTH_TOKEN_LENGTH, issue.authToken.length)
        assertTrue(issue.authToken.startsWith(MonicaBridgeContract.AUTH_TOKEN_PREFIX))
        assertFalse(BridgeSessionStore.isValidSessionToken(issue.authToken))
        assertEquals(MonicaBridgeContract.SCOPE_ALL, issue.scopeMask)
        assertEquals(now + MonicaBridgeContract.AUTH_TOKEN_TTL_MS, issue.expiresAtMs)

        // 错误启动包/证书在渲染前即被拒绝
        assertTrue(
            store.validateForLaunch(issue.authToken, "com.example.evil", BridgeCryptoUtils.hex(caller.certificateSha256))
                is BridgeAuthTokenLookup.Invalid
        )
        assertTrue(
            store.validateForLaunch(issue.authToken, caller.packageName, "00".repeat(32))
                is BridgeAuthTokenLookup.Invalid
        )
        val valid = store.validateForLaunch(
            issue.authToken,
            caller.packageName,
            BridgeCryptoUtils.hex(caller.certificateSha256),
        )
        assertTrue(valid is BridgeAuthTokenLookup.Valid)
        assertEquals(handshakeId, (valid as BridgeAuthTokenLookup.Valid).info.handshakeId)
        assertEquals(BridgeAuthTokenState.PENDING, valid.info.state)
    }

    @Test
    fun authTokenCannotBeExchangedBeforeAuthorizationAndCanRetryAfterCancellation() {
        val issue = newAuthToken()
        // 未完成 AuthActivity 认证：兑换失败，但不消费 token
        assertTrue(store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) is BridgeExchangeOutcome.Failure)
        // 模拟认证失败/取消后重试：token 仍可再次校验并授权
        assertTrue(
            store.validateForLaunch(
                issue.authToken,
                caller.packageName,
                BridgeCryptoUtils.hex(caller.certificateSha256),
            ) is BridgeAuthTokenLookup.Valid
        )
        assertNull(store.markAuthorized(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask))
        // markAuthorized 幂等（结果丢失可重新认证），不会重复消费
        assertNull(store.markAuthorized(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask))
        val first = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask)
        assertTrue(first is BridgeExchangeOutcome.Success)
        // 同一 authToken 再次兑换失败
        assertTrue(store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) is BridgeExchangeOutcome.Failure)
    }

    @Test
    fun authTokenRejectsWrongBindingAndExpiresAfter120Seconds() {
        val issue = newAuthToken()
        assertTrue(
            store.markAuthorized(issue.authToken, caller, testKeyPair().publicKeyDer, handshakeId, issue.scopeMask) != null
        )
        assertTrue(
            store.markAuthorized(issue.authToken, caller, clientPublicKey, "f".repeat(32), issue.scopeMask) != null
        )
        assertTrue(
            store.markAuthorized(issue.authToken, testCaller(certFill = 0x55), clientPublicKey, handshakeId, issue.scopeMask) != null
        )
        assertTrue(
            store.markAuthorized(issue.authToken, caller, clientPublicKey, handshakeId, MonicaBridgeContract.SCOPE_SEARCH) != null
        )
        now += MonicaBridgeContract.AUTH_TOKEN_TTL_MS + 1
        assertTrue(
            store.markAuthorized(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) == BridgeSessionFailure.EXPIRED
        )
        assertTrue(store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) is BridgeExchangeOutcome.Failure)
    }

    @Test
    fun sessionTokenIsIssuedOnceReusableWithinTtlAndExpiresAfter60Seconds() {
        val issue = authorizedToken()
        val outcome = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask)
        assertTrue(outcome is BridgeExchangeOutcome.Success)
        val session = outcome as BridgeExchangeOutcome.Success
        assertTrue(BridgeSessionStore.isValidSessionToken(session.sessionToken))
        assertEquals(MonicaBridgeContract.SESSION_TOKEN_LENGTH, session.sessionToken.length)
        assertFalse(BridgeSessionStore.isValidAuthToken(session.sessionToken))
        assertEquals(now + MonicaBridgeContract.SESSION_TTL_MS, session.expiresAtMs)
        assertEquals(32, session.sessionId.length)
        assertEquals(issue.scopeMask, session.scopeMask)
        assertEquals(handshakeId, session.handshakeId)

        // 有效期内可多次校验（每次敏感调用仍需函数级签名）
        repeat(3) {
            val lookup = store.lookupSession(session.sessionToken, session.sessionId, caller)
            assertTrue(lookup is BridgeSessionValidation.Active)
            assertTrue(store.validateSession(session.sessionToken, session.sessionId, caller, clientPublicKey) is BridgeSessionValidation.Active)
        }
        // 客户端公钥不匹配
        assertTrue(
            store.validateSession(session.sessionToken, session.sessionId, caller, testKeyPair().publicKeyDer)
                is BridgeSessionValidation.Invalid
        )
        // 60 秒后过期
        now += MonicaBridgeContract.SESSION_TTL_MS + 1
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertEquals(0, store.activeSessionCount())
    }

    @Test
    fun closeSessionInvalidatesOnlyMatchingSession() {
        val issue = authorizedToken()
        val session = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) as BridgeExchangeOutcome.Success
        assertNull(store.closeSession(session.sessionToken, session.sessionId, caller, clientPublicKey))
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(store.closeSession(session.sessionToken, session.sessionId, caller, clientPublicKey) != null)
    }

    @Test
    fun scopeIsGrantedFromRequestAndBoundToSession() {
        val issue = authorizedToken(MonicaBridgeContract.SCOPE_SEARCH)
        assertEquals(MonicaBridgeContract.SCOPE_SEARCH, issue.scopeMask)
        // 请求 scope 与 token 绑定不一致时拒绝兑换
        val outcome = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, MonicaBridgeContract.SCOPE_ALL)
        assertTrue(outcome is BridgeExchangeOutcome.Failure)
        assertNull(store.issueAuthToken(handshakeId, caller, clientPublicKey, 0))
        assertNull(store.issueAuthToken(handshakeId, caller, clientPublicKey, 0x7FFFFFFF))
    }

    @Test
    fun concurrentExchangeOfSameAuthTokenSucceedsExactlyOnce() {
        val issue = authorizedToken()
        val successCount = AtomicInteger(0)
        val failureCount = AtomicInteger(0)
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(8)
        try {
            repeat(8) {
                pool.submit {
                    start.await()
                    val outcome = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask)
                    if (outcome is BridgeExchangeOutcome.Success) successCount.incrementAndGet() else failureCount.incrementAndGet()
                }
            }
            start.countDown()
            pool.shutdown()
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }
        assertEquals(1, successCount.get())
        assertEquals(7, failureCount.get())
    }

    @Test
    fun revokeAllClearsTokensAndSessions() {
        val issue = authorizedToken()
        val session = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) as BridgeExchangeOutcome.Success
        store.revokeAll()
        assertEquals(0, store.activeSessionCount())
        assertEquals(0, store.pendingAuthTokenCount())
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(
            store.validateForLaunch(
                issue.authToken,
                caller.packageName,
                BridgeCryptoUtils.hex(caller.certificateSha256),
            ) is BridgeAuthTokenLookup.Invalid
        )
    }
    @Test
    fun markAuthorizedRevokesOldSessionAndOtherAuthTokensForSameClient() {
        val firstIssue = authorizedToken()
        val first = store.exchange(firstIssue.authToken, caller, clientPublicKey, handshakeId, firstIssue.scopeMask) as BridgeExchangeOutcome.Success
        val secondIssue = newAuthToken()
        val staleIssue = newAuthToken()
        assertNull(store.markAuthorized(secondIssue.authToken, caller, clientPublicKey, handshakeId, secondIssue.scopeMask))

        // markAuthorized 原子撤销同 client identity 的旧 session 与其它 authToken
        assertTrue(store.lookupSession(first.sessionToken, first.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(
            store.validateForLaunch(
                staleIssue.authToken,
                caller.packageName,
                BridgeCryptoUtils.hex(caller.certificateSha256),
            ) is BridgeAuthTokenLookup.Invalid
        )
        assertEquals(0, store.activeSessionCount())
        // 当前 authToken 保留并仍可兑换
        assertTrue(store.exchange(secondIssue.authToken, caller, clientPublicKey, handshakeId, secondIssue.scopeMask) is BridgeExchangeOutcome.Success)
        assertEquals(1, store.activeSessionCount())
    }

    @Test
    fun exchangeRevokesPreviousSessionForSameClient() {
        val firstIssue = authorizedToken()
        val first = store.exchange(firstIssue.authToken, caller, clientPublicKey, handshakeId, firstIssue.scopeMask) as BridgeExchangeOutcome.Success
        val secondIssue = authorizedToken()
        val second = store.exchange(secondIssue.authToken, caller, clientPublicKey, handshakeId, secondIssue.scopeMask) as BridgeExchangeOutcome.Success
        assertTrue(store.lookupSession(first.sessionToken, first.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(store.lookupSession(second.sessionToken, second.sessionId, caller) is BridgeSessionValidation.Active)
        assertEquals(1, store.activeSessionCount())
    }

    @Test
    fun closeSessionRevokesClientTokensAndOnlyMatchingClientSessions() {
        val issue = authorizedToken()
        val session = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) as BridgeExchangeOutcome.Success
        val pending = newAuthToken()
        val otherCaller = testCaller(uid = 20001, packageName = "org.example.other")
        val otherKeys = testKeyPair()
        val otherIssue = requireNotNull(store.issueAuthToken(handshakeId, otherCaller, otherKeys.publicKeyDer, MonicaBridgeContract.SCOPE_ALL))
        assertNull(store.markAuthorized(otherIssue.authToken, otherCaller, otherKeys.publicKeyDer, handshakeId, otherIssue.scopeMask))
        val otherSession = store.exchange(otherIssue.authToken, otherCaller, otherKeys.publicKeyDer, handshakeId, otherIssue.scopeMask) as BridgeExchangeOutcome.Success

        assertNull(store.closeSession(session.sessionToken, session.sessionId, caller, clientPublicKey))
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(
            store.validateForLaunch(
                pending.authToken,
                caller.packageName,
                BridgeCryptoUtils.hex(caller.certificateSha256),
            ) is BridgeAuthTokenLookup.Invalid
        )
        // 其它 client identity 的会话不受影响
        assertTrue(store.lookupSession(otherSession.sessionToken, otherSession.sessionId, otherCaller) is BridgeSessionValidation.Active)
        assertEquals(1, store.activeSessionCount())
    }

    @Test
    fun differentClientPublicKeysForSameCallerAreIndependentButRevokeCallerClearsAll() {
        val firstIssue = authorizedToken()
        val first = store.exchange(firstIssue.authToken, caller, clientPublicKey, handshakeId, firstIssue.scopeMask) as BridgeExchangeOutcome.Success
        val secondKeys = testKeyPair()
        val secondIssue = requireNotNull(store.issueAuthToken(handshakeId, caller, secondKeys.publicKeyDer, MonicaBridgeContract.SCOPE_ALL))
        assertNull(store.markAuthorized(secondIssue.authToken, caller, secondKeys.publicKeyDer, handshakeId, secondIssue.scopeMask))
        // 不同客户端公钥属于不同 client identity，旧 session 保留
        assertTrue(store.lookupSession(first.sessionToken, first.sessionId, caller) is BridgeSessionValidation.Active)
        val second = store.exchange(secondIssue.authToken, caller, secondKeys.publicKeyDer, handshakeId, secondIssue.scopeMask) as BridgeExchangeOutcome.Success
        assertEquals(2, store.activeSessionCount())

        store.revokeCaller(caller)
        assertTrue(store.lookupSession(first.sessionToken, first.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertTrue(store.lookupSession(second.sessionToken, second.sessionId, caller) is BridgeSessionValidation.Invalid)
        assertEquals(0, store.activeSessionCount())
    }

    @Test
    fun revokeCallerCanKeepCurrentAuthTokenForPairingConfirmation() {
        val issue = authorizedToken()
        val session = store.exchange(issue.authToken, caller, clientPublicKey, handshakeId, issue.scopeMask) as BridgeExchangeOutcome.Success
        // 新客户端公钥代表配对变更后的新 client identity；旧公钥 session 在 revokeCaller 时才失效。
        val nextKeys = testKeyPair()
        val nextIssue = requireNotNull(store.issueAuthToken(handshakeId, caller, nextKeys.publicKeyDer, MonicaBridgeContract.SCOPE_ALL))
        assertNull(store.markAuthorized(nextIssue.authToken, caller, nextKeys.publicKeyDer, handshakeId, nextIssue.scopeMask))
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Active)
        store.revokeCaller(caller, keepAuthToken = nextIssue.authToken)
        assertTrue(store.lookupSession(session.sessionToken, session.sessionId, caller) is BridgeSessionValidation.Invalid)
        // 保留的当前 authToken 仍可兑换
        assertTrue(store.exchange(nextIssue.authToken, caller, nextKeys.publicKeyDer, handshakeId, nextIssue.scopeMask) is BridgeExchangeOutcome.Success)
    }

}
