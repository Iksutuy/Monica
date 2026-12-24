package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeAuthIntent
import dev.monicabridge.api.BridgeCanonicalizer
import dev.monicabridge.api.BridgeRequestParams
import dev.monicabridge.api.BridgeResponseEcho
import dev.monicabridge.api.BridgeResponsePayload
import dev.monicabridge.api.MonicaBridgeContract
import dev.monicabridge.api.MonicaBridgeEntry
import dev.monicabridge.api.SignedEnvelope
import dev.monicabridge.api.SignedRequest
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖函数级签名：方法/参数绑定、时间窗、replay、scope、响应签名与错误 canonical 形式。 */
class BridgeSignedRequestTest {
    private var now = 40_000_000L
    private val clientKeys = testKeyPair()
    private val serverKeys = testKeyPair()
    private val identityManager = signingIdentityManager(serverKeys)
    private val serverIdentity = testServerIdentity()
    private val caller = testCaller()
    private val replayCache = BridgeReplayCache(nowMs = { now })
    private val verifier = BridgeSignedRequestVerifier(
        identityManager = identityManager,
        serverIdentity = serverIdentity,
        replayCache = replayCache,
        nowMs = { now },
    )
    private val handshakeId = "a".repeat(32)
    private val sessionId = "b".repeat(32)
    private val sessionToken = "mib1.session." + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(32) { (it + 3).toByte() })
    private val authToken = "mib1.auth." + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(32) { (it + 5).toByte() })
    private var sequence = 0

    private fun newRequestId(): String = String.format("%032x", ++sequence)

    private fun newClientNonce(): ByteArray = ByteArray(MonicaBridgeContract.NONCE_BYTES) { (sequence + it).toByte() }

    private fun signedRequest(
        method: String,
        params: BridgeRequestParams,
        sessionId: String,
        scopeMask: Int,
        issuedAt: Long = now,
        keys: BridgeTestKeyPair = clientKeys,
        requestId: String = newRequestId(),
        nonce: ByteArray = newClientNonce(),
    ): SignedRequest {
        val request = SignedRequest().apply {
            this.sessionId = sessionId
            this.scopeMask = scopeMask
            this.requestId = requestId
            this.clientNonce = nonce
            this.issuedAt = issuedAt
            this.method = method
            this.signature = ByteArray(0)
        }
        val canonical = BridgeCanonicalizer.canonicalRequest(request, params, caller, serverIdentity)
        request.signature = keys.sign(canonical)
        return request
    }

    private fun searchParams(query: String = "mail", limit: Int = 5) =
        BridgeRequestParams.Search(sessionToken, query, limit)

    private fun verifySearch(
        request: SignedRequest?,
        params: BridgeRequestParams? = searchParams(),
        key: ByteArray = clientKeys.publicKeyDer,
        expectedSessionId: String? = sessionId,
    ) = verifier.verify(
        request = request,
        actualMethod = MonicaBridgeContract.METHOD_SEARCH,
        params = params,
        caller = caller,
        clientPublicKeyDer = key,
        expectedSessionId = expectedSessionId,
    )

    private fun signatureValid(envelope: SignedEnvelope, payload: BridgeResponsePayload, echo: BridgeResponseEcho): Boolean {
        val canonical = runCatching {
            BridgeCanonicalizer.canonicalResponse(envelope, payload, echo, caller, serverIdentity)
        }.getOrNull() ?: return false
        return BridgeIdentityManager.verifySignature(canonical, envelope.serverSignature, serverKeys.publicKeyDer)
    }

    @Test
    fun validSearchRequestVerifiesAndBindsActualParams() {
        val request = signedRequest(MonicaBridgeContract.METHOD_SEARCH, searchParams(), sessionId, MonicaBridgeContract.SCOPE_SEARCH)
        val check = verifySearch(request)
        assertTrue(check is BridgeRequestCheck.Valid)
        assertEquals(BridgeResponseEcho.Search("mail", 5), (check as BridgeRequestCheck.Valid).echo)
        // 同一签名跨方法调用 / 参数替换一律拒绝
        assertTrue(
            verifier.verify(
                request,
                MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
                BridgeRequestParams.GetEntrySecret(sessionToken, "1"),
                caller,
                clientKeys.publicKeyDer,
                expectedSessionId = sessionId,
            ) is BridgeRequestCheck.Invalid
        )
        val tampered = verifySearch(request, searchParams(query = "bank"))
        assertTrue(tampered is BridgeRequestCheck.Invalid)
        assertEquals(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, (tampered as BridgeRequestCheck.Invalid).status)
    }

    @Test
    fun rejectsWrongKeyWrongSessionMissingScopeAndExpiredRequests() {
        val request = signedRequest(MonicaBridgeContract.METHOD_SEARCH, searchParams(), sessionId, MonicaBridgeContract.SCOPE_SEARCH)
        val wrongKey = verifySearch(request, key = testKeyPair().publicKeyDer)
        assertEquals(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, (wrongKey as BridgeRequestCheck.Invalid).status)

        val wrongSession = verifySearch(request, expectedSessionId = handshakeId)
        assertEquals(MonicaBridgeContract.STATUS_DENIED, (wrongSession as BridgeRequestCheck.Invalid).status)

        // scope 不含 SEARCH：在 canonical/验签前即拒绝
        val badScope = SignedRequest().apply {
            this.sessionId = sessionId
            this.scopeMask = MonicaBridgeContract.SCOPE_REVEAL_SECRET
            this.requestId = newRequestId()
            this.clientNonce = newClientNonce()
            this.issuedAt = now
            this.method = MonicaBridgeContract.METHOD_SEARCH
            this.signature = ByteArray(0)
        }
        val scopeCheck = verifySearch(badScope, expectedSessionId = sessionId)
        assertEquals(MonicaBridgeContract.STATUS_DENIED, (scopeCheck as BridgeRequestCheck.Invalid).status)

        val expired = signedRequest(
            MonicaBridgeContract.METHOD_SEARCH,
            searchParams(),
            sessionId,
            MonicaBridgeContract.SCOPE_SEARCH,
            issuedAt = now - MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS - 1,
        )
        val expiredCheck = verifySearch(expired)
        assertEquals(MonicaBridgeContract.STATUS_EXPIRED, (expiredCheck as BridgeRequestCheck.Invalid).status)

        val future = signedRequest(
            MonicaBridgeContract.METHOD_SEARCH,
            searchParams(),
            sessionId,
            MonicaBridgeContract.SCOPE_SEARCH,
            issuedAt = now + MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS + 1,
        )
        assertEquals(MonicaBridgeContract.STATUS_EXPIRED, (verifySearch(future) as BridgeRequestCheck.Invalid).status)
    }

    @Test
    fun rejectsRequestIdAndNonceReplay() {
        val request = signedRequest(MonicaBridgeContract.METHOD_SEARCH, searchParams(), sessionId, MonicaBridgeContract.SCOPE_SEARCH)
        assertTrue(verifySearch(request) is BridgeRequestCheck.Valid)
        val replay = verifySearch(request)
        assertEquals(MonicaBridgeContract.STATUS_REPLAY, (replay as BridgeRequestCheck.Invalid).status)

        // 新 requestId 复用同一 clientNonce 也被拒绝
        val reusedNonce = signedRequest(
            MonicaBridgeContract.METHOD_SEARCH,
            searchParams(),
            sessionId,
            MonicaBridgeContract.SCOPE_SEARCH,
            nonce = request.clientNonce,
        )
        assertEquals(MonicaBridgeContract.STATUS_REPLAY, (verifySearch(reusedNonce) as BridgeRequestCheck.Invalid).status)
    }

    @Test
    fun signsSuccessResponsesForSearchSecretAuthAndSession() {
        val searchRequest = signedRequest(MonicaBridgeContract.METHOD_SEARCH, searchParams(), sessionId, MonicaBridgeContract.SCOPE_SEARCH)
        val entry = MonicaBridgeEntry().apply {
            id = "1"
            title = "Mail"
            username = "alice"
            website = "mail.example.com"
            appName = "Mail"
            sourceLabel = "Monica local vault"
        }
        val searchPayload = BridgeResponsePayload.Search(listOf(entry))
        val searchEnvelope = verifier.signSuccess(
            MonicaBridgeContract.METHOD_SEARCH,
            searchRequest,
            searchParams(),
            searchPayload,
            caller,
        )
        assertEquals(MonicaBridgeContract.STATUS_OK, searchEnvelope.status)
        assertEquals(searchRequest.requestId, searchEnvelope.requestId)
        assertEquals(sessionId, searchEnvelope.sessionId)
        assertTrue(signatureValid(searchEnvelope, searchPayload, BridgeResponseEcho.Search("mail", 5)))
        // 篡改响应字段后原签名必须失效
        val tamperedEntry = MonicaBridgeEntry().apply {
            id = "2"
            title = "Bank"
        }
        val tamperedPayload = BridgeResponsePayload.Search(listOf(tamperedEntry))
        assertFalse(signatureValid(searchEnvelope, tamperedPayload, BridgeResponseEcho.Search("mail", 5)))

        val secretParams = BridgeRequestParams.GetEntrySecret(sessionToken, "1")
        val secretRequest = signedRequest(
            MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
            secretParams,
            sessionId,
            MonicaBridgeContract.SCOPE_REVEAL_SECRET,
        )
        val secretPayload = BridgeResponsePayload.Secret("1", "s3cret!")
        val secretEnvelope = verifier.signSuccess(
            MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
            secretRequest,
            secretParams,
            secretPayload,
            caller,
        )
        assertTrue(signatureValid(secretEnvelope, secretPayload, BridgeResponseEcho.Entry("1")))
        assertFalse(signatureValid(secretEnvelope, BridgeResponsePayload.Secret("1", "other"), BridgeResponseEcho.Entry("1")))

        val authParams = BridgeRequestParams.RequestAuthorization
        val authRequest = signedRequest(
            MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
            authParams,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        val authIntent = BridgeAuthIntent().apply {
            action = MonicaBridgeContract.ACTION_AUTHORIZE
            componentPackage = serverIdentity.packageName
            componentClass = MonicaBridgeContract.AUTH_ACTIVITY_CLASS
        }
        val authPayload = BridgeResponsePayload.Auth(
            authToken = authToken,
            authIntent = authIntent,
            expiresAt = now + MonicaBridgeContract.AUTH_TOKEN_TTL_MS,
            scopeMask = MonicaBridgeContract.SCOPE_SEARCH,
        )
        val authEnvelope = verifier.signSuccess(
            MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
            authRequest,
            authParams,
            authPayload,
            caller,
        )
        assertTrue(signatureValid(authEnvelope, authPayload, BridgeResponseEcho.Authorization(MonicaBridgeContract.SCOPE_ALL)))
        val tamperedToken = authToken.replaceRange(20, 21, if (authToken[20] == 'A') "B" else "A")
        assertFalse(
            signatureValid(
                authEnvelope,
                authPayload.copy(authToken = tamperedToken),
                BridgeResponseEcho.Authorization(MonicaBridgeContract.SCOPE_ALL),
            )
        )

        val stateParams = BridgeRequestParams.GetAuthorizationState(authToken)
        val stateRequest = signedRequest(
            MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
            stateParams,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        val newSessionId = "c".repeat(32)
        val newSessionToken = "mib1.session." + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(32) { (it + 7).toByte() })
        val sessionPayload = BridgeResponsePayload.Session(
            sessionId = newSessionId,
            sessionToken = newSessionToken,
            expiresAt = now + MonicaBridgeContract.SESSION_TTL_MS,
            scopeMask = MonicaBridgeContract.SCOPE_ALL,
        )
        val sessionEnvelope = verifier.signSuccess(
            MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
            stateRequest,
            stateParams,
            sessionPayload,
            caller,
        )
        assertTrue(signatureValid(sessionEnvelope, sessionPayload, BridgeResponseEcho.None))
        val tamperedSessionToken = newSessionToken.replaceRange(20, 21, if (newSessionToken[20] == 'A') "B" else "A")
        assertFalse(
            signatureValid(
                sessionEnvelope,
                sessionPayload.copy(sessionToken = tamperedSessionToken),
                BridgeResponseEcho.None,
            )
        )
    }

    @Test
    fun signsParseableAndUnparseableErrorEnvelopes() {
        val request = signedRequest(MonicaBridgeContract.METHOD_SEARCH, searchParams(), sessionId, MonicaBridgeContract.SCOPE_SEARCH)
        val parseable = verifier.signError(
            MonicaBridgeContract.STATUS_EXPIRED,
            MonicaBridgeContract.METHOD_SEARCH,
            request,
            searchParams(),
            caller,
        )
        assertEquals(MonicaBridgeContract.STATUS_EXPIRED, parseable.status)
        assertEquals(request.requestId, parseable.requestId)
        assertEquals(sessionId, parseable.sessionId)
        assertEquals(MonicaBridgeContract.SCOPE_SEARCH, parseable.scopeMask)
        assertTrue(
            signatureValid(
                parseable,
                BridgeResponsePayload.Error(MonicaBridgeContract.STATUS_EXPIRED),
                BridgeResponseEcho.Search("mail", 5),
            )
        )

        val unparseable = verifier.signError(
            MonicaBridgeContract.STATUS_DENIED,
            MonicaBridgeContract.METHOD_SEARCH,
            null,
            null,
            caller,
        )
        assertEquals(MonicaBridgeContract.STATUS_DENIED, unparseable.status)
        assertEquals("", unparseable.requestId)
        assertEquals("", unparseable.sessionId)
        assertEquals(0, unparseable.scopeMask)
        assertEquals(0, unparseable.clientNonce.size)
        assertTrue(
            signatureValid(
                unparseable,
                BridgeResponsePayload.Error(MonicaBridgeContract.STATUS_DENIED),
                BridgeResponseEcho.None,
            )
        )
    }

    @Test
    fun methodInSignedRequestMustMatchActualAidlMethod() {
        val authParams = BridgeRequestParams.RequestAuthorization
        val authRequest = signedRequest(
            MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
            authParams,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        val check = verifier.verify(
            request = authRequest,
            actualMethod = MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
            params = BridgeRequestParams.GetAuthorizationState(authToken),
            caller = caller,
            clientPublicKeyDer = clientKeys.publicKeyDer,
            expectedSessionId = handshakeId,
        )
        assertTrue(check is BridgeRequestCheck.Invalid)
        assertTrue((check as BridgeRequestCheck.Invalid).status != MonicaBridgeContract.STATUS_OK)
        assertTrue(verifySearch(null) is BridgeRequestCheck.Invalid)
    }
}
