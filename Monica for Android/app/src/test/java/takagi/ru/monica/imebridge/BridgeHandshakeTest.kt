package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCanonicalizer
import dev.monicabridge.api.BridgeResponseEcho
import dev.monicabridge.api.BridgeResponsePayload
import dev.monicabridge.api.ClientHandshake
import dev.monicabridge.api.HandshakeRequest
import dev.monicabridge.api.HandshakeResponse
import dev.monicabridge.api.MonicaBridgeContract
import dev.monicabridge.api.SignedEnvelope
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖双向握手：服务端签名、客户端签名、一次性/过期/重放、provisional 配对与公钥变化。 */
class BridgeHandshakeTest {
    private var now = 30_000_000L
    private val serverKeys = testKeyPair()
    private val identityManager = signingIdentityManager(serverKeys)
    private val serverIdentity = testServerIdentity()
    private val caller = testCaller()
    private val clientKeys = testKeyPair()
    private val pairingFile: File = Files.createTempFile("bridge-handshake", ".properties").toFile().apply {
        deleteOnExit()
    }
    private val pairingStore = BridgePairingStore(BridgePairingFileStorage(pairingFile), serverKeys.fingerprintHex)
    private val manager = BridgeHandshakeManager(
        identityManager = identityManager,
        serverIdentity = serverIdentity,
        pairingStore = pairingStore,
        nowMs = { now },
    )

    private fun newRequest(
        protocolVersion: Int = MonicaBridgeContract.PROTOCOL_VERSION,
        nonceFill: Byte = 0x31,
        issuedAt: Long = now,
        clientPublicKey: ByteArray = clientKeys.publicKeyDer,
    ): HandshakeRequest = HandshakeRequest().apply {
        this.protocolVersion = protocolVersion
        this.clientNonce = ByteArray(MonicaBridgeContract.NONCE_BYTES) { nonceFill }
        this.clientIdentityPublicKey = clientPublicKey
        this.issuedAt = issuedAt
        this.clientId = "fcitx-test-install"
    }

    private fun confirmation(
        request: HandshakeRequest,
        response: HandshakeResponse,
        clientKeys: BridgeTestKeyPair = this.clientKeys,
        issuedAt: Long = now,
    ): ClientHandshake {
        val confirmation = ClientHandshake().apply {
            this.handshakeId = response.handshakeId
            this.clientSignature = ByteArray(0)
            this.issuedAt = issuedAt
        }
        val canonical = BridgeCanonicalizer.canonicalHandshakeClient(
            request,
            response,
            confirmation,
            caller,
            serverIdentity,
        )
        confirmation.clientSignature = clientKeys.sign(canonical)
        return confirmation
    }

    private fun verifyServerHandshakeSignature(request: HandshakeRequest, response: HandshakeResponse): Boolean {
        val canonical = BridgeCanonicalizer.canonicalHandshakeServer(request, response, caller, serverIdentity)
        return BridgeIdentityManager.verifySignature(canonical, response.serverSignature, response.serverIdentityPublicKey)
    }

    private fun verifyConfirmEnvelope(
        envelope: SignedEnvelope?,
        status: Int,
        request: HandshakeRequest?,
        response: HandshakeResponse?,
    ): Boolean {
        if (envelope == null) return false
        if (envelope.status != status) return false
        val echo = if (request != null && response != null) {
            // 错误/成功 envelope 的上下文来自握手；canonical 需要 requestId=sessionId=handshakeId
            val context = BridgeResponseContext(
                response.handshakeId,
                response.handshakeId,
                0,
                request.clientNonce,
            )
            canonicalForConfirm(envelope, context, status)
        } else {
            BridgeCanonicalizer.canonicalResponse(
                envelope,
                BridgeResponsePayload.Error(status),
                BridgeResponseEcho.None,
                caller,
                serverIdentity,
            )
        }
        return BridgeIdentityManager.verifySignature(echo, envelope.serverSignature, serverKeys.publicKeyDer)
    }

    private fun canonicalForConfirm(
        envelope: SignedEnvelope,
        context: BridgeResponseContext,
        status: Int,
    ): ByteArray {
        val payload = if (status == MonicaBridgeContract.STATUS_OK) {
            BridgeResponsePayload.Confirm
        } else {
            BridgeResponsePayload.Error(status)
        }
        // 校验回显与上下文一致后交给 canonicalizer
        assertEquals(context.requestId, envelope.requestId)
        assertEquals(context.sessionId, envelope.sessionId)
        assertEquals(0, envelope.scopeMask)
        return BridgeCanonicalizer.canonicalResponse(envelope, payload, BridgeResponseEcho.None, caller, serverIdentity)
    }

    @Test
    fun beginHandshakeSignsServerTranscriptAndExposesNonceAndTtl() {
        val request = newRequest()
        val result = manager.beginHandshake(caller, request)
        assertEquals(MonicaBridgeContract.STATUS_OK, result.status)
        val response = result.response
        assertNotNull(response)
        response!!
        assertTrue(response.handshakeId.matches(Regex("[0-9a-f]{32}")))
        assertEquals(MonicaBridgeContract.NONCE_BYTES, response.serverNonce.size)
        assertTrue(response.serverSignature.isNotEmpty())
        assertEquals(now, response.issuedAt)
        assertEquals(now + MonicaBridgeContract.HANDSHAKE_TTL_MS, response.expiresAt)
        assertArrayEquals(serverKeys.publicKeyDer, response.serverIdentityPublicKey)
        assertTrue(verifyServerHandshakeSignature(request, response))
        assertEquals(1, manager.pendingCount())
    }

    @Test
    fun beginHandshakeRejectsUnsupportedVersionBadKeyExpiredAndRateOverflow() {
        assertEquals(
            MonicaBridgeContract.STATUS_UNSUPPORTED_VERSION,
            manager.beginHandshake(caller, newRequest(protocolVersion = 2)).status,
        )
        assertNull(manager.beginHandshake(caller, newRequest(protocolVersion = 2)).response)
        assertEquals(
            MonicaBridgeContract.STATUS_DENIED,
            manager.beginHandshake(caller, newRequest(clientPublicKey = ByteArray(8))).status,
        )
        assertEquals(
            MonicaBridgeContract.STATUS_EXPIRED,
            manager.beginHandshake(
                caller,
                newRequest(issuedAt = now - MonicaBridgeContract.CLOCK_SKEW_TOLERANCE_MS - 1),
            ).status,
        )
        assertTrue(verifyServerHandshakeSignature(
            newRequest(),
            manager.beginHandshake(caller, newRequest()).response!!,
        ))

        val small = BridgeHandshakeManager(
            identityManager = identityManager,
            serverIdentity = serverIdentity,
            pairingStore = pairingStore,
            nowMs = { now },
            maxPending = 2,
        )
        assertEquals(MonicaBridgeContract.STATUS_OK, small.beginHandshake(caller, newRequest(nonceFill = 1)).status)
        assertEquals(MonicaBridgeContract.STATUS_OK, small.beginHandshake(caller, newRequest(nonceFill = 2)).status)
        assertEquals(MonicaBridgeContract.STATUS_RATE_LIMITED, small.beginHandshake(caller, newRequest(nonceFill = 3)).status)
    }

    @Test
    fun confirmHandshakeVerifiesClientProofAndRegistersProvisionalPairing() {
        val request = newRequest()
        val response = manager.beginHandshake(caller, request).response!!
        val confirmation = confirmation(request, response)
        val result = manager.confirmHandshake(caller, confirmation)
        val envelope = result.envelope
        assertNotNull(envelope)
        assertEquals(MonicaBridgeContract.STATUS_OK, envelope!!.status)
        assertEquals(MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE, envelope.method)
        assertEquals(response.handshakeId, envelope.requestId)
        assertEquals(response.handshakeId, envelope.sessionId)
        assertEquals(0, envelope.scopeMask)
        assertArrayEquals(request.clientNonce, envelope.clientNonce)
        assertTrue(verifyConfirmEnvelope(envelope, MonicaBridgeContract.STATUS_OK, request, response))
        // 首次配对只登记 provisional，不自动信任
        assertEquals(BridgePairingState.PENDING_PAIRING, pairingStore.state(caller, clientKeys.publicKeyDer))
        assertNotNull(manager.confirmedForAuthorization(caller, response.handshakeId))
        assertEquals(1, manager.confirmedCount())
        assertEquals(0, manager.pendingCount())
    }

    @Test
    fun confirmHandshakeIsOneTimeAndRejectsReplayAndInvalidSignature() {
        val request = newRequest()
        val response = manager.beginHandshake(caller, request).response!!
        val confirmation = confirmation(request, response)
        assertEquals(MonicaBridgeContract.STATUS_OK, manager.confirmHandshake(caller, confirmation).envelope?.status)

        val replay = manager.confirmHandshake(caller, confirmation).envelope
        assertEquals(MonicaBridgeContract.STATUS_REPLAY, replay?.status)
        assertTrue(verifyConfirmEnvelope(replay, MonicaBridgeContract.STATUS_REPLAY, request, response))

        val secondRequest = newRequest(nonceFill = 0x32)
        val secondResponse = manager.beginHandshake(caller, secondRequest).response!!
        val bad = confirmation(secondRequest, secondResponse).apply {
            clientSignature = testKeyPair().sign(ByteArray(32) { 1 })
        }
        val invalid = manager.confirmHandshake(caller, bad).envelope
        assertEquals(MonicaBridgeContract.STATUS_INVALID_SIGNATURE, invalid?.status)
        assertTrue(verifyConfirmEnvelope(invalid, MonicaBridgeContract.STATUS_INVALID_SIGNATURE, secondRequest, secondResponse))
        assertEquals(BridgePairingState.PENDING_PAIRING, pairingStore.state(caller, clientKeys.publicKeyDer))
    }

    @Test
    fun confirmHandshakeRejectsWrongCallerExpiredAndUnknownHandshake() {
        val request = newRequest()
        val response = manager.beginHandshake(caller, request).response!!
        val confirmation = confirmation(request, response)
        val otherCaller = testCaller(certFill = 0x55)
        assertEquals(
            MonicaBridgeContract.STATUS_DENIED,
            manager.confirmHandshake(otherCaller, confirmation).envelope?.status,
        )

        now += MonicaBridgeContract.HANDSHAKE_TTL_MS + 1
        val expired = manager.confirmHandshake(caller, confirmation).envelope
        assertEquals(MonicaBridgeContract.STATUS_EXPIRED, expired?.status)
        assertTrue(verifyConfirmEnvelope(expired, MonicaBridgeContract.STATUS_EXPIRED, request, response))

        val unknown = ClientHandshake().apply {
            handshakeId = "f".repeat(32)
            clientSignature = ByteArray(0)
            issuedAt = now
        }
        val unknownResult = manager.confirmHandshake(caller, unknown).envelope
        assertNotNull(unknownResult)
        assertTrue(unknownResult!!.status != MonicaBridgeContract.STATUS_OK)
        assertTrue(unknownResult.requestId.isNullOrEmpty())
        assertTrue(unknownResult.serverSignature.isNotEmpty())
        assertTrue(verifyConfirmEnvelope(unknownResult, unknownResult.status, null, null))
    }

    @Test
    fun publicKeyChangeRequiresUserRePairingWhileOldPairingStaysValid() {
        val firstRequest = newRequest()
        val firstResponse = manager.beginHandshake(caller, firstRequest).response!!
        manager.confirmHandshake(caller, confirmation(firstRequest, firstResponse, clientKeys))
        pairingStore.confirmPairing(caller, clientKeys.publicKeyDer)
        assertEquals(BridgePairingState.PAIRED, pairingStore.state(caller, clientKeys.publicKeyDer))

        val secondKeys = testKeyPair()
        val secondRequest = newRequest(nonceFill = 0x33, clientPublicKey = secondKeys.publicKeyDer)
        val secondResponse = manager.beginHandshake(caller, secondRequest).response!!
        val secondConfirm = confirmation(secondRequest, secondResponse, secondKeys)
        assertEquals(
            MonicaBridgeContract.STATUS_OK,
            manager.confirmHandshake(caller, secondConfirm).envelope?.status,
        )
        // 新公钥只能进入待配对，敏感方法仍拒绝；旧公钥配对记录未被静默替换
        assertEquals(BridgePairingState.PENDING_PAIRING, pairingStore.state(caller, secondKeys.publicKeyDer))
        assertEquals(BridgePairingState.PAIRED, pairingStore.state(caller, clientKeys.publicKeyDer))
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_SEARCH,
                BridgePairingState.PENDING_PAIRING,
            ),
        )
    }

    @Test
    fun confirmedHandshakeCanBeInvalidatedAndExpires() {
        val request = newRequest()
        val response = manager.beginHandshake(caller, request).response!!
        manager.confirmHandshake(caller, confirmation(request, response))
        assertNotNull(manager.confirmedForAuthorization(caller, response.handshakeId))
        manager.invalidate(response.handshakeId)
        assertNull(manager.confirmedForAuthorization(caller, response.handshakeId))
        assertEquals(0, manager.confirmedCount())

        val secondRequest = newRequest(nonceFill = 0x34)
        val secondResponse = manager.beginHandshake(caller, secondRequest).response!!
        manager.confirmHandshake(caller, confirmation(secondRequest, secondResponse))
        now += MonicaBridgeContract.HANDSHAKE_TTL_MS + 1
        assertNull(manager.confirmedForAuthorization(caller, secondResponse.handshakeId))
        // 过期握手无法继续授权
        assertFalse(manager.pendingCount() > 0)
    }
    @Test
    fun clientNonceIsOneTimePerCaller() {
        val first = manager.beginHandshake(caller, newRequest(nonceFill = 0x41))
        assertEquals(MonicaBridgeContract.STATUS_OK, first.status)
        val replay = manager.beginHandshake(caller, newRequest(nonceFill = 0x41))
        assertEquals(MonicaBridgeContract.STATUS_REPLAY, replay.status)
        assertNull(replay.response)
        // 其它调用方/新的 nonce 仍可握手
        assertEquals(
            MonicaBridgeContract.STATUS_OK,
            manager.beginHandshake(caller, newRequest(nonceFill = 0x42)).status,
        )
    }

    @Test
    fun beginHandshakeIsRateLimitedPerCaller() {
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) { index ->
            assertEquals(
                MonicaBridgeContract.STATUS_OK,
                manager.beginHandshake(caller, newRequest(nonceFill = (index + 1).toByte())).status,
            )
        }
        assertEquals(
            MonicaBridgeContract.STATUS_RATE_LIMITED,
            manager.beginHandshake(caller, newRequest(nonceFill = 0x7F)).status,
        )
    }

    @Test
    fun confirmedHandshakesAreBoundedAndEvictOldest() {
        val bounded = BridgeHandshakeManager(
            identityManager = identityManager,
            serverIdentity = serverIdentity,
            pairingStore = pairingStore,
            nowMs = { now },
            maxConfirmed = 1,
        )
        val firstRequest = newRequest(nonceFill = 0x51)
        val firstResponse = bounded.beginHandshake(caller, firstRequest).response!!
        assertEquals(
            MonicaBridgeContract.STATUS_OK,
            bounded.confirmHandshake(caller, confirmation(firstRequest, firstResponse)).envelope?.status,
        )
        val secondRequest = newRequest(nonceFill = 0x52)
        val secondResponse = bounded.beginHandshake(caller, secondRequest).response!!
        assertEquals(
            MonicaBridgeContract.STATUS_OK,
            bounded.confirmHandshake(caller, confirmation(secondRequest, secondResponse)).envelope?.status,
        )
        assertEquals(1, bounded.confirmedCount())
        assertNull(bounded.confirmedForAuthorization(caller, firstResponse.handshakeId))
        assertNotNull(bounded.confirmedForAuthorization(caller, secondResponse.handshakeId))
    }

    @Test
    fun confirmSigningFailureDoesNotConfirmPendingOrRegisterPairing() {
        var signCalls = 0
        val failingIdentity = BridgeIdentityManager(object : BridgeIdentityKeyStore {
            override fun loadOrCreate(): BridgeIdentityKeyHandle = object : BridgeIdentityKeyHandle {
                override val publicKeyDer: ByteArray = serverKeys.publicKeyDer.copyOf()
                override fun sign(data: ByteArray): ByteArray {
                    signCalls++
                    if (signCalls >= 2) throw IllegalStateException("signing unavailable")
                    return serverKeys.sign(data)
                }
            }
        })
        val failingManager = BridgeHandshakeManager(
            identityManager = failingIdentity,
            serverIdentity = serverIdentity,
            pairingStore = pairingStore,
            nowMs = { now },
        )
        val request = newRequest(nonceFill = 0x61)
        val response = failingManager.beginHandshake(caller, request).response!!
        val confirm = failingManager.confirmHandshake(caller, confirmation(request, response))
        assertTrue(confirm.envelope?.status != MonicaBridgeContract.STATUS_OK)
        assertEquals(0, failingManager.confirmedCount())
        assertEquals(BridgePairingState.UNPAIRED, pairingStore.state(caller, clientKeys.publicKeyDer))
    }

    @Test
    fun confirmHandshakeRateLimitsUnknownHandshakeSignatureSpamAndSignsRateLimited() {
        var signCalls = 0
        val countingIdentity = BridgeIdentityManager(object : BridgeIdentityKeyStore {
            override fun loadOrCreate(): BridgeIdentityKeyHandle = object : BridgeIdentityKeyHandle {
                override val publicKeyDer: ByteArray = serverKeys.publicKeyDer.copyOf()
                override fun sign(data: ByteArray): ByteArray {
                    signCalls++
                    return serverKeys.sign(data)
                }
            }
        })
        val countingManager = BridgeHandshakeManager(
            identityManager = countingIdentity,
            serverIdentity = serverIdentity,
            pairingStore = pairingStore,
            nowMs = { now },
        )
        val bogus = ClientHandshake().apply {
            this.handshakeId = "f".repeat(32)
            this.clientSignature = ByteArray(0)
            this.issuedAt = now
        }
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
            val result = countingManager.confirmHandshake(caller, bogus)
            assertTrue(result.envelope?.status != MonicaBridgeContract.STATUS_OK)
            assertTrue(result.envelope?.status != MonicaBridgeContract.STATUS_RATE_LIMITED)
        }
        val signedBudget = signCalls
        assertTrue(signedBudget > 0)
        val limited = countingManager.confirmHandshake(caller, bogus)
        assertEquals(MonicaBridgeContract.STATUS_RATE_LIMITED, limited.envelope?.status)
        // ConfirmResult 冻结协议要求 confirm 错误（含限速）必须带签名；限速后每次拒绝仍有
        // 1 次签名成本（残余风险，见 docs），但不再产生状态变更/确认。
        assertEquals("限速拒绝应仍签名一次", signedBudget + 1, signCalls)
        assertTrue(
            "限速拒绝信封必须带服务器签名",
            limited.envelope?.serverSignature?.isNotEmpty() == true,
        )
    }

}
