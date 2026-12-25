package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCanonicalizer
import dev.monicabridge.api.ClientHandshake
import dev.monicabridge.api.HandshakeRequest
import dev.monicabridge.api.MonicaBridgeContract
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * I-6 受控 runtime 行为测试（无真机）：覆盖 token 过期/已消费、错误调用方、未配对拒绝、
 * token 启动限速，以及成功授权 finish→onStop/onDestroy 后 runtime vault 仍可搜索/取 secret。
 * 真机 Service 仪器测试未运行，见 docs 未验证项。
 */
class BridgeControlledRuntimeTest {
    private var now = 50_000_000L
    private val serverKeys = testKeyPair()
    private val clientKeys = testKeyPair()
    private val caller = testCaller()
    private val otherCaller = testCaller(uid = 10087, packageName = "org.example.other", certFill = 0x33)
    private val serverIdentity = testServerIdentity()
    private val identityManager = signingIdentityManager(serverKeys)
    private val mdk = testMdk()
    private val pairingFile: File = Files.createTempFile("bridge-runtime-pairing", ".properties").toFile().apply {
        deleteOnExit()
    }
    private val pairingStore = BridgePairingStore(
        BridgePairingFileStorage(pairingFile),
        serverKeys.fingerprintHex,
    )
    private val sessionStore = BridgeSessionStore(nowMs = { now })
    private val vaultSession = BridgeVaultSession(
        BridgeVaultKeyProvider(FakeBridgeVaultKeySource(mdk)),
        BridgeCredentialRepository(
            FakeBridgeLocalEntrySource(
                listOf(BridgeLocalMetadataRow(1, "Mail", mdkEncrypt(mdk, "alice"), "mail.example.com", "", "")),
                mapOf(1L to BridgeLocalSecretRow(1, mdkEncrypt(mdk, "s3cret!"))),
            ),
            "Local",
        ),
        nowMs = { now },
    )
    private val handshakeManager = BridgeHandshakeManager(
        identityManager = identityManager,
        serverIdentity = serverIdentity,
        pairingStore = pairingStore,
        nowMs = { now },
    )

    private fun beginAndConfirm(pair: Boolean = true): Pair<String, ByteArray> {
        val request = HandshakeRequest().apply {
            protocolVersion = MonicaBridgeContract.PROTOCOL_VERSION
            clientNonce = ByteArray(MonicaBridgeContract.NONCE_BYTES) { 0x41 }
            clientIdentityPublicKey = clientKeys.publicKeyDer
            this.issuedAt = now
            this.clientId = "fcitx-test-install"
        }
        val response = handshakeManager.beginHandshake(caller, request).response
        assertNotNull(response)
        val confirmation = ClientHandshake().apply {
            handshakeId = response!!.handshakeId
            clientSignature = ByteArray(0)
            issuedAt = now
        }
        val canonical = BridgeCanonicalizer.canonicalHandshakeClient(
            request,
            response,
            confirmation,
            caller,
            serverIdentity,
        )
        confirmation.clientSignature = clientKeys.sign(canonical)
        val confirmed = handshakeManager.confirmHandshake(caller, confirmation)
        assertEquals(MonicaBridgeContract.STATUS_OK, confirmed.envelope?.status)
        if (pair) {
            pairingStore.confirmPairing(caller, clientKeys.publicKeyDer)
        }
        return response.handshakeId to clientKeys.publicKeyDer
    }

    @Test
    fun expiredAndConsumedLaunchTokensAreRejected() {
        val (handshakeId, publicKey) = beginAndConfirm()
        val issued = sessionStore.issueAuthToken(handshakeId, caller, publicKey, MonicaBridgeContract.SCOPE_ALL)
        assertNotNull(issued)
        val certHex = BridgeCryptoUtils.hex(caller.certificateSha256)
        assertTrue(
            sessionStore.validateForLaunch(issued!!.authToken, caller.packageName, certHex) is BridgeAuthTokenLookup.Valid,
        )

        // 过期：validateForLaunch 和 exchange 都拒绝
        now += MonicaBridgeContract.AUTH_TOKEN_TTL_MS + 1
        val expiredLookup = sessionStore.validateForLaunch(issued.authToken, caller.packageName, certHex)
        assertEquals(BridgeSessionFailure.EXPIRED, (expiredLookup as BridgeAuthTokenLookup.Invalid).reason)
        // validateForLaunch 已移除过期记录，随后 exchange 返回 AUTH_REQUIRED（仍拒绝）
        val expiredExchange = sessionStore.exchange(
            issued.authToken,
            caller,
            publicKey,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        assertEquals(BridgeSessionFailure.AUTH_REQUIRED, (expiredExchange as BridgeExchangeOutcome.Failure).reason)

        // 已消费：重新签发并完成 exchange 后再次 validate/exchange 被拒绝
        val second = sessionStore.issueAuthToken(handshakeId, caller, publicKey, MonicaBridgeContract.SCOPE_ALL)!!
        assertEquals(null, sessionStore.markAuthorized(second.authToken, caller, publicKey, handshakeId, MonicaBridgeContract.SCOPE_ALL))
        assertTrue(
            sessionStore.exchange(second.authToken, caller, publicKey, handshakeId, MonicaBridgeContract.SCOPE_ALL)
                is BridgeExchangeOutcome.Success,
        )
        val consumedLookup = sessionStore.validateForLaunch(second.authToken, caller.packageName, certHex)
        assertEquals(BridgeSessionFailure.AUTH_REQUIRED, (consumedLookup as BridgeAuthTokenLookup.Invalid).reason)
        val consumedExchange = sessionStore.exchange(
            second.authToken,
            caller,
            publicKey,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        assertEquals(BridgeSessionFailure.AUTH_REQUIRED, (consumedExchange as BridgeExchangeOutcome.Failure).reason)
    }

    @Test
    fun wrongCallerAndUnpairedClientAreRejectedBeforeVaultAccess() {
        val (handshakeId, publicKey) = beginAndConfirm(pair = false)
        // 未配对：授权可 provisional，但搜索/取密码/兑换必须 PAIRING_REQUIRED
        assertEquals(
            BridgePairingState.PENDING_PAIRING,
            pairingStore.state(caller, publicKey),
        )
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(MonicaBridgeContract.METHOD_SEARCH, BridgePairingState.UNPAIRED),
        )
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(MonicaBridgeContract.METHOD_GET_ENTRY_SECRET, BridgePairingState.PENDING_PAIRING),
        )
        assertEquals(
            null,
            BridgeAuthPolicy.requiredPairingStatus(MonicaBridgeContract.METHOD_SEARCH, BridgePairingState.PAIRED),
        )

        val issued = sessionStore.issueAuthToken(handshakeId, caller, publicKey, MonicaBridgeContract.SCOPE_ALL)!!
        val certHex = BridgeCryptoUtils.hex(caller.certificateSha256)
        val wrongPackage = sessionStore.validateForLaunch(issued.authToken, otherCaller.packageName, certHex)
        assertEquals(BridgeSessionFailure.INVALID_BINDING, (wrongPackage as BridgeAuthTokenLookup.Invalid).reason)
        val wrongCert = sessionStore.validateForLaunch(
            issued.authToken,
            caller.packageName,
            BridgeCryptoUtils.hex(otherCaller.certificateSha256),
        )
        assertEquals(BridgeSessionFailure.INVALID_BINDING, (wrongCert as BridgeAuthTokenLookup.Invalid).reason)
        val wrongCallerAuth = sessionStore.markAuthorized(
            issued.authToken,
            otherCaller,
            publicKey,
            handshakeId,
            MonicaBridgeContract.SCOPE_ALL,
        )
        assertEquals(BridgeSessionFailure.INVALID_BINDING, wrongCallerAuth)
        assertEquals(BridgePairingState.UNPAIRED, pairingStore.state(otherCaller, publicKey))

        // 未解锁 vault 不可搜索/取密码；解锁后可读
        assertTrue(vaultSession.search("mail", 10).isEmpty())
        assertEquals(BridgeVaultUnlockResult.SUCCESS, vaultSession.unlockWithPassword("correct-master-password"))
        assertEquals(listOf("1"), vaultSession.search("mail", 10).map { it.entryId })
    }

    @Test
    fun successfulFinishBackgroundKeepsControlledRuntimeSearchableAndSecretReadable() {
        val (handshakeId, publicKey) = beginAndConfirm(pair = true)
        val issued = sessionStore.issueAuthToken(handshakeId, caller, publicKey, MonicaBridgeContract.SCOPE_ALL)!!
        assertEquals(
            BridgePairingState.PAIRED,
            pairingStore.state(caller, publicKey),
        )
        assertEquals(null, sessionStore.markAuthorized(issued.authToken, caller, publicKey, handshakeId, MonicaBridgeContract.SCOPE_ALL))
        assertTrue(
            sessionStore.exchange(issued.authToken, caller, publicKey, handshakeId, MonicaBridgeContract.SCOPE_ALL)
                is BridgeExchangeOutcome.Success,
        )
        assertEquals(BridgeVaultUnlockResult.SUCCESS, vaultSession.unlockWithPassword("correct-master-password"))

        // 模拟 AuthActivity 成功发布 RESULT_OK 后 finish → onStop/onDestroy
        val lease = BridgeAuthLease()
        lease.onApprovalPublished(true)
        lease.lockVaultOnBackgroundIfNeeded(vaultSession) // onStop
        lease.lockVaultOnBackgroundIfNeeded(vaultSession) // onDestroy
        assertTrue("成功授权 finish 后 vault 必须仍解锁", vaultSession.isUnlocked())

        // service 等价的搜索/取密码路径使用同一 vaultSession
        assertEquals(listOf("1"), vaultSession.search("mail", 10).map { it.entryId })
        assertEquals(BridgeSecretLookup.Success("s3cret!"), vaultSession.getSecret("1"))

        // closeAuthorization / 屏幕关闭 / 撤销路径显式 lock 后不可用
        vaultSession.lock()
        assertFalse(vaultSession.isUnlocked())
        assertTrue(vaultSession.search("mail", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, vaultSession.getSecret("1"))
    }

    @Test
    fun authLaunchTokenAttemptsAreRateLimitedPerPackage() {
        val key = "auth-launch|${caller.packageName}"
        val limiter = BridgeRateLimiter(nowMs = { now })
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
            assertTrue(limiter.tryAcquire(key, null, BridgeRateLimitKind.SENSITIVE))
        }
        assertFalse(limiter.tryAcquire(key, null, BridgeRateLimitKind.SENSITIVE))
        assertTrue(limiter.tryAcquire("auth-launch|${otherCaller.packageName}", null, BridgeRateLimitKind.SENSITIVE))
    }
}
