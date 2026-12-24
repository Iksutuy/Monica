package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** 覆盖运行时身份密钥：加载/生成、公钥指纹、签名验签、Keystore 不可用与密钥丢失重建。 */
class BridgeIdentityManagerTest {
    private class FakeIdentityKeyStore(
        private var keys: BridgeTestKeyPair,
        var failLoad: Boolean = false,
    ) : BridgeIdentityKeyStore {
        var discarded = 0
        var replacement: BridgeTestKeyPair? = null

        override fun loadOrCreate(): BridgeIdentityKeyHandle {
            if (failLoad) {
                failLoad = false
                throw IllegalStateException("keystore entry lost")
            }
            val current = keys
            return object : BridgeIdentityKeyHandle {
                override val publicKeyDer: ByteArray = current.publicKeyDer.copyOf()
                override fun sign(data: ByteArray): ByteArray = current.sign(data)
            }
        }

        override fun discardBrokenKey() {
            discarded++
            replacement?.let { keys = it }
        }
    }

    @Test
    fun identityExposesP256PublicKeyAndSha256Fingerprint() {
        val keys = testKeyPair()
        val manager = BridgeIdentityManager(FakeIdentityKeyStore(keys))
        val identity = manager.identity()
        assertArrayEquals(keys.publicKeyDer, identity.publicKeyDer)
        assertArrayEquals(BridgeCryptoUtils.sha256(keys.publicKeyDer), identity.fingerprintSha256)
        assertEquals(keys.fingerprintHex, identity.fingerprintHex)
        assertTrue(BridgeIdentityManager.isValidP256PublicKey(identity.publicKeyDer))
        assertTrue(manager.isServerIdentityValid())
    }

    @Test
    fun signsAndVerifiesCanonicalPayloadAndRejectsTampering() {
        val keys = testKeyPair()
        val manager = BridgeIdentityManager(FakeIdentityKeyStore(keys))
        val payload = "canonical-payload".toByteArray()
        val signature = manager.sign(payload)
        assertTrue(signature != null && signature.isNotEmpty())
        assertTrue(BridgeIdentityManager.verifySignature(payload, signature, manager.identity().publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature("tampered".toByteArray(), signature, keys.publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature(payload, signature, testKeyPair().publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature(payload, ByteArray(0), keys.publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature(payload, ByteArray(MonicaBridgeContract.MAX_SIGNATURE_BYTES + 1), keys.publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature(payload, signature, ByteArray(0)))
        assertFalse(BridgeIdentityManager.verifySignature(payload, null, keys.publicKeyDer))
    }

    @Test
    fun unavailableKeystoreFailsClosed() {
        val store = FakeIdentityKeyStore(testKeyPair(), failLoad = true)
        // 第一次加载失败后 discard + 重试仍失败：让重试也失败
        store.failLoad = true
        val manager = BridgeIdentityManager(object : BridgeIdentityKeyStore {
            override fun loadOrCreate(): BridgeIdentityKeyHandle = throw IllegalStateException("keystore unavailable")
        })
        try {
            manager.identity()
            fail("Keystore 不可用时 identity() 必须失败")
        } catch (_: BridgeIdentityUnavailableException) {
        }
        assertEquals(null, manager.sign("data".toByteArray()))
        assertFalse(manager.isServerIdentityValid())
        assertEquals(0, store.discarded)
    }

    @Test
    fun lostKeyIsRecreatedAndFingerprintChanges() {
        val first = testKeyPair()
        val second = testKeyPair()
        val store = FakeIdentityKeyStore(first)
        store.replacement = second
        val manager = BridgeIdentityManager(store)
        val firstIdentity = manager.identity()
        assertEquals(first.fingerprintHex, firstIdentity.fingerprintHex)

        // 模拟进程内密钥丢失：下一次加载失败，管理器丢弃 alias 并重建
        manager.reset()
        store.failLoad = true
        val rebuilt = manager.identity()
        assertEquals(1, store.discarded)
        assertEquals(second.fingerprintHex, rebuilt.fingerprintHex)
        assertNotEquals(firstIdentity.fingerprintHex, rebuilt.fingerprintHex)
        // 用新身份签名的数据必须由新公钥验证，旧公钥无法验证
        val payload = "bridge-response".toByteArray()
        val signature = manager.sign(payload)
        assertTrue(BridgeIdentityManager.verifySignature(payload, signature, rebuilt.publicKeyDer))
        assertFalse(BridgeIdentityManager.verifySignature(payload, signature, first.publicKeyDer))
    }

    @Test
    fun rejectsInvalidPublicKeyShapes() {
        assertFalse(BridgeIdentityManager.isValidP256PublicKey(ByteArray(0)))
        assertFalse(BridgeIdentityManager.isValidP256PublicKey(ByteArray(16) { 1 }))
        assertFalse(BridgeIdentityManager.isValidP256PublicKey(ByteArray(MonicaBridgeContract.MAX_PUBLIC_KEY_BYTES + 1) { 1 }))
        // P-384 公钥不符合 P-256 约束
        val p384 = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp384r1"))
        }.generateKeyPair().public.encoded
        assertFalse(BridgeIdentityManager.isValidP256PublicKey(p384))
    }
}
