package takagi.ru.monica.imebridge

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.monicabridge.api.MonicaBridgeContract
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Android Keystore 支持的 bridge 服务端运行时身份密钥句柄（私钥不可导出）。
 *
 * @param privateKey Keystore 持有的 ECDSA 私钥引用。
 * @param publicKeyDer 证书公钥的 X.509 SPKI DER。
 */
private class AndroidBridgeIdentityKeyHandle(
    private val privateKey: PrivateKey,
    publicKeyDer: ByteArray,
) : BridgeIdentityKeyHandle {
    override val publicKeyDer: ByteArray = publicKeyDer.copyOf()

    /** 使用 `SHA256withECDSA` 生成 DER 签名；私钥不可用时抛出异常（调用方 fail-closed）。 */
    override fun sign(data: ByteArray): ByteArray {
        val signer = Signature.getInstance(MonicaBridgeContract.SIGNATURE_ALGORITHM)
        signer.initSign(privateKey)
        signer.update(data)
        return signer.sign()
    }
}

/**
 * Android Keystore ECDSA P-256 服务端身份密钥存储。
 *
 * 安全边界：
 * - alias 固定为 [MonicaBridgeContract.SERVER_IDENTITY_KEY_ALIAS]；密钥 `PURPOSE_SIGN |
 *   PURPOSE_VERIFY`、`SHA256withECDSA`、`secp256r1`、不可导出、非用户认证绑定（签名发生在
 *   bridge 服务已通过独立认证后的受控流程）；
 * - alias 已存在则加载；不存在则生成；损坏/不可恢复时删除 alias 后重建一次（密钥丢失
 *   恢复路径），重建后公钥指纹变化触发客户端重新配对；
 * - Keystore 完全不可用时抛出异常，由 [BridgeIdentityManager] fail-closed。
 *
 * 线程安全：Keystore 操作在内部锁上串行执行（首次加载/生成）。
 */
internal class AndroidBridgeIdentityKeyStore : BridgeIdentityKeyStore {
    private val lock = Any()

    /** 加载/生成 alias 对应的 ECDSA P-256 身份密钥。 */
    override fun loadOrCreate(): BridgeIdentityKeyHandle = synchronized(lock) {
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        val existing = runCatching { keyStore.getEntry(ALIAS, null) }.getOrNull()
        if (existing is KeyStore.PrivateKeyEntry) {
            return handleOf(existing)
        }
        if (keyStore.containsAlias(ALIAS)) {
            runCatching { keyStore.deleteEntry(ALIAS) }
        }
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEY_STORE,
        )
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec(MonicaBridgeContract.ECDSA_CURVE))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .build()
        generator.initialize(spec)
        generator.generateKeyPair()
        val created = keyStore.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("bridge 身份密钥生成后不可读取")
        return handleOf(created)
    }

    /** 删除损坏/不可用的 alias，便于下一次重建。 */
    override fun discardBrokenKey() {
        synchronized(lock) {
            runCatching {
                val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
                if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
            }
        }
    }

    /** 将 Keystore 条目包装为句柄；公钥 DER 非法时抛出。 */
    private fun handleOf(entry: KeyStore.PrivateKeyEntry): BridgeIdentityKeyHandle {
        val publicKeyDer = entry.certificate.publicKey.encoded
        if (publicKeyDer == null || publicKeyDer.isEmpty()) {
            throw IllegalStateException("bridge 身份公钥缺失")
        }
        return AndroidBridgeIdentityKeyHandle(entry.privateKey, publicKeyDer)
    }

    private companion object {
        const val ANDROID_KEY_STORE = "AndroidKeyStore"
        val ALIAS = MonicaBridgeContract.SERVER_IDENTITY_KEY_ALIAS
    }
}
