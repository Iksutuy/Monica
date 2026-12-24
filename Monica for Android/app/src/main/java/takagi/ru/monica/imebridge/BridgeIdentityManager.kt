package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * bridge 运行时身份密钥不可用（Keystore 不可用、密钥丢失且无法重建等）。
 */
class BridgeIdentityUnavailableException(message: String) : Exception(message)

/**
 * 可被签名/验签使用的身份密钥句柄；私钥不可导出。
 */
interface BridgeIdentityKeyHandle {
    /** 公钥 X.509 SubjectPublicKeyInfo DER 的副本。 */
    val publicKeyDer: ByteArray

    /**
     * 对输入字节做 `SHA256withECDSA` 签名，输出 DER 编码签名字节。
     *
     * @throws Exception 私钥不可用/Keystore 拒绝时抛出。
     */
    fun sign(data: ByteArray): ByteArray
}

/**
 * 运行时身份密钥的 get-or-create 抽象；生产实现基于 Android Keystore，测试可注入软件密钥。
 */
interface BridgeIdentityKeyStore {
    /**
     * 加载已有身份密钥；alias 不存在时生成新密钥。
     *
     * @return 可用密钥句柄。
     * @throws Exception Keystore 不可用或无法创建时抛出（调用方 fail-closed）。
     */
    fun loadOrCreate(): BridgeIdentityKeyHandle

    /** 丢弃损坏/不可用 alias（密钥丢失恢复路径）；失败可忽略。 */
    fun discardBrokenKey() {}
}

/**
 * 运行时身份（公钥 DER + SHA-256 指纹）不可变视图。
 */
class BridgeIdentity(val publicKeyDer: ByteArray, val fingerprintSha256: ByteArray) {
    /** 公钥指纹的小写十六进制（用于展示/配对记录）。 */
    val fingerprintHex: String get() = BridgeCryptoUtils.hex(fingerprintSha256)

    /** 公钥 DER 的副本。 */
    fun publicKeyCopy(): ByteArray = publicKeyDer.copyOf()

    /** 指纹的副本。 */
    fun fingerprintCopy(): ByteArray = fingerprintSha256.copyOf()
}

/**
 * 服务端每安装 ECDSA P-256 运行时身份密钥管理器。
 *
 * 安全边界（协议 README）：
 * - 私钥只存在于 Android Keystore（不可导出、尽量硬件支撑），alias 为
 *   [MonicaBridgeContract.SERVER_IDENTITY_KEY_ALIAS]；本类只持有公钥与签名句柄；
 * - 所有握手/响应签名都经 [sign] 使用该身份私钥；客户端公钥验签使用
 *   `SHA256withECDSA`，公钥必须是合法 P-256 SPKI DER；
 * - Keystore 不可用或密钥丢失时 fail-closed：尝试重建新密钥并进入重新配对流程；无法
 *   创建时 [sign] 返回 null、[identity] 抛出 [BridgeIdentityUnavailableException]。
 *
 * 线程安全：缓存加载由内部锁保护；签名/验签为线程安全的 JCA 调用。
 *
 * @param keyStore 平台/测试密钥存储。
 */
class BridgeIdentityManager(
    private val keyStore: BridgeIdentityKeyStore,
) {
    private val lock = Any()
    @Volatile
    private var cachedKey: BridgeIdentityKeyHandle? = null
    @Volatile
    private var cachedIdentity: BridgeIdentity? = null

    /**
     * 获取（必要时生成）服务端运行时身份。
     *
     * @throws BridgeIdentityUnavailableException Keystore 不可用或密钥无法创建。
     */
    fun identity(): BridgeIdentity {
        cachedIdentity?.let { return it }
        synchronized(lock) {
            cachedIdentity?.let { return it }
            val key = loadKeyLocked()
            val identity = BridgeIdentity(key.publicKeyDer.copyOf(), BridgeCryptoUtils.sha256(key.publicKeyDer))
            cachedKey = key
            cachedIdentity = identity
            return identity
        }
    }

    /**
     * 用服务端身份私钥签名。
     *
     * @return DER 签名；Keystore 不可用/签名失败时返回 null（调用方必须 fail-closed）。
     */
    fun sign(data: ByteArray): ByteArray? {
        return try {
            val key = cachedKey ?: synchronized(lock) { cachedKey ?: loadKeyLocked().also { cachedKey = it } }
            key.sign(data)
        } catch (_: Exception) {
            // 密钥可能已丢失/失效：清缓存，下一次调用尝试重建新密钥并触发重新配对。
            reset()
            null
        }
    }

    /** 清空缓存句柄，使下一次调用重新加载或重建身份。 */
    fun reset() {
        synchronized(lock) {
            cachedKey = null
            cachedIdentity = null
        }
    }

    /**
     * 判断服务端身份公钥是否合法（ECDSA P-256 SPKI）。
     */
    fun isServerIdentityValid(): Boolean {
        return try {
            isValidP256PublicKey(identity().publicKeyDer)
        } catch (_: BridgeIdentityUnavailableException) {
            false
        }
    }

    /** 加载密钥；若加载失败，丢弃损坏 alias 后重试一次（密钥丢失恢复路径）。 */
    private fun loadKeyLocked(): BridgeIdentityKeyHandle {
        return try {
            val handle = keyStore.loadOrCreate()
            if (!isValidP256PublicKey(handle.publicKeyDer)) {
                throw BridgeIdentityUnavailableException("身份公钥不是合法 P-256 SPKI")
            }
            handle
        } catch (error: BridgeIdentityUnavailableException) {
            throw error
        } catch (_: Exception) {
            // 密钥丢失/损坏：丢弃 alias 后重建一次；仍失败则 fail-closed。
            runCatching { keyStore.discardBrokenKey() }
            try {
                val handle = keyStore.loadOrCreate()
                if (!isValidP256PublicKey(handle.publicKeyDer)) {
                    throw BridgeIdentityUnavailableException("重建后的身份公钥不是合法 P-256 SPKI")
                }
                handle
            } catch (error: Exception) {
                throw BridgeIdentityUnavailableException("bridge 身份密钥不可用")
            }
        }
    }

    companion object {
        /**
         * 使用指定客户端公钥验证 `SHA256withECDSA` DER 签名。
         *
         * @param data 被签名的 canonical 字节。
         * @param signature DER 签名（非空且不超过协议上限）。
         * @param publicKeyDer 客户端/服务端身份公钥 X.509 SPKI DER。
         * @return 验证通过时 true；任何格式/长度/验签错误均返回 false。
         */
        fun verifySignature(data: ByteArray, signature: ByteArray?, publicKeyDer: ByteArray?): Boolean {
            if (signature == null || publicKeyDer == null) return false
            if (signature.isEmpty() || signature.size > MonicaBridgeContract.MAX_SIGNATURE_BYTES) return false
            if (!isValidP256PublicKey(publicKeyDer)) return false
            return runCatching {
                val publicKey: PublicKey = KeyFactory.getInstance("EC")
                    .generatePublic(X509EncodedKeySpec(publicKeyDer))
                val verifier = Signature.getInstance(MonicaBridgeContract.SIGNATURE_ALGORITHM)
                verifier.initVerify(publicKey)
                verifier.update(data)
                verifier.verify(signature)
            }.getOrDefault(false)
        }

        /**
         * 校验公钥 DER 为合法 ECDSA P-256（`secp256r1`）SPKI，且长度不超过协议上限。
         */
        fun isValidP256PublicKey(publicKeyDer: ByteArray): Boolean {
            if (publicKeyDer.isEmpty() || publicKeyDer.size > MonicaBridgeContract.MAX_PUBLIC_KEY_BYTES) {
                return false
            }
            return runCatching {
                val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKeyDer))
                val params = (key as? java.security.interfaces.ECPublicKey)?.params ?: return false
                val expected = AlgorithmParameters.getInstance("EC").apply {
                    init(ECGenParameterSpec(MonicaBridgeContract.ECDSA_CURVE))
                }.getParameterSpec(ECParameterSpec::class.java)
                params.curve == expected.curve &&
                    params.generator == expected.generator &&
                    params.order == expected.order &&
                    params.cofactor == expected.cofactor
            }.getOrDefault(false)
        }
    }
}
