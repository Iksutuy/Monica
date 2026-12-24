package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.BridgeServerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** 测试用软件 ECDSA P-256 身份密钥对（不用于生产）。 */
data class BridgeTestKeyPair(
    val keyPair: KeyPair,
    val publicKeyDer: ByteArray = keyPair.public.encoded,
) {
    /** 计算公钥 DER 的 SHA-256 十六进制指纹。 */
    val fingerprintHex: String get() = BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(publicKeyDer))

    /** 用测试私钥签名（DER ECDSA）。 */
    fun sign(data: ByteArray): ByteArray {
        val signer = Signature.getInstance(MonicaBridgeContract.SIGNATURE_ALGORITHM)
        signer.initSign(keyPair.private)
        signer.update(data)
        return signer.sign()
    }
}

/** 生成软件 P-256 测试密钥对。 */
fun testKeyPair(): BridgeTestKeyPair {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec(MonicaBridgeContract.ECDSA_CURVE))
    return BridgeTestKeyPair(generator.generateKeyPair())
}

/** 构造测试用调用方静态身份（证书摘要默认填充 0x11）。 */
fun testCaller(
    uid: Int = 10086,
    packageName: String = "org.fcitx.fcitx5.android",
    certFill: Byte = 0x11,
): BridgeCallerIdentity = BridgeCallerIdentity(
    uid = uid,
    packageName = packageName,
    certificateSha256 = ByteArray(MonicaBridgeContract.CERT_SHA256_BYTES) { certFill },
)

/** 构造测试用服务端静态身份（签名证书摘要默认填充 0x22）。 */
fun testServerIdentity(certFill: Byte = 0x22): BridgeServerIdentity = BridgeServerIdentity(
    packageName = "takagi.ru.monica",
    certificateSha256 = ByteArray(MonicaBridgeContract.CERT_SHA256_BYTES) { certFill },
)

/** 构造使用给定软件密钥的服务端身份管理器。 */
fun signingIdentityManager(keys: BridgeTestKeyPair): BridgeIdentityManager =
    BridgeIdentityManager(object : BridgeIdentityKeyStore {
        override fun loadOrCreate(): BridgeIdentityKeyHandle = object : BridgeIdentityKeyHandle {
            override val publicKeyDer: ByteArray = keys.publicKeyDer.copyOf()
            override fun sign(data: ByteArray): ByteArray = keys.sign(data)
        }
    })

/** 生成测试用 32 字节 MDK。 */
fun testMdk(seed: Byte = 0x5A): ByteArray = ByteArray(32) { (seed + it).toByte() }

/** 用 MDK 按协议 `MDK|` 信封加密明文（AES-256-GCM，12 字节随机 IV）。 */
fun mdkEncrypt(mdk: ByteArray, plaintext: String): String {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(mdk, "AES"))
    val iv = cipher.iv
    val encrypted = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
    val combined = iv + encrypted
    return "MDK|" + java.util.Base64.getEncoder().encodeToString(combined)
}

/** 测试用本地库读取源，按行返回元数据/密码原始值。 */
class FakeBridgeLocalEntrySource(
    private val metadataRows: List<BridgeLocalMetadataRow>,
    private val secretRows: Map<Long, BridgeLocalSecretRow>,
) : BridgeLocalEntrySource {
    override fun loadLocalMetadataRows(): List<BridgeLocalMetadataRow> = metadataRows
    override fun loadLocalSecretRowById(id: Long): BridgeLocalSecretRow? = secretRows[id]
}

/** 测试用 vault key 来源：按主密码/生物标志返回固定 MDK。 */
class FakeBridgeVaultKeySource(
    private val mdk: ByteArray,
    var protected: Boolean = true,
) : BridgeVaultKeySource {
    override fun acquireWithPassword(password: String): BridgeVaultKeyAcquisition =
        if (password == "correct-master-password") BridgeVaultKeyAcquisition.Acquired(mdk.copyOf())
        else BridgeVaultKeyAcquisition.InvalidCredential

    override fun acquireWithBiometric(): BridgeVaultKeyAcquisition =
        BridgeVaultKeyAcquisition.Acquired(mdk.copyOf())

    override fun isVaultProtected(): Boolean = protected
}

/** 测试用调用方解析器。 */
class FakeBridgeCallerResolver(
    private val packagesByUid: Map<Int, List<String>> = emptyMap(),
    private val signers: Map<String, BridgeSignerResolution> = emptyMap(),
    private val installed: Set<String> = signers.keys,
) : BridgeCallerResolver {
    override fun packagesForUid(uid: Int): List<String> = packagesByUid[uid].orEmpty()
    override fun resolveCurrentSigner(packageName: String): BridgeSignerResolution =
        signers[packageName] ?: BridgeSignerResolution.Missing
    override fun isInstalled(packageName: String): Boolean = packageName in installed
}

/** 从私钥构造签名辅助（供个别测试直接使用）。 */
fun signWith(privateKey: PrivateKey, data: ByteArray): ByteArray {
    val signer = Signature.getInstance(MonicaBridgeContract.SIGNATURE_ALGORITHM)
    signer.initSign(privateKey)
    signer.update(data)
    return signer.sign()
}
