package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64
import java.util.Properties

/**
 * 调用方运行时身份密钥与 server 的配对状态。
 */
enum class BridgePairingState {
    /** 尚未观察到该客户端公钥的已确认握手。 */
    UNPAIRED,

    /** 已完成握手签名验证并登记 provisional 公钥，等待用户在授权页确认。 */
    PENDING_PAIRING,

    /** 客户端公钥已经用户确认并登记，可调用敏感方法。 */
    PAIRED,
}

/**
 * bridge 配对持久化存储（`:bridge` 进程与主进程设置页共享同一文件）。
 *
 * 数据只包含客户端公钥（公开值）与服务端身份公钥指纹；不保存私钥、token 或密码。
 * 跨进程：`:bridge`（配对/撤销/服务检查）与主进程设置页（查看/撤销/allowlist 联动）都会
 * 读写该文件，写入采用临时文件 + fsync + 原子 rename，最后写入者胜出；没有跨进程互斥锁。
 * 设置页撤销与 bridge 配对确认并发时可能以最后一次原子替换为准，因此服务端每次敏感调用
 * 都重新读取配对状态，allowlist/配置变更会撤销全部会话，AuthActivity 仅在 token/白名单
 * 校验通过后才确认配对。此限制属于 fail-closed 设计的一部分（不缓存可信配对）。
 *
 * 线程安全：进程内由同一把锁串行化。
 *
 * @param file 配对文件路径；父目录自动创建。
 */
class BridgePairingFileStorage(private val file: File) {
    private val lock = Any()

    /** 读取已配对客户端公钥的 base64（SPKI DER）；不存在/损坏返回 null。 */
    fun readPairedKey(callerKey: String): String? = readValue(PAIRED_PREFIX + callerKey)

    /** 写入已配对客户端公钥的 base64。 */
    fun writePairedKey(callerKey: String, publicKeyBase64: String) =
        writeValue(PAIRED_PREFIX + callerKey, publicKeyBase64)

    /** 移除已配对客户端公钥。 */
    fun removePairedKey(callerKey: String) = removeValue(PAIRED_PREFIX + callerKey)

    /** 读取 provisional（待确认）客户端公钥 base64。 */
    fun readPendingKey(callerKey: String): String? = readValue(PENDING_PREFIX + callerKey)

    /** 写入 provisional（待确认）客户端公钥 base64。 */
    fun writePendingKey(callerKey: String, publicKeyBase64: String) =
        writeValue(PENDING_PREFIX + callerKey, publicKeyBase64)

    /** 移除 provisional 客户端公钥。 */
    fun removePendingKey(callerKey: String) = removeValue(PENDING_PREFIX + callerKey)

    /** 读取登记配对时的 server 运行时身份公钥指纹（hex）。 */
    fun readServerIdentityFingerprint(): String? = readValue(KEY_SERVER_IDENTITY)

    /** 写入登记配对时的 server 运行时身份公钥指纹（hex）。 */
    fun writeServerIdentityFingerprint(fingerprintHex: String) =
        writeValue(KEY_SERVER_IDENTITY, fingerprintHex)

    /** 列出全部已配对客户端（callerKey -> base64 公钥），用于设置页查看/撤销。 */
    fun listPaired(): Map<String, String> = synchronized(lock) {
        val properties = loadAll()
        val result = LinkedHashMap<String, String>()
        properties.stringPropertyNames()
            .filter { it.startsWith(PAIRED_PREFIX) }
            .forEach { key ->
                val value = properties.getProperty(key)
                if (!value.isNullOrBlank()) result[key.removePrefix(PAIRED_PREFIX)] = value
            }
        result
    }

    /** 列出全部 provisional（待确认）客户端（callerKey -> base64 公钥）。 */
    fun listPending(): Map<String, String> = synchronized(lock) {
        val properties = loadAll()
        val result = LinkedHashMap<String, String>()
        properties.stringPropertyNames()
            .filter { it.startsWith(PENDING_PREFIX) }
            .forEach { key ->
                val value = properties.getProperty(key)
                if (!value.isNullOrBlank()) result[key.removePrefix(PENDING_PREFIX)] = value
            }
        result
    }

    /** 原子移除指定调用方的已配对与 provisional 记录（设置页撤销/allowlist 联动）。 */
    fun removeCaller(callerKey: String) {
        synchronized(lock) {
            val properties = loadAll()
            val removed = properties.remove(PAIRED_PREFIX + callerKey) != null
            val removedPending = properties.remove(PENDING_PREFIX + callerKey) != null
            if (removed || removedPending) saveAll(properties)
        }
    }

    /** 清除全部配对与 server 指纹记录。 */
    fun clear() {
        synchronized(lock) {
            if (file.exists()) file.delete()
        }
    }

    /** 读取单个属性值；文件缺失/损坏返回 null。 */
    private fun readValue(key: String): String? = synchronized(lock) {
        if (!file.isFile) return null
        runCatching {
            val properties = Properties()
            FileInputStream(file).use { input ->
                InputStreamReader(input, Charsets.UTF_8).use { reader -> properties.load(reader) }
            }
            properties.getProperty(key)?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    /** 原子写入单个属性值。 */
    private fun writeValue(key: String, value: String) {
        synchronized(lock) {
            val properties = loadAll()
            properties.setProperty(key, value)
            saveAll(properties)
        }
    }

    /** 原子移除单个属性。 */
    private fun removeValue(key: String) {
        synchronized(lock) {
            val properties = loadAll()
            if (!properties.containsKey(key)) return
            properties.remove(key)
            saveAll(properties)
        }
    }

    private fun loadAll(): Properties {
        val properties = Properties()
        if (!file.isFile) return properties
        runCatching {
            FileInputStream(file).use { input ->
                InputStreamReader(input, Charsets.UTF_8).use { reader -> properties.load(reader) }
            }
        }
        return properties
    }

    private fun saveAll(properties: Properties) {
        val parent = file.parentFile
        if (parent != null && !parent.exists()) parent.mkdirs()
        val temp = File(parent, "${file.name}.tmp")
        FileOutputStream(temp).use { output ->
            val writer = OutputStreamWriter(output, Charsets.UTF_8)
            properties.store(writer, null)
            writer.flush()
            // 在关闭底层输出流之前同步文件描述符，避免写入后崩溃导致空文件。
            output.fd.sync()
        }
        val tempPath = temp.toPath()
        val targetPath = file.toPath()
        try {
            Files.move(tempPath, targetPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
            Files.move(tempPath, targetPath, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private companion object {
        const val PAIRED_PREFIX = "paired."
        const val PENDING_PREFIX = "pending."
        const val KEY_SERVER_IDENTITY = "server.identity.fingerprint"
    }
}

/**
 * 客户端身份公钥配对存储与状态机。
 *
 * 安全边界：
 * - 首次或公钥变化只登记 provisional（[BridgePairingState.PENDING_PAIRING]），敏感方法
 *   一律拒绝；必须经授权页用户明确确认 + 独立认证后调用 [confirmPairing] 才升级为
 *   [BridgePairingState.PAIRED]；
 * - 公钥变化不能静默替换已配对公钥，旧公钥在用户确认前仍保持原配对（新公钥只能待配对）；
 * - 已配对记录绑定登记时的 server 运行时身份公钥指纹；若 server 密钥丢失/重建导致指纹
 *   变化，状态回到 [BridgePairingState.UNPAIRED]，必须重新握手与配对；
 * - 不自动 TOFU；不保存私钥。
 *
 * 状态读写线程安全（内部锁）。
 *
 * @param storage 配对持久化存储。
 * @param currentServerIdentityFingerprintProvider 返回当前 server 运行时身份公钥 SHA-256 十六进制的提供者。
 */
class BridgePairingStore(
    private val storage: BridgePairingFileStorage,
    private val currentServerIdentityFingerprintProvider: () -> String,
) {
    /** 兼容直接传入固定指纹（测试/静态场景）的构造方式。 */
    constructor(storage: BridgePairingFileStorage, currentServerIdentityFingerprint: String) :
        this(storage, { currentServerIdentityFingerprint })

    private val lock = Any()

    /**
     * 计算调用方键：包名 + 证书 SHA-256，防止不同包/证书共享配对记录。
     */
    fun callerKey(caller: BridgeCallerIdentity): String =
        caller.packageName + "|" + BridgeCryptoUtils.hex(caller.certificateSha256)

    /**
     * 计算客户端身份公钥 DER 的 SHA-256 十六进制指纹。
     */
    fun publicKeyFingerprint(publicKeyDer: ByteArray): String =
        BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(publicKeyDer))

    /**
     * 查询当前配对状态（不修改存储）。
     *
     * @param caller 调用方静态身份。
     * @param clientPublicKeyDer 握手使用/当前持有的客户端身份公钥（X.509 SPKI DER）。
     * @return PAIRED / PENDING_PAIRING / UNPAIRED。
     */
    fun state(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray): BridgePairingState {
        val callerKey = callerKey(caller)
        val publicKeyBase64 = Base64.getEncoder().encodeToString(clientPublicKeyDer)
        synchronized(lock) {
            if (!serverIdentityCurrent()) return BridgePairingState.UNPAIRED
            val paired = storage.readPairedKey(callerKey)
            if (paired != null && paired == publicKeyBase64) return BridgePairingState.PAIRED
            val pending = storage.readPendingKey(callerKey)
            if (pending != null && pending == publicKeyBase64) return BridgePairingState.PENDING_PAIRING
            return BridgePairingState.UNPAIRED
        }
    }

    /**
     * 握手确认成功后登记 provisional 公钥。
     *
     * 若当前公钥已是 PAIRED，则保持 PAIRED 并清除残留 pending；否则写入 pending 并返回
     * PENDING_PAIRING（首次配对的引导状态）。
     */
    fun observe(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray): BridgePairingState {
        val callerKey = callerKey(caller)
        val publicKeyBase64 = Base64.getEncoder().encodeToString(clientPublicKeyDer)
        synchronized(lock) {
            if (!serverIdentityCurrent()) {
                // server 身份变化：旧配对失效，重新登记 provisional。
                storage.removePairedKey(callerKey)
                storage.writePendingKey(callerKey, publicKeyBase64)
                return BridgePairingState.PENDING_PAIRING
            }
            val paired = storage.readPairedKey(callerKey)
            if (paired != null && paired == publicKeyBase64) {
                storage.removePendingKey(callerKey)
                return BridgePairingState.PAIRED
            }
            val pending = storage.readPendingKey(callerKey)
            if (pending != publicKeyBase64) {
                storage.writePendingKey(callerKey, publicKeyBase64)
            }
            return BridgePairingState.PENDING_PAIRING
        }
    }

    /**
     * 授权页用户确认并完成独立认证后登记（或替换）已配对公钥。
     *
     * 只有调用方已通过白名单、authToken 绑定校验与平台认证后，AuthActivity 才可调用本方法。
     */
    fun confirmPairing(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray) {
        val callerKey = callerKey(caller)
        val publicKeyBase64 = Base64.getEncoder().encodeToString(clientPublicKeyDer)
        synchronized(lock) {
            storage.writePairedKey(callerKey, publicKeyBase64)
            storage.removePendingKey(callerKey)
            storage.writeServerIdentityFingerprint(currentServerIdentityFingerprintProvider())
        }
    }

    /** 判断调用方当前公钥是否已配对。 */
    fun isPaired(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray): Boolean =
        state(caller, clientPublicKeyDer) == BridgePairingState.PAIRED

    /** 撤销指定调用方的全部配对与 provisional 记录。 */
    fun revoke(caller: BridgeCallerIdentity) {
        val callerKey = callerKey(caller)
        synchronized(lock) {
            storage.removePairedKey(callerKey)
            storage.removePendingKey(callerKey)
        }
    }

    /** 撤销全部配对（包括 server 身份指纹）。 */
    fun revokeAll() {
        synchronized(lock) {
            storage.clear()
        }
    }

    /** server 身份指纹必须缺失（首次）或与当前一致；不一致视为需要重新配对。 */
    private fun serverIdentityCurrent(): Boolean {
        val stored = storage.readServerIdentityFingerprint() ?: return true
        return stored == currentServerIdentityFingerprintProvider()
    }
}
