package takagi.ru.monica.imebridge

import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties

/**
 * bridge 白名单中的单个调用方条目：包名 + 当前签名证书 SHA-256。
 *
 * @property packageName 调用方应用包名（非空）。
 * @property certSha256Hex 签名证书 DER 的 SHA-256 小写十六进制（64 字符）。
 */
data class BridgeAllowlistEntry(
    val packageName: String,
    val certSha256Hex: String,
)

/**
 * bridge 开关与白名单的持久化配置。
 *
 * 跨进程安全：主应用进程（设置页）写入、`:bridge` 进程读取；每次读取都从磁盘重新加载，
 * 写入采用“临时文件 + 原子重命名”，避免 SharedPreferences 跨进程缓存导致设置不生效。
 * 解析失败时返回 fail-closed 默认值（禁用、空白名单）。
 *
 * 线程安全：进程内所有读写由同一把锁串行化。
 *
 * @param file 配置文件路径；父目录由本类自动创建。
 */
class BridgeConfigStore(private val file: File) {
    private val lock = Any()

    /**
     * 从磁盘读取完整配置。
     *
     * @return 当前开关与白名单；文件缺失/损坏时返回禁用且空白名单。
     */
    fun readConfig(): BridgeConfig {
        synchronized(lock) {
            val properties = loadProperties()
            val enabled = properties.getProperty(KEY_ENABLED)?.trim()?.equals("true", ignoreCase = true) == true
            val entries = properties.stringPropertyNames()
                .filter { it.startsWith(ALLOWLIST_PREFIX) }
                .mapNotNull { key ->
                    val packageName = key.removePrefix(ALLOWLIST_PREFIX)
                    val cert = BridgeCryptoUtils.normalizeHexSha256(properties.getProperty(key)) ?: return@mapNotNull null
                    if (packageName.isBlank() || packageName.length > MonicaBridgeContract.MAX_PACKAGE_NAME_BYTES) {
                        null
                    } else {
                        BridgeAllowlistEntry(packageName, cert)
                    }
                }
                .sortedBy { it.packageName }
            return BridgeConfig(enabled, entries)
        }
    }

    /** 读取 bridge 开关。 */
    fun isBridgeEnabled(): Boolean = readConfig().bridgeEnabled

    /** 写入 bridge 开关；空配置保持有效。 */
    fun setBridgeEnabled(enabled: Boolean) {
        synchronized(lock) {
            val properties = loadProperties()
            properties.setProperty(KEY_ENABLED, enabled.toString())
            saveProperties(properties)
        }
    }

    /**
     * 添加或更新白名单条目（同一包名只保留最新证书）。
     *
     * @return 输入合法并已写入时 true；无效包名/证书返回 false 且不修改文件。
     */
    fun addAllowlistEntry(packageName: String, certSha256Hex: String): Boolean {
        val pkg = packageName.trim()
        val cert = BridgeCryptoUtils.normalizeHexSha256(certSha256Hex) ?: return false
        if (!isValidPackageName(pkg)) return false
        synchronized(lock) {
            val properties = loadProperties()
            properties.setProperty(ALLOWLIST_PREFIX + pkg, cert)
            saveProperties(properties)
        }
        return true
    }

    /**
     * 移除白名单条目（按包名）。
     *
     * @return 原先存在并已移除时 true。
     */
    fun removeAllowlistEntry(packageName: String): Boolean {
        synchronized(lock) {
            val properties = loadProperties()
            val key = ALLOWLIST_PREFIX + packageName
            if (!properties.containsKey(key)) return false
            properties.remove(key)
            saveProperties(properties)
            return true
        }
    }

    /** 清空白名单（保留开关）。 */
    fun clearAllowlist() {
        synchronized(lock) {
            val properties = loadProperties()
            properties.stringPropertyNames()
                .filter { it.startsWith(ALLOWLIST_PREFIX) }
                .forEach { properties.remove(it) }
            saveProperties(properties)
        }
    }

    /** 读取文件；缺失、IO 错误或格式损坏时返回空 Properties。 */
    private fun loadProperties(): Properties {
        val properties = Properties()
        if (!file.isFile) return properties
        return runCatching {
            FileInputStream(file).use { input ->
                InputStreamReader(input, Charsets.UTF_8).use { reader -> properties.load(reader) }
            }
            properties
        }.getOrElse { Properties() }
    }

    /** 原子写入：同目录临时文件写完 fsync 后替换目标文件。 */
    private fun saveProperties(properties: Properties) {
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

    /** 校验包名基本形状（非空、无空白/分隔符、长度受协议上限约束）。 */
    private fun isValidPackageName(value: String): Boolean {
        if (value.isEmpty() || value.length > MonicaBridgeContract.MAX_PACKAGE_NAME_BYTES) return false
        if (value.any { it.isWhitespace() || it in "=|;," }) return false
        return value.any { it.isLetter() } && value.all { it.isLetterOrDigit() || it == '.' || it == '_' }
    }

    /** 配置快照。 */
    data class BridgeConfig(
        val bridgeEnabled: Boolean,
        val allowlist: List<BridgeAllowlistEntry>,
    )

    private companion object {
        const val KEY_ENABLED = "enabled"
        const val ALLOWLIST_PREFIX = "allowlist."
    }
}

/**
 * 调用方包签名解析结果。
 */
sealed interface BridgeSignerResolution {
    /** 恰好一个当前签名证书；值为证书 DER 的 SHA-256（32 字节）。 */
    data class Exact(val certificateSha256: ByteArray) : BridgeSignerResolution

    /** 包未安装或没有签名信息。 */
    data object Missing : BridgeSignerResolution

    /** 存在多个签名者或无法确定唯一当前签名者；必须拒绝。 */
    data object Multiple : BridgeSignerResolution
}

/**
 * 调用方身份解析接口；生产实现基于 PackageManager，测试可注入假实现。
 */
interface BridgeCallerResolver {
    /** 返回给定 UID 关联的全部包名；无法确定时返回空列表。 */
    fun packagesForUid(uid: Int): List<String>

    /** 解析包当前有效签名证书 SHA-256；必须拒绝多签名者与历史证书。 */
    fun resolveCurrentSigner(packageName: String): BridgeSignerResolution

    /** 判断包是否已安装（用于设置页展示/校验手动输入的包名）。 */
    fun isInstalled(packageName: String): Boolean
}

/**
 * 白名单校验被拒绝的原因（只用于内部判定与测试；不写入日志）。
 */
enum class BridgeDenyReason {
    INVALID_UID,
    NO_PACKAGE_FOR_UID,
    NOT_ALLOWLISTED,
    MULTIPLE_SIGNERS,
    NO_SIGNER,
    SIGNATURE_MISMATCH,
}

/**
 * 白名单校验结果。
 */
sealed interface BridgeAllowlistDecision {
    /** 调用方身份通过：UID、包名与当前签名证书均在白名单内。 */
    data class Allowed(val caller: BridgeCallerIdentity) : BridgeAllowlistDecision

    /** 拒绝；[reason] 只描述类别，不包含调用方数据。 */
    data class Denied(val reason: BridgeDenyReason) : BridgeAllowlistDecision
}

/**
 * bridge 调用方白名单与开关管理。
 *
 * 安全边界：每次绑定/调用都用真实 `Binder.getCallingUid()` 解析包名与当前签名证书，
 * 绝不信任调用方自报的身份；拒绝空签名者、多签名者、历史证书与未登记证书。白名单默认
 * 为空、bridge 默认关闭（[BridgeConfigStore] 默认值）。启用 bridge 与添加白名单由设置页
 * 在设备认证后写入；本类不执行用户认证。
 *
 * 线程安全：配置读写经 [BridgeConfigStore] 串行化；校验为无状态读取。
 *
 * @param store 配置持久化存储。
 * @param resolver 包/签名解析器。
 */
class BridgeAllowlist(
    private val store: BridgeConfigStore,
    private val resolver: BridgeCallerResolver,
) {
    /** 返回 bridge 是否启用。 */
    fun isEnabled(): Boolean = store.isBridgeEnabled()

    /** 设置 bridge 开关（调用方必须已完成设备认证；本类不校验）。 */
    fun setEnabled(enabled: Boolean) = store.setBridgeEnabled(enabled)

    /** 读取完整配置（开关 + 白名单）；供运行态检测配置变更并撤销已有会话。 */
    fun readConfig(): BridgeConfigStore.BridgeConfig = store.readConfig()

    /** 返回当前白名单条目（按包名排序）。 */
    fun entries(): List<BridgeAllowlistEntry> = store.readConfig().allowlist

    /**
     * 添加或更新白名单条目。
     *
     * @return 输入合法并已写入时 true。
     */
    fun addEntry(packageName: String, certSha256Hex: String): Boolean =
        store.addAllowlistEntry(packageName, certSha256Hex)

    /** 移除白名单条目（按包名）。 */
    fun removeEntry(packageName: String): Boolean = store.removeAllowlistEntry(packageName)

    /** 清空白名单。 */
    fun clear() = store.clearAllowlist()

    /**
     * 按 Binder 调用 UID 校验调用方是否在白名单内。
     *
     * 规则：
     * - UID 非法（< 0）→ 拒绝；
     * - 通过 `getPackagesForUid` 得到该 UID 的包；任一包的当前唯一签名证书与白名单条目
     *   完全一致即通过（同一 UID 共享签名，不依赖调用方自报包名）；
     * - 多签名者、无签名者、证书不符或未登记均拒绝。
     *
     * @param callerUid `Binder.getCallingUid()` 得到的真实 UID。
     * @return 允许时携带经过包名校验的 [BridgeCallerIdentity]；否则拒绝原因。
     */
    fun verifyCaller(callerUid: Int): BridgeAllowlistDecision {
        if (callerUid < 0) return BridgeAllowlistDecision.Denied(BridgeDenyReason.INVALID_UID)
        val entries = entries()
        if (entries.isEmpty()) {
            return BridgeAllowlistDecision.Denied(BridgeDenyReason.NOT_ALLOWLISTED)
        }
        val byPackage = entries.associateBy { it.packageName }
        val packages = runCatching { resolver.packagesForUid(callerUid) }.getOrDefault(emptyList())
        if (packages.isEmpty()) {
            return BridgeAllowlistDecision.Denied(BridgeDenyReason.NO_PACKAGE_FOR_UID)
        }
        var lastReason = BridgeDenyReason.NOT_ALLOWLISTED
        for (packageName in packages) {
            val allowedEntry = byPackage[packageName] ?: continue
            val resolution = runCatching { resolver.resolveCurrentSigner(packageName) }
                .getOrDefault(BridgeSignerResolution.Missing)
            when (resolution) {
                BridgeSignerResolution.Missing -> {
                    lastReason = BridgeDenyReason.NO_SIGNER
                    continue
                }
                BridgeSignerResolution.Multiple -> {
                    lastReason = BridgeDenyReason.MULTIPLE_SIGNERS
                    continue
                }
                is BridgeSignerResolution.Exact -> {
                    if (resolution.certificateSha256.size != MonicaBridgeContract.CERT_SHA256_BYTES) {
                        lastReason = BridgeDenyReason.NO_SIGNER
                        continue
                    }
                    val actual = BridgeCryptoUtils.hex(resolution.certificateSha256)
                    if (actual != allowedEntry.certSha256Hex) {
                        lastReason = BridgeDenyReason.SIGNATURE_MISMATCH
                        continue
                    }
                    return BridgeAllowlistDecision.Allowed(
                        BridgeCallerIdentity(
                            uid = callerUid,
                            packageName = packageName,
                            certificateSha256 = resolution.certificateSha256,
                        )
                    )
                }
            }
        }
        return BridgeAllowlistDecision.Denied(lastReason)
    }

    /**
     * 校验启动 AuthActivity 的调用方包名与证书是否与 token 记录一致且仍在白名单中。
     *
     * @param callerUid 启动方 UID（由包名解析得到，或 token 记录的 UID）。
     * @param expectedPackage token 绑定的调用方包名。
     * @param expectedCertHex token 绑定的调用方证书 SHA-256 十六进制。
     */
    fun verifyCallerIdentity(
        callerUid: Int,
        expectedPackage: String,
        expectedCertHex: String,
    ): BridgeAllowlistDecision {
        val allowed = verifyCaller(callerUid)
        if (allowed !is BridgeAllowlistDecision.Allowed) return allowed
        if (allowed.caller.packageName != expectedPackage) {
            return BridgeAllowlistDecision.Denied(BridgeDenyReason.NOT_ALLOWLISTED)
        }
        if (BridgeCryptoUtils.hex(allowed.caller.certificateSha256) != expectedCertHex) {
            return BridgeAllowlistDecision.Denied(BridgeDenyReason.SIGNATURE_MISMATCH)
        }
        return allowed
    }
}
