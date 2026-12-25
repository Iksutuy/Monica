package takagi.ru.monica.imebridge

import android.content.Context
import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.BridgeServerIdentity
import java.io.File
import takagi.ru.monica.R

/**
 * `:bridge` 进程内共享的 bridge 运行态。
 *
 * 生命周期：仅在 `:bridge` 进程存在；由 `MonicaImeBridgeService` 与
 * `MonicaBridgeAuthActivity` 共享（两者在同一进程）。服务解绑/销毁时清空会话与保险库；
 * 进程死亡则全部内存状态消失。不读写主应用/IME 的 `SessionManager`、
 * `SecondarySessionManager` 或 `processCachedMdk`。
 */
object BridgeRuntime {
    /**
     * bridge 运行态集合。
     *
     * @property appContext 应用上下文。
     * @property allowlist 白名单与开关（每次调用重新读取配置文件）。
     * @property pairingStore 客户端公钥配对存储。
     * @property identityManager 服务端运行时身份密钥管理器。
     * @property handshakeManager 双向握手管理器。
     * @property sessionStore 一次性授权 token 与会话状态机。
     * @property replayCache 每调用方重放缓存。
     * @property rateLimiter 滑动窗口速率限制器。
     * @property vaultSession bridge 自有解锁会话与元数据索引。
     * @property verifier 函数级签名校验与响应签名器。
     * @property serverIdentity 服务端静态身份（包名 + 签名证书 SHA-256）。
     * @property repository 独立本地库仓库。
     */
    class Runtime(
        val appContext: Context,
        val allowlist: BridgeAllowlist,
        val pairingStore: BridgePairingStore,
        val identityManager: BridgeIdentityManager,
        val handshakeManager: BridgeHandshakeManager,
        val sessionStore: BridgeSessionStore,
        val replayCache: BridgeReplayCache,
        val rateLimiter: BridgeRateLimiter,
        val vaultSession: BridgeVaultSession,
        val verifier: BridgeSignedRequestVerifier,
        val serverIdentity: BridgeServerIdentity,
        val repository: BridgeCredentialRepository,
    ) {
        /** 撤销全部 token/会话/握手并锁定 bridge 保险库；不触碰主应用/IME 会话。 */
        fun revokeSessions() {
            sessionStore.revokeAll()
            handshakeManager.clear()
            vaultSession.lock()
        }

        /** 清空全部运行态（含重放/速率缓存）；用于服务解绑/销毁。 */
        fun clearAll() {
            revokeSessions()
            replayCache.clear()
            rateLimiter.clear()
        }

        private val configLock = Any()
        private var lastConfigStamp: String? = null

        /**
         * 从磁盘同步 bridge 开关/白名单，并在配置发生变化时撤销全部已有 token、会话、
         * 握手与 bridge 保险库（allowlist 移除/变更、bridge 关闭必须立即生效）。
         *
         * @return 当前 bridge 是否启用；读取失败返回 false（fail-closed）。
         */
        fun syncConfig(): Boolean {
            val config = runCatching { allowlist.readConfig() }.getOrNull() ?: return false
            val stamp = config.bridgeEnabled.toString() + "|" + config.allowlist.joinToString(";") {
                it.packageName + ":" + it.certSha256Hex
            }
            synchronized(configLock) {
                val previous = lastConfigStamp
                if (previous != null && previous != stamp) {
                    revokeSessions()
                }
                lastConfigStamp = stamp
            }
            return config.bridgeEnabled
        }

        /** 构造速率/重放使用的调用方身份键（包名 + 证书摘要 + 客户端公钥指纹）。 */
        fun callerKey(caller: BridgeCallerIdentity, clientPublicKeyDer: ByteArray): String =
            caller.packageName + "|" + BridgeCryptoUtils.hex(caller.certificateSha256) + "|" +
                BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(clientPublicKeyDer))
    }

    @Volatile
    private var instance: Runtime? = null

    /** 返回已初始化的运行态；未初始化时返回 null（不触发 Keystore/文件初始化）。 */
    fun existing(): Runtime? = instance

    /**
     * 获取（必要时构建）bridge 运行态。
     *
     * @return 当前进程的运行态；服务端静态签名证书无法唯一确定或 Keystore 不可用时返回
     *   null（调用方必须 fail-closed 拒绝所有 bridge 操作）。
     */
    @Synchronized
    /** 仅供受控 runtime 测试注入；生产代码不得调用。 */
    @androidx.annotation.VisibleForTesting
    internal fun installForTest(runtime: Runtime?) {
        instance = runtime
    }

    fun getOrNull(context: Context): Runtime? {
        instance?.let { return it }
        val appContext = context.applicationContext
        return try {
            val resolver = AndroidBridgeCallerResolver(appContext)
            val signing = resolver.resolveCurrentSigner(appContext.packageName)
            if (signing !is BridgeSignerResolution.Exact) return null
            val serverIdentity = BridgeServerIdentity(
                packageName = appContext.packageName,
                certificateSha256 = signing.certificateSha256,
            )
            val identityManager = BridgeIdentityManager(AndroidBridgeIdentityKeyStore())
            val identity = identityManager.identity()
            val bridgeDir = File(appContext.filesDir, "imebridge").apply { mkdirs() }
            val pairingStore = BridgePairingStore(
                BridgePairingFileStorage(File(bridgeDir, "pairing.properties")),
                // 每次读取当前身份指纹：身份密钥重建后旧配对自动失效并要求重新配对。
                { runCatching { identityManager.identity().fingerprintHex }.getOrDefault(identity.fingerprintHex) },
            )
            val allowlist = BridgeAllowlist(
                BridgeConfigStore(File(bridgeDir, "config.properties")),
                resolver,
            )
            val keyProvider = BridgeVaultKeyProvider(AndroidBridgeVaultKeySource(appContext))
            val repository = BridgeCredentialRepository(
                AndroidBridgeLocalEntrySource(appContext),
                appContext.getString(R.string.ime_bridge_source_local),
            )
            val vaultSession = BridgeVaultSession(keyProvider, repository)
            val replayCache = BridgeReplayCache()
            val rateLimiter = BridgeRateLimiter()
            val sessionStore = BridgeSessionStore()
            val verifier = BridgeSignedRequestVerifier(
                identityManager = identityManager,
                serverIdentity = serverIdentity,
                replayCache = replayCache,
            )
            val handshakeManager = BridgeHandshakeManager(
                identityManager = identityManager,
                serverIdentity = serverIdentity,
                pairingStore = pairingStore,
            )
            Runtime(
                appContext = appContext,
                allowlist = allowlist,
                pairingStore = pairingStore,
                identityManager = identityManager,
                handshakeManager = handshakeManager,
                sessionStore = sessionStore,
                replayCache = replayCache,
                rateLimiter = rateLimiter,
                vaultSession = vaultSession,
                verifier = verifier,
                serverIdentity = serverIdentity,
                repository = repository,
            ).also { instance = it }
        } catch (_: Exception) {
            null
        }
    }
}
