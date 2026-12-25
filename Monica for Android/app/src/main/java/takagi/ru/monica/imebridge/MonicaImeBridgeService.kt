package takagi.ru.monica.imebridge

import android.app.KeyguardManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Binder
import android.os.IBinder
import dev.monicabridge.api.AuthResult
import dev.monicabridge.api.BridgeAuthIntent
import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.BridgeRequestParams
import dev.monicabridge.api.BridgeResponseEcho
import dev.monicabridge.api.BridgeResponsePayload
import dev.monicabridge.api.CapabilitiesResult
import dev.monicabridge.api.CloseResult
import dev.monicabridge.api.ConfirmResult
import dev.monicabridge.api.HandshakeRequest
import dev.monicabridge.api.HandshakeResult
import dev.monicabridge.api.IMonicaImeBridge
import dev.monicabridge.api.ClientHandshake
import dev.monicabridge.api.MonicaBridgeContract
import dev.monicabridge.api.MonicaBridgeEntry
import dev.monicabridge.api.SearchResult
import dev.monicabridge.api.SecretResult
import dev.monicabridge.api.SessionResult
import dev.monicabridge.api.SignedEnvelope
import dev.monicabridge.api.SignedRequest

/**
 * 独立 `:bridge` 进程中的受限密码桥 Binder 服务。
 *
 * 安全边界（Task 0.4 审计方案 A / 架构 §4.5.1）：
 * - 运行在 `android:process=":bridge"`，不共享 `:ime` 进程的 IME 缓存/会话/进程级 MDK；
 * - 每次绑定/调用都用 `Binder.getCallingUid()` + 白名单验证包名与当前签名证书；不信任
 *   任何调用方参数；非白名单调用 `getProtocolVersion` 抛 SecurityException，其余返回
 *   DENIED；
 * - 所有敏感方法（授权、换会话、搜索、取密码、关闭会话）都要求函数级签名、时间窗、
 *   重放缓存、速率限制、配对状态、会话绑定与 bridge 独立解锁状态；校验失败不触碰密码
 *   数据；
 * - 所有成功/错误响应都由 server 运行时身份签名；错误响应遵循协议两种 canonical 形式；
 * - 屏幕关闭/锁屏、onUnbind、bridge 关闭、白名单移除或会话 TTL 到期都会清空会话/索引
 *   并清零 bridge MDK；不触碰主应用/IME 会话；日志只记录固定事件码。
 *
 * 线程模型：AIDL 方法由 Binder 线程池并发调用；状态对象自身线程安全。本服务不启动
 * 任何网络/WorkManager/备份维护。
 */
class MonicaImeBridgeService : Service() {
    /** 屏幕关闭广播接收器：立即撤销 bridge 会话与保险库（不触碰主应用/IME）。 */
    private val onScreenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != Intent.ACTION_SCREEN_OFF) return
            BridgeRuntime.existing()?.revokeSessions()
            BridgeLogger.info(BridgeLogEvent.VAULT_LOCKED_BY_DEVICE)
        }
    }

    override fun onCreate() {
        super.onCreate()
        screenOffReceiverRegistered = runCatching {
            registerReceiver(onScreenOff, IntentFilter(Intent.ACTION_SCREEN_OFF))
        }.isSuccess
        if (!screenOffReceiverRegistered) {
            // 无法监听锁屏事件时 fail-closed：后续所有调用在 allowedCaller 中拒绝。
            BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
        }
    }

    override fun onBind(intent: Intent?): IBinder {
        BridgeLogger.info(BridgeLogEvent.SERVICE_BOUND)
        return binder
    }

    override fun onUnbind(intent: Intent?): Boolean {
        BridgeRuntime.existing()?.clearAll()
        BridgeLogger.info(BridgeLogEvent.SERVICE_UNBOUND)
        return false
    }

    override fun onDestroy() {
        if (screenOffReceiverRegistered) {
            runCatching { unregisterReceiver(onScreenOff) }
            screenOffReceiverRegistered = false
        }
        BridgeRuntime.existing()?.clearAll()
        super.onDestroy()
    }

    /** 检查设备是否处于锁屏状态；是则撤销 bridge 会话并返回 true（fail-closed）。 */
    private fun lockIfDeviceLocked(runtime: BridgeRuntime.Runtime): Boolean {
        val locked = runCatching {
            (getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager).isKeyguardLocked
        }.getOrDefault(true)
        if (locked) {
            runtime.revokeSessions()
            BridgeLogger.info(BridgeLogEvent.VAULT_LOCKED_BY_DEVICE)
        }
        return locked
    }

    /** 解析并校验调用方白名单；失败返回 null 并记录固定事件码。 */
    private fun allowedCaller(runtime: BridgeRuntime.Runtime): BridgeCallerIdentity? {
        if (!screenOffReceiverRegistered) return null
        // 每次调用先从磁盘同步配置；配置（开关/白名单）变化会立即撤销全部 bridge 会话。
        runtime.syncConfig()
        val uid = Binder.getCallingUid()
        return when (val decision = runtime.allowlist.verifyCaller(uid)) {
            is BridgeAllowlistDecision.Allowed -> decision.caller
            is BridgeAllowlistDecision.Denied -> {
                BridgeLogger.warn(BridgeLogEvent.CALLER_DENIED)
                null
            }
        }
    }

    /** 检查 bridge 开关；关闭时撤销全部 bridge 会话并返回 false。 */
    private fun bridgeEnabled(runtime: BridgeRuntime.Runtime): Boolean {
        val enabled = runtime.syncConfig()
        if (!enabled) {
            runtime.revokeSessions()
            BridgeLogger.info(BridgeLogEvent.BRIDGE_DISABLED)
        }
        return enabled
    }

    /** 构造未签名拒绝信封（调用方非白名单/运行态不可用；客户端验签必然失败）。 */
    private fun unsignedEnvelope(status: Int, method: String): SignedEnvelope = SignedEnvelope().apply {
        this.status = status
        this.requestId = ""
        this.method = method
        this.sessionId = ""
        this.scopeMask = 0
        this.clientNonce = ByteArray(0)
        this.responseNonce = ByteArray(0)
        this.issuedAt = 0L
        this.serverSignature = ByteArray(0)
    }

    /** 将内部会话失败映射为协议状态码。 */
    private fun sessionFailureStatus(failure: BridgeSessionFailure): Int = when (failure) {
        BridgeSessionFailure.EXPIRED -> MonicaBridgeContract.STATUS_EXPIRED
        BridgeSessionFailure.AUTH_REQUIRED -> MonicaBridgeContract.STATUS_AUTH_REQUIRED
        BridgeSessionFailure.NOT_FOUND -> MonicaBridgeContract.STATUS_AUTH_REQUIRED
        BridgeSessionFailure.INVALID_BINDING -> MonicaBridgeContract.STATUS_DENIED
    }

    /** 构造 AuthResult 错误包装（非 OK 时结果字段全部为空/零）。 */
    private fun authError(runtime: BridgeRuntime.Runtime?, status: Int, request: SignedRequest?, caller: BridgeCallerIdentity?): AuthResult {
        val envelope = if (runtime != null && caller != null) {
            runtime.verifier.signError(
                status,
                MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                request,
                BridgeRequestParams.RequestAuthorization,
                caller,
            )
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION)
        }
        return AuthResult().apply {
            this.envelope = envelope
            this.authToken = null
            this.authIntent = null
            this.expiresAt = 0L
            this.scopeMask = 0
        }
    }

    /** 构造 SessionResult 错误包装。 */
    private fun sessionError(runtime: BridgeRuntime.Runtime?, status: Int, request: SignedRequest?, authToken: String?, caller: BridgeCallerIdentity?): SessionResult {
        val params = BridgeRequestParams.GetAuthorizationState(authToken)
        val envelope = if (runtime != null && caller != null) {
            runtime.verifier.signError(
                status,
                MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
                request,
                params,
                caller,
            )
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE)
        }
        return SessionResult().apply {
            this.envelope = envelope
            this.sessionId = ""
            this.sessionToken = null
            this.expiresAt = 0L
            this.scopeMask = 0
        }
    }

    /** 构造 SearchResult 错误包装。 */
    private fun searchError(runtime: BridgeRuntime.Runtime?, status: Int, request: SignedRequest?, sessionToken: String?, query: String?, limit: Int, caller: BridgeCallerIdentity?): SearchResult {
        val params = BridgeRequestParams.Search(sessionToken, query, limit)
        val envelope = if (runtime != null && caller != null) {
            runtime.verifier.signError(status, MonicaBridgeContract.METHOD_SEARCH, request, params, caller)
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_SEARCH)
        }
        return SearchResult().apply {
            this.envelope = envelope
            this.entries = emptyArray<MonicaBridgeEntry>()
        }
    }

    /** 构造 SecretResult 错误包装（错误时 secret 必须为 null）。 */
    private fun secretError(runtime: BridgeRuntime.Runtime?, status: Int, request: SignedRequest?, sessionToken: String?, entryId: String?, caller: BridgeCallerIdentity?): SecretResult {
        val params = BridgeRequestParams.GetEntrySecret(sessionToken, entryId)
        val envelope = if (runtime != null && caller != null) {
            runtime.verifier.signError(status, MonicaBridgeContract.METHOD_GET_ENTRY_SECRET, request, params, caller)
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_GET_ENTRY_SECRET)
        }
        return SecretResult().apply {
            this.envelope = envelope
            this.entryId = ""
            this.secret = null
        }
    }

    /** 构造 CloseResult 错误包装。 */
    private fun closeError(runtime: BridgeRuntime.Runtime?, status: Int, request: SignedRequest?, sessionToken: String?, caller: BridgeCallerIdentity?): CloseResult {
        val params = BridgeRequestParams.CloseAuthorization(sessionToken)
        val envelope = if (runtime != null && caller != null) {
            runtime.verifier.signError(status, MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION, request, params, caller)
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION)
        }
        return CloseResult().apply { this.envelope = envelope }
    }

    /** 构造 ConfirmResult 错误包装（已确认调用方时使用签名错误信封）。 */
    private fun confirmError(runtime: BridgeRuntime.Runtime?, caller: BridgeCallerIdentity?, status: Int): ConfirmResult {
        val envelope = if (runtime != null && caller != null) {
            BridgeSignedResponses.sign(
                status = status,
                method = MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE,
                context = null,
                payload = BridgeResponsePayload.Error(status),
                echo = BridgeResponseEcho.None,
                caller = caller,
                server = runtime.serverIdentity,
                identityManager = runtime.identityManager,
                nowMs = { System.currentTimeMillis() },
                randomBytes = { BridgeCryptoUtils.randomBytes(it) },
            )
        } else {
            unsignedEnvelope(status, MonicaBridgeContract.METHOD_CONFIRM_HANDSHAKE)
        }
        return ConfirmResult().apply { this.envelope = envelope }
    }

    /** Binder 实现：所有方法都先做白名单校验，再执行最小权限逻辑。 */
    private var screenOffReceiverRegistered = false

    private val binder = object : IMonicaImeBridge.Stub() {
        override fun getProtocolVersion(): Int {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: throw SecurityException("bridge unavailable")
            allowedCaller(runtime) ?: throw SecurityException("caller not allowed")
            return MonicaBridgeContract.PROTOCOL_VERSION
        }

        override fun getCapabilities(): CapabilitiesResult {
            val denied = CapabilitiesResult().apply {
                status = MonicaBridgeContract.STATUS_DENIED
                bridgeEnabled = false
                protocolVersion = 0
                entryTypes = IntArray(0)
            }
            val runtime = BridgeRuntime.getOrNull(applicationContext) ?: return denied
            val caller = allowedCaller(runtime) ?: return denied
            if (!bridgeEnabled(runtime)) {
                return CapabilitiesResult().apply {
                    status = MonicaBridgeContract.STATUS_BRIDGE_DISABLED
                    bridgeEnabled = false
                    protocolVersion = 0
                    entryTypes = IntArray(0)
                }
            }
            return CapabilitiesResult().apply {
                status = MonicaBridgeContract.STATUS_OK
                bridgeEnabled = true
                protocolVersion = MonicaBridgeContract.PROTOCOL_VERSION
                entryTypes = intArrayOf(MonicaBridgeContract.ENTRY_TYPE_PASSWORD)
            }
        }

        override fun beginHandshake(request: HandshakeRequest?): HandshakeResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return HandshakeResult().apply { status = MonicaBridgeContract.STATUS_DENIED; response = null }
            val caller = allowedCaller(runtime)
                ?: return HandshakeResult().apply { status = MonicaBridgeContract.STATUS_DENIED; response = null }
            if (!bridgeEnabled(runtime)) {
                return HandshakeResult().apply { status = MonicaBridgeContract.STATUS_BRIDGE_DISABLED; response = null }
            }
            return try {
                runtime.handshakeManager.beginHandshake(caller, request).also { result ->
                    if (result.status == MonicaBridgeContract.STATUS_OK) {
                        BridgeLogger.info(BridgeLogEvent.HANDSHAKE_BEGIN)
                    } else {
                        BridgeLogger.warn(BridgeLogEvent.HANDSHAKE_REJECTED)
                    }
                }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                HandshakeResult().apply { status = MonicaBridgeContract.STATUS_DENIED; response = null }
            }
        }

        override fun confirmHandshake(request: ClientHandshake?): ConfirmResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return confirmError(null, null, MonicaBridgeContract.STATUS_DENIED)
            val caller = allowedCaller(runtime)
                ?: return confirmError(null, null, MonicaBridgeContract.STATUS_DENIED)
            if (!bridgeEnabled(runtime)) {
                return confirmError(runtime, caller, MonicaBridgeContract.STATUS_BRIDGE_DISABLED)
            }
            return try {
                val result = runtime.handshakeManager.confirmHandshake(caller, request)
                val envelope = result.envelope
                val signed = envelope?.serverSignature
                val status = envelope?.status
                if (status == MonicaBridgeContract.STATUS_OK &&
                    (signed == null || signed.isEmpty())
                ) {
                    BridgeLogger.warn(BridgeLogEvent.HANDSHAKE_REJECTED)
                    return confirmError(runtime, caller, MonicaBridgeContract.STATUS_DENIED)
                }
                if (status == MonicaBridgeContract.STATUS_OK) {
                    BridgeLogger.info(BridgeLogEvent.HANDSHAKE_CONFIRMED)
                } else {
                    BridgeLogger.warn(BridgeLogEvent.HANDSHAKE_REJECTED)
                }
                result
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                confirmError(runtime, caller, MonicaBridgeContract.STATUS_DENIED)
            }
        }

        override fun requestAuthorization(request: SignedRequest?): AuthResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return authError(null, MonicaBridgeContract.STATUS_DENIED, request, null)
            val caller = allowedCaller(runtime)
                ?: return authError(null, MonicaBridgeContract.STATUS_DENIED, request, null)
            if (!bridgeEnabled(runtime)) {
                return authError(runtime, MonicaBridgeContract.STATUS_BRIDGE_DISABLED, request, caller)
            }
            if (request == null) {
                return authError(runtime, MonicaBridgeContract.STATUS_DENIED, null, caller)
            }
            if (lockIfDeviceLocked(runtime)) {
                return authError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, caller)
            }
            return try {
                val handshakeId = request.sessionId
                val handshake = if (handshakeId != null) {
                    runtime.handshakeManager.confirmedForAuthorization(caller, handshakeId)
                } else {
                    null
                } ?: return authError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, caller)
                val pairingState = runtime.pairingStore.state(caller, handshake.clientPublicKeyDer)
                BridgeAuthPolicy.requiredPairingStatus(
                    MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                    pairingState,
                )?.let { status ->
                    runtime.sessionStore.revokeCaller(caller)
                    return authError(runtime, status, request, caller)
                }
                val params = BridgeRequestParams.RequestAuthorization
                val check = runtime.verifier.verify(
                    request = request,
                    actualMethod = MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                    params = params,
                    caller = caller,
                    clientPublicKeyDer = handshake.clientPublicKeyDer,
                    expectedSessionId = handshakeId,
                )
                if (check is BridgeRequestCheck.Invalid) {
                    BridgeLogger.warn(BridgeLogEvent.SESSION_REJECTED)
                    return authError(runtime, check.status, request, caller)
                }
                if (!runtime.rateLimiter.tryAcquire(
                        runtime.callerKey(caller, handshake.clientPublicKeyDer),
                        null,
                        BridgeRateLimitKind.SENSITIVE,
                    )
                ) {
                    return authError(runtime, MonicaBridgeContract.STATUS_RATE_LIMITED, request, caller)
                }
                val issue = runtime.sessionStore.issueAuthToken(
                    handshakeId = checkNotNull(handshakeId),
                    caller = caller,
                    clientPublicKeyDer = handshake.clientPublicKeyDer,
                    requestedScope = request.scopeMask,
                ) ?: return authError(runtime, MonicaBridgeContract.STATUS_DENIED, request, caller)
                val authIntent = BridgeAuthIntent().apply {
                    action = MonicaBridgeContract.ACTION_AUTHORIZE
                    componentPackage = runtime.appContext.packageName
                    componentClass = MonicaBridgeContract.AUTH_ACTIVITY_CLASS
                }
                val payload = BridgeResponsePayload.Auth(
                    authToken = issue.authToken,
                    authIntent = authIntent,
                    expiresAt = issue.expiresAtMs,
                    scopeMask = issue.scopeMask,
                )
                val envelope = runtime.verifier.signSuccess(
                    MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                    request,
                    params,
                    payload,
                    caller,
                )
                if (!hasServerSignature(envelope)) {
                    runtime.sessionStore.revokeAll()
                    return authError(runtime, MonicaBridgeContract.STATUS_DENIED, request, caller)
                }
                BridgeLogger.info(BridgeLogEvent.AUTH_TOKEN_ISSUED)
                AuthResult().apply {
                    this.envelope = envelope
                    this.authToken = issue.authToken
                    this.authIntent = authIntent
                    this.expiresAt = issue.expiresAtMs
                    this.scopeMask = issue.scopeMask
                }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                authError(runtime, MonicaBridgeContract.STATUS_DENIED, request, caller)
            }
        }

        override fun getAuthorizationState(request: SignedRequest?, authToken: String?): SessionResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return sessionError(null, MonicaBridgeContract.STATUS_DENIED, request, authToken, null)
            val caller = allowedCaller(runtime)
                ?: return sessionError(null, MonicaBridgeContract.STATUS_DENIED, request, authToken, null)
            if (!bridgeEnabled(runtime)) {
                return sessionError(runtime, MonicaBridgeContract.STATUS_BRIDGE_DISABLED, request, authToken, caller)
            }
            if (request == null) {
                return sessionError(runtime, MonicaBridgeContract.STATUS_DENIED, null, authToken, caller)
            }
            if (lockIfDeviceLocked(runtime)) {
                return sessionError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, authToken, caller)
            }
            return try {
                val handshakeId = request.sessionId
                val handshake = if (handshakeId != null) {
                    runtime.handshakeManager.confirmedForAuthorization(caller, handshakeId)
                } else {
                    null
                } ?: return sessionError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, authToken, caller)
                val pairingState = runtime.pairingStore.state(caller, handshake.clientPublicKeyDer)
                BridgeAuthPolicy.requiredPairingStatus(
                    MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
                    pairingState,
                )?.let { status ->
                    runtime.sessionStore.revokeCaller(caller)
                    return sessionError(runtime, status, request, authToken, caller)
                }
                val params = BridgeRequestParams.GetAuthorizationState(authToken)
                val check = runtime.verifier.verify(
                    request = request,
                    actualMethod = MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
                    params = params,
                    caller = caller,
                    clientPublicKeyDer = handshake.clientPublicKeyDer,
                    expectedSessionId = handshakeId,
                )
                if (check is BridgeRequestCheck.Invalid) {
                    BridgeLogger.warn(BridgeLogEvent.SESSION_REJECTED)
                    return sessionError(runtime, check.status, request, authToken, caller)
                }
                if (!runtime.rateLimiter.tryAcquire(
                        runtime.callerKey(caller, handshake.clientPublicKeyDer),
                        null,
                        BridgeRateLimitKind.SENSITIVE,
                    )
                ) {
                    return sessionError(runtime, MonicaBridgeContract.STATUS_RATE_LIMITED, request, authToken, caller)
                }
                if (authToken == null) {
                    return sessionError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, authToken, caller)
                }
                val outcome = runtime.sessionStore.exchange(
                    authToken = authToken,
                    caller = caller,
                    clientPublicKeyDer = handshake.clientPublicKeyDer,
                    handshakeId = checkNotNull(handshakeId),
                    scopeMask = request.scopeMask,
                )
                when (outcome) {
                    is BridgeExchangeOutcome.Failure -> {
                        BridgeLogger.warn(BridgeLogEvent.SESSION_REJECTED)
                        return sessionError(runtime, sessionFailureStatus(outcome.reason), request, authToken, caller)
                    }
                    is BridgeExchangeOutcome.Success -> {
                        runtime.handshakeManager.invalidate(handshakeId)
                        val payload = BridgeResponsePayload.Session(
                            sessionId = outcome.sessionId,
                            sessionToken = outcome.sessionToken,
                            expiresAt = outcome.expiresAtMs,
                            scopeMask = outcome.scopeMask,
                        )
                        val envelope = runtime.verifier.signSuccess(
                            MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
                            request,
                            params,
                            payload,
                            caller,
                        )
                        if (!hasServerSignature(envelope)) {
                            runtime.sessionStore.revokeAll()
                            return sessionError(runtime, MonicaBridgeContract.STATUS_DENIED, request, authToken, caller)
                        }
                        BridgeLogger.info(BridgeLogEvent.SESSION_ISSUED)
                        return SessionResult().apply {
                            this.envelope = envelope
                            this.sessionId = outcome.sessionId
                            this.sessionToken = outcome.sessionToken
                            this.expiresAt = outcome.expiresAtMs
                            this.scopeMask = outcome.scopeMask
                        }
                    }
                }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                sessionError(runtime, MonicaBridgeContract.STATUS_DENIED, request, authToken, caller)
            }
        }

        override fun search(request: SignedRequest?, sessionToken: String?, query: String?, limit: Int): SearchResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return searchError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, query, limit, null)
            val caller = allowedCaller(runtime)
                ?: return searchError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, query, limit, null)
            if (!bridgeEnabled(runtime)) {
                return searchError(runtime, MonicaBridgeContract.STATUS_BRIDGE_DISABLED, request, sessionToken, query, limit, caller)
            }
            if (request == null) {
                return searchError(runtime, MonicaBridgeContract.STATUS_DENIED, null, sessionToken, query, limit, caller)
            }
            if (lockIfDeviceLocked(runtime)) {
                return searchError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, query, limit, caller)
            }
            return try {
                val sessionId = request.sessionId
                if (sessionId == null) {
                    return searchError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, query, limit, caller)
                }
                val lookup = runtime.sessionStore.lookupSession(sessionToken, sessionId, caller)
                if (lookup is BridgeSessionValidation.Invalid) {
                    return searchError(runtime, sessionFailureStatus(lookup.reason), request, sessionToken, query, limit, caller)
                }
                val ticket = (lookup as BridgeSessionValidation.Active).session
                val pairingStatus = BridgeAuthPolicy.requiredPairingStatus(
                    MonicaBridgeContract.METHOD_SEARCH,
                    runtime.pairingStore.state(caller, ticket.clientPublicKeyDer),
                )
                if (pairingStatus != null) {
                    runtime.sessionStore.revokeCaller(caller)
                    return searchError(runtime, pairingStatus, request, sessionToken, query, limit, caller)
                }
                val params = BridgeRequestParams.Search(sessionToken, query, limit)
                val check = runtime.verifier.verify(
                    request = request,
                    actualMethod = MonicaBridgeContract.METHOD_SEARCH,
                    params = params,
                    caller = caller,
                    clientPublicKeyDer = ticket.clientPublicKeyDer,
                    expectedSessionId = sessionId,
                )
                if (check is BridgeRequestCheck.Invalid) {
                    BridgeLogger.warn(BridgeLogEvent.SESSION_REJECTED)
                    return searchError(runtime, check.status, request, sessionToken, query, limit, caller)
                }
                if (!MonicaBridgeContract.scopeAllows(ticket.scopeMask, MonicaBridgeContract.SCOPE_SEARCH)) {
                    return searchError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, query, limit, caller)
                }
                if (!runtime.rateLimiter.tryAcquire(
                        runtime.callerKey(caller, ticket.clientPublicKeyDer),
                        null,
                        BridgeRateLimitKind.SENSITIVE,
                    )
                ) {
                    return searchError(runtime, MonicaBridgeContract.STATUS_RATE_LIMITED, request, sessionToken, query, limit, caller)
                }
                if (!runtime.vaultSession.isUnlocked()) {
                    return searchError(runtime, MonicaBridgeContract.STATUS_UNLOCKED_NEEDED, request, sessionToken, query, limit, caller)
                }
                val metadata = runtime.vaultSession.search(query.orEmpty(), limit)
                val entries = metadata.map { entry ->
                    MonicaBridgeEntry().apply {
                        id = entry.entryId
                        title = entry.title
                        username = entry.username
                        website = entry.website
                        appName = entry.appName
                        sourceLabel = entry.sourceLabel
                    }
                }.toTypedArray()
                val payload = BridgeResponsePayload.Search(entries.toList())
                val envelope = runtime.verifier.signSuccess(
                    MonicaBridgeContract.METHOD_SEARCH,
                    request,
                    params,
                    payload,
                    caller,
                )
                if (!hasServerSignature(envelope)) {
                    runtime.revokeSessions()
                    return searchError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, query, limit, caller)
                }
                BridgeLogger.info(BridgeLogEvent.SEARCH_COMPLETED)
                SearchResult().apply {
                    this.envelope = envelope
                    this.entries = entries
                }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                searchError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, query, limit, caller)
            }
        }

        override fun getEntrySecret(request: SignedRequest?, sessionToken: String?, entryId: String?): SecretResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return secretError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, entryId, null)
            val caller = allowedCaller(runtime)
                ?: return secretError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, entryId, null)
            if (!bridgeEnabled(runtime)) {
                return secretError(runtime, MonicaBridgeContract.STATUS_BRIDGE_DISABLED, request, sessionToken, entryId, caller)
            }
            if (request == null) {
                return secretError(runtime, MonicaBridgeContract.STATUS_DENIED, null, sessionToken, entryId, caller)
            }
            if (lockIfDeviceLocked(runtime)) {
                return secretError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, entryId, caller)
            }
            return try {
                val sessionId = request.sessionId
                if (sessionId == null) {
                    return secretError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, entryId, caller)
                }
                val lookup = runtime.sessionStore.lookupSession(sessionToken, sessionId, caller)
                if (lookup is BridgeSessionValidation.Invalid) {
                    return secretError(runtime, sessionFailureStatus(lookup.reason), request, sessionToken, entryId, caller)
                }
                val ticket = (lookup as BridgeSessionValidation.Active).session
                val pairingStatus = BridgeAuthPolicy.requiredPairingStatus(
                    MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
                    runtime.pairingStore.state(caller, ticket.clientPublicKeyDer),
                )
                if (pairingStatus != null) {
                    runtime.sessionStore.revokeCaller(caller)
                    return secretError(runtime, pairingStatus, request, sessionToken, entryId, caller)
                }
                val params = BridgeRequestParams.GetEntrySecret(sessionToken, entryId)
                val check = runtime.verifier.verify(
                    request = request,
                    actualMethod = MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
                    params = params,
                    caller = caller,
                    clientPublicKeyDer = ticket.clientPublicKeyDer,
                    expectedSessionId = sessionId,
                )
                if (check is BridgeRequestCheck.Invalid) {
                    BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                    return secretError(runtime, check.status, request, sessionToken, entryId, caller)
                }
                if (!MonicaBridgeContract.scopeAllows(ticket.scopeMask, MonicaBridgeContract.SCOPE_REVEAL_SECRET)) {
                    BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                    return secretError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, entryId, caller)
                }
                if (!runtime.rateLimiter.tryAcquire(
                        runtime.callerKey(caller, ticket.clientPublicKeyDer),
                        sessionId,
                        BridgeRateLimitKind.SECRET,
                    )
                ) {
                    return secretError(runtime, MonicaBridgeContract.STATUS_RATE_LIMITED, request, sessionToken, entryId, caller)
                }
                if (!runtime.vaultSession.isUnlocked()) {
                    return secretError(runtime, MonicaBridgeContract.STATUS_UNLOCKED_NEEDED, request, sessionToken, entryId, caller)
                }
                val snapshot = runtime.vaultSession.getSecretSnapshot(entryId.orEmpty())
                when (val secret = snapshot.lookup) {
                    is BridgeSecretLookup.Success -> {
                        // I-3：返回前复核 allowlist/session/配对/vault generation；并发撤销时丢弃明文。
                        val callerStillAllowed = bridgeEnabled(runtime) && allowedCaller(runtime) == caller
                        val sessionStillActive = runtime.sessionStore.validateSession(
                            sessionToken,
                            sessionId,
                            caller,
                            ticket.clientPublicKeyDer,
                        ) is BridgeSessionValidation.Active
                        val pairingStillPaired = runtime.pairingStore.state(caller, ticket.clientPublicKeyDer) ==
                            BridgePairingState.PAIRED
                        val vaultStillUnlocked = runtime.vaultSession.isUnlocked()
                        val generationMatches = runtime.vaultSession.generation() == snapshot.generation
                        if (!BridgeSecretReleaseGuard.canRelease(
                                allowlistStillAllowed = callerStillAllowed,
                                sessionStillActive = sessionStillActive,
                                pairingStillPaired = pairingStillPaired,
                                vaultStillUnlocked = vaultStillUnlocked,
                                generationMatches = generationMatches,
                            )
                        ) {
                            runtime.vaultSession.lock()
                            BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                            return secretError(
                                runtime,
                                MonicaBridgeContract.STATUS_DENIED,
                                request,
                                sessionToken,
                                entryId,
                                caller,
                            )
                        }
                        val payload = BridgeResponsePayload.Secret(entryId, secret.secret)
                        val envelope = runtime.verifier.signSuccess(
                            MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
                            request,
                            params,
                            payload,
                            caller,
                        )
                        if (!hasServerSignature(envelope)) {
                            runtime.revokeSessions()
                            return secretError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, entryId, caller)
                        }
                        BridgeLogger.info(BridgeLogEvent.SECRET_COMPLETED)
                        SecretResult().apply {
                            this.envelope = envelope
                            this.entryId = entryId.orEmpty()
                            this.secret = secret.secret
                        }
                    }
                    BridgeSecretLookup.NotFound -> {
                        BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                        secretError(runtime, MonicaBridgeContract.STATUS_NOT_FOUND, request, sessionToken, entryId, caller)
                    }
                    BridgeSecretLookup.Unavailable -> {
                        BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                        secretError(runtime, MonicaBridgeContract.STATUS_NOT_FOUND, request, sessionToken, entryId, caller)
                    }
                }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                secretError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, entryId, caller)
            }
        }

        override fun closeAuthorization(request: SignedRequest?, sessionToken: String?): CloseResult {
            val runtime = BridgeRuntime.getOrNull(applicationContext)
                ?: return closeError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, null)
            val caller = allowedCaller(runtime)
                ?: return closeError(null, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, null)
            if (!bridgeEnabled(runtime)) {
                return closeError(runtime, MonicaBridgeContract.STATUS_BRIDGE_DISABLED, request, sessionToken, caller)
            }
            if (request == null) {
                return closeError(runtime, MonicaBridgeContract.STATUS_DENIED, null, sessionToken, caller)
            }
            if (lockIfDeviceLocked(runtime)) {
                return closeError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, caller)
            }
            if (!runtime.rateLimiter.tryAcquire(
                    "close|" + runtime.callerKey(caller, ByteArray(0)),
                    null,
                    BridgeRateLimitKind.SENSITIVE,
                )
            ) {
                BridgeLogger.warn(BridgeLogEvent.SENSITIVE_DENIED)
                return closeError(runtime, MonicaBridgeContract.STATUS_RATE_LIMITED, request, sessionToken, caller)
            }
            return try {
                val sessionId = request.sessionId
                if (sessionId == null) {
                    return closeError(runtime, MonicaBridgeContract.STATUS_AUTH_REQUIRED, request, sessionToken, caller)
                }
                val lookup = runtime.sessionStore.lookupSession(sessionToken, sessionId, caller)
                if (lookup is BridgeSessionValidation.Invalid) {
                    return closeError(runtime, sessionFailureStatus(lookup.reason), request, sessionToken, caller)
                }
                val ticket = (lookup as BridgeSessionValidation.Active).session
                val pairingStatus = BridgeAuthPolicy.requiredPairingStatus(
                    MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION,
                    runtime.pairingStore.state(caller, ticket.clientPublicKeyDer),
                )
                if (pairingStatus != null) {
                    runtime.sessionStore.revokeCaller(caller)
                    return closeError(runtime, pairingStatus, request, sessionToken, caller)
                }
                val params = BridgeRequestParams.CloseAuthorization(sessionToken)
                val check = runtime.verifier.verify(
                    request = request,
                    actualMethod = MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION,
                    params = params,
                    caller = caller,
                    clientPublicKeyDer = ticket.clientPublicKeyDer,
                    expectedSessionId = sessionId,
                )
                if (check is BridgeRequestCheck.Invalid) {
                    BridgeLogger.warn(BridgeLogEvent.SESSION_REJECTED)
                    return closeError(runtime, check.status, request, sessionToken, caller)
                }
                val failure = runtime.sessionStore.closeSession(
                    sessionToken,
                    sessionId,
                    caller,
                    ticket.clientPublicKeyDer,
                )
                if (failure != null) {
                    return closeError(runtime, sessionFailureStatus(failure), request, sessionToken, caller)
                }
                runtime.rateLimiter.forgetSession(sessionId)
                runtime.vaultSession.lock()
                val payload = BridgeResponsePayload.Close
                val envelope = runtime.verifier.signSuccess(
                    MonicaBridgeContract.METHOD_CLOSE_AUTHORIZATION,
                    request,
                    params,
                    payload,
                    caller,
                )
                if (!hasServerSignature(envelope)) {
                    runtime.revokeSessions()
                    return closeError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, caller)
                }
                BridgeLogger.info(BridgeLogEvent.SESSION_CLOSED)
                CloseResult().apply { this.envelope = envelope }
            } catch (_: Exception) {
                BridgeLogger.warn(BridgeLogEvent.INTERNAL_ERROR)
                closeError(runtime, MonicaBridgeContract.STATUS_DENIED, request, sessionToken, caller)
            }
        }
    }

    /** 服务端响应签名必须存在且非空；缺失视为签名失败并 fail-closed。 */
    private fun hasServerSignature(envelope: SignedEnvelope): Boolean {
        val signature = envelope.serverSignature
        return signature != null && signature.isNotEmpty()
    }

}
