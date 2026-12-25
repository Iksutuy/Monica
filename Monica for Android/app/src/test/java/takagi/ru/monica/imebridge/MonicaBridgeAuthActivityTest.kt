package takagi.ru.monica.imebridge

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.Looper
import android.app.KeyguardManager
import android.view.ViewGroup
import android.view.WindowManager
import androidx.biometric.BiometricPrompt as AndroidXBiometricPrompt
import androidx.compose.runtime.State
import dev.monicabridge.api.BridgeCallerIdentity
import dev.monicabridge.api.MonicaBridgeContract
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowKeyguardManager
import org.robolectric.shadows.ShadowPackageManager
import takagi.ru.monica.R

/**
 * I-6 Activity 级 Robolectric 测试（受控 runtime，无真机）：
 * - 无效/过期/已消费 token、错误调用方、token 启动限速：不渲染 UI；
 * - 真实 BiometricPrompt 回调：成功 publishResult(true) → finish → onStop/onDestroy 后
 *   controlled runtime 仍可搜索/取 secret；API30+ 取消 → 错误 UI 状态、不显示密码回退。
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [32], application = android.app.Application::class)
class MonicaBridgeAuthActivityTest {
    private var now = 60_000_000L
    private val app: android.app.Application get() = RuntimeEnvironment.getApplication()
    private val callerPackage = "org.fcitx.fcitx5.android"
    private val callerUid = 10086
    private val certBytes = ByteArray(64) { (0x40 + it).toByte() }
    private val certSha = MessageDigest.getInstance("SHA-256").digest(certBytes)
    private val caller: BridgeCallerIdentity by lazy {
        BridgeCallerIdentity(callerUid, callerPackage, certSha.copyOf())
    }
    private val otherCaller = BridgeCallerIdentity(
        uid = callerUid + 1,
        packageName = "org.example.other",
        certificateSha256 = ByteArray(MonicaBridgeContract.CERT_SHA256_BYTES) { 0x33 },
    )
    private val clientKeys = testKeyPair()
    private val serverKeys = testKeyPair()
    private val mdk = testMdk()
    private val handshakeId = "h".repeat(32)
    private fun tempFile(): File = Files.createTempFile("auth-activity-pairing", ".properties").toFile().apply {
        deleteOnExit()
    }
    private lateinit var runtime: BridgeRuntime.Runtime
    private lateinit var pairingStore: BridgePairingStore
    private lateinit var sessionStore: BridgeSessionStore

    @Before
    fun setUp() {
        val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val keyguardShadow = Shadow.extract(keyguard) as ShadowKeyguardManager
        keyguardShadow.setIsDeviceSecure(true)
        keyguardShadow.setIsKeyguardSecure(true)
        keyguardShadow.setKeyguardLocked(false)
        val packageManager = app.packageManager
        val packageInfo = PackageInfo().apply {
            packageName = callerPackage
            applicationInfo = ApplicationInfo().apply {
                packageName = callerPackage
                uid = callerUid
            }
        }
        (Shadow.extract(packageManager) as ShadowPackageManager).installPackage(packageInfo)

        val resolver = FakeBridgeCallerResolver(
            packagesByUid = mapOf(callerUid to listOf(callerPackage)),
            signers = mapOf(callerPackage to BridgeSignerResolution.Exact(certBytes)),
        )
        val allowlist = BridgeAllowlist(BridgeConfigStore(tempFile()), resolver)
        assertTrue(allowlist.addEntry(callerPackage, BridgeCryptoUtils.hex(certSha)))
        allowlist.setEnabled(true)
        pairingStore = BridgePairingStore(BridgePairingFileStorage(tempFile()), serverKeys.fingerprintHex)
        sessionStore = BridgeSessionStore(nowMs = { now })
        val replayCache = BridgeReplayCache(nowMs = { now })
        val rateLimiter = BridgeRateLimiter(nowMs = { now })
        val identityManager = signingIdentityManager(serverKeys)
        val serverIdentity = testServerIdentity()
        val handshakeManager = BridgeHandshakeManager(
            identityManager = identityManager,
            serverIdentity = serverIdentity,
            pairingStore = pairingStore,
            nowMs = { now },
        )
        val repository = BridgeCredentialRepository(
            FakeBridgeLocalEntrySource(
                listOf(BridgeLocalMetadataRow(1, "Mail", mdkEncrypt(mdk, "alice"), "mail.example.com", "", "")),
                mapOf(1L to BridgeLocalSecretRow(1, mdkEncrypt(mdk, "s3cret!"))),
            ),
            "Local",
        )
        val vaultSession = BridgeVaultSession(
            BridgeVaultKeyProvider(FakeBridgeVaultKeySource(mdk)),
            repository,
            nowMs = { now },
        )
        runtime = BridgeRuntime.Runtime(
            appContext = app,
            allowlist = allowlist,
            pairingStore = pairingStore,
            identityManager = identityManager,
            handshakeManager = handshakeManager,
            sessionStore = sessionStore,
            replayCache = replayCache,
            rateLimiter = rateLimiter,
            vaultSession = vaultSession,
            verifier = BridgeSignedRequestVerifier(identityManager, serverIdentity, replayCache, nowMs = { now }),
            serverIdentity = serverIdentity,
            repository = repository,
        )
        BridgeRuntime.installForTest(runtime)
    }

    @After
    fun tearDown() {
        runtime.vaultSession.lock()
        BridgeRuntime.installForTest(null)
    }

    private fun issueToken(caller: BridgeCallerIdentity = this.caller): String =
        sessionStore.issueAuthToken(
            handshakeId,
            caller,
            clientKeys.publicKeyDer,
            MonicaBridgeContract.SCOPE_ALL,
        )!!.authToken

    private fun launch(
        token: String?,
        callingPackage: String? = callerPackage,
    ): org.robolectric.android.controller.ActivityController<MonicaBridgeAuthActivity> {
        val intent = Intent(app, MonicaBridgeAuthActivity::class.java)
            .setAction(MonicaBridgeContract.ACTION_AUTHORIZE)
        if (token != null) intent.putExtra(MonicaBridgeContract.EXTRA_AUTH_TOKEN, token)
        val controller = Robolectric.buildActivity(MonicaBridgeAuthActivity::class.java, intent)
        val activity = controller.get()
        shadowOf(activity).setCallingPackage(callingPackage ?: "")
        controller.setup()
        return controller
    }

    private fun awaitCondition(timeoutMs: Long = 5_000, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            if (condition()) return
            Thread.sleep(20)
        }
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("condition not met within ${timeoutMs}ms", condition())
    }

    private fun contentChildCount(activity: Activity): Int =
        activity.findViewById<ViewGroup>(android.R.id.content)?.childCount ?: 0

    private fun invokeOnConfirmClicked(activity: MonicaBridgeAuthActivity) {
        val method = MonicaBridgeAuthActivity::class.java.getDeclaredMethod("onConfirmClicked")
        method.isAccessible = true
        method.invoke(activity)
    }

    private fun platformAuthCallback(activity: MonicaBridgeAuthActivity): AndroidXBiometricPrompt.AuthenticationCallback? {
        val field = MonicaBridgeAuthActivity::class.java
            .getDeclaredField("platformAuthCallback")
            .apply { isAccessible = true }
        return field.get(activity) as? AndroidXBiometricPrompt.AuthenticationCallback
    }

    private fun authenticationResult(): AndroidXBiometricPrompt.AuthenticationResult {
        val cls = AndroidXBiometricPrompt.AuthenticationResult::class.java
        val ctor = cls.declaredConstructors.firstOrNull { it.parameterCount == 2 }
            ?: error("AuthenticationResult constructor not found")
        ctor.isAccessible = true
        return runCatching {
            ctor.newInstance(null, 0) as AndroidXBiometricPrompt.AuthenticationResult
        }.getOrElse {
            val unsafeClass = Class.forName("sun.misc.Unsafe")
            val unsafe = unsafeClass.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null)
            unsafeClass.getMethod("allocateInstance", Class::class.java)
                .invoke(unsafe, cls) as AndroidXBiometricPrompt.AuthenticationResult
        }
    }

    private fun composeStateValue(activity: MonicaBridgeAuthActivity, fieldName: String): Any? {
        val field = MonicaBridgeAuthActivity::class.java
            .getDeclaredField(fieldName + "\$delegate")
            .apply { isAccessible = true }
        val state = field.get(activity) as? State<*>
        return state?.value
    }

    @Test
    fun invalidTokenFinishesWithoutRenderingContentAndSetsHardeningFlags() {
        val controller = launch("mib1.auth.invalid-token")
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue("无效 token 必须立即 finish", activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        assertTrue(
            "FLAG_SECURE 必须设置",
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
        )
        assertTrue("decorView 必须开启防遮挡触摸过滤", activity.window.decorView.filterTouchesWhenObscured)
        controller.destroy()
    }

    @Test
    fun missingCallingPackageFinishesWithoutRenderingContent() {
        val controller = launch(token = issueToken(), callingPackage = null)
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue(activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        controller.destroy()
    }

    @Test
    fun expiredTokenFinishesWithoutRenderingContent() {
        val token = issueToken()
        now += MonicaBridgeContract.AUTH_TOKEN_TTL_MS + 1
        val controller = launch(token)
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue("过期 token 必须被拒绝并 finish", activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        controller.destroy()
    }

    @Test
    fun consumedTokenFinishesWithoutRenderingContent() {
        val token = issueToken()
        assertEquals(
            null,
            sessionStore.markAuthorized(token, caller, clientKeys.publicKeyDer, handshakeId, MonicaBridgeContract.SCOPE_ALL),
        )
        assertTrue(
            sessionStore.exchange(token, caller, clientKeys.publicKeyDer, handshakeId, MonicaBridgeContract.SCOPE_ALL)
                is BridgeExchangeOutcome.Success,
        )
        val controller = launch(token)
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue("已消费 token 必须被拒绝并 finish", activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        controller.destroy()
    }

    @Test
    fun wrongCallerTokenFinishesWithoutRenderingContent() {
        // 启动方是白名单内的 caller，但 token 绑定到 otherCaller → 绑定校验失败，不渲染。
        val otherToken = issueToken(otherCaller)
        val controller = launch(otherToken, callingPackage = callerPackage)
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue(activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        controller.destroy()
    }

    @Test
    fun authLaunchTokenRateLimitRejectsBeforeRendering() {
        val key = "auth-launch|$callerPackage"
        repeat(MonicaBridgeContract.MAX_SENSITIVE_CALLS_PER_WINDOW) {
            assertTrue(runtime.rateLimiter.tryAcquire(key, null, BridgeRateLimitKind.SENSITIVE))
        }
        val controller = launch(issueToken())
        val activity = controller.get()
        awaitCondition { activity.isFinishing }
        assertTrue("超过 token 启动限速必须拒绝并 finish", activity.isFinishing)
        assertEquals(0, contentChildCount(activity))
        controller.destroy()
    }

    @Test
    fun successfulPlatformAuthCallbackKeepsVaultSearchableAfterActivityDestroy() {
        val token = issueToken()
        assertEquals(callerUid, app.packageManager.getPackageUid(callerPackage, 0))
        assertTrue(runtime.allowlist.verifyCaller(callerUid) is BridgeAllowlistDecision.Allowed)
        val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assertFalse("keyguard must be unlocked", keyguard.isKeyguardLocked)
        assertTrue("device must be secure", keyguard.isDeviceSecure)
        assertTrue("vault must be protected", runtime.vaultSession.isVaultProtected())
        assertTrue(
            sessionStore.validateForLaunch(
                token,
                callerPackage,
                BridgeCryptoUtils.hex(caller.certificateSha256),
            ) is BridgeAuthTokenLookup.Valid,
        )
        val controller = launch(token)
        val activity = controller.get()
        awaitCondition { contentChildCount(activity) > 0 || activity.isFinishing }
        assertFalse("valid token launch must not be rejected", activity.isFinishing)
        assertTrue("valid token must render Compose content", contentChildCount(activity) > 0)

        invokeOnConfirmClicked(activity)
        awaitCondition { platformAuthCallback(activity) != null }
        platformAuthCallback(activity)!!.onAuthenticationSucceeded(authenticationResult())
        awaitCondition { activity.isFinishing }

        // 成功 publishResult(true) 后 finish → onStop/onDestroy（真实生命周期回调）
        controller.pause().stop().destroy()
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue("成功授权 finish/onStop/onDestroy 后 vault 必须仍解锁", runtime.vaultSession.isUnlocked())
        assertEquals(listOf("1"), runtime.vaultSession.search("mail", 10).map { it.entryId })
        assertEquals(BridgeSecretLookup.Success("s3cret!"), runtime.vaultSession.getSecret("1"))
        assertEquals(BridgePairingState.PAIRED, pairingStore.state(caller, clientKeys.publicKeyDer))
    }

    @Test
    fun api30PlusPlatformAuthCancellationShowsErrorUiWithoutPasswordFallback() {
        val controller = launch(issueToken())
        val activity = controller.get()
        awaitCondition { contentChildCount(activity) > 0 || activity.isFinishing }
        assertFalse("valid token launch must not be rejected", activity.isFinishing)
        assertTrue("valid token must render Compose content", contentChildCount(activity) > 0)

        invokeOnConfirmClicked(activity)
        awaitCondition { platformAuthCallback(activity) != null }
        platformAuthCallback(activity)!!.onAuthenticationError(
            AndroidXBiometricPrompt.ERROR_USER_CANCELED,
            "cancelled",
        )
        awaitCondition {
            composeStateValue(activity, "errorRes") == R.string.ime_bridge_auth_error_unavailable
        }
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(
            R.string.ime_bridge_auth_error_unavailable,
            composeStateValue(activity, "errorRes"),
        )
        assertEquals(false, composeStateValue(activity, "passwordVisible"))
        assertFalse("API30+ 取消不得 finish 成功结果", activity.isFinishing)
        assertFalse("取消后 vault 必须保持锁定", runtime.vaultSession.isUnlocked())
        controller.pause().stop().destroy()
    }
}
