package takagi.ru.monica.imebridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖 C-1 认证绕过修复：API 30+ 永不回退主密码；只有平台认证成功才可 finalize；后台重置。 */
class BridgeAuthControllerTest {
    private fun decision(
        api: Int,
        strong: Boolean,
    ): BridgeAuthDecision = BridgeAuthPolicy.decide(
        apiLevel = api,
        hasSecureLockScreen = true,
        hasStrongBiometric = strong,
        hasMasterPassword = true,
        hasVaultKey = true,
    )

    @Test
    fun api30PlusCancelErrorAndExceptionNeverShowMasterPassword() {
        for (strong in listOf(true, false)) {
            val controller = BridgeAuthController(30, decision(30, strong))
            assertFalse("API 30+ 主密码回退必须关闭", controller.masterPasswordFallbackAvailable)

            assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
            assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthError(userAborted = true))
            assertFalse(controller.canSubmitPassword())
            assertFalse(controller.canFinalize(true, false, false))

            assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
            assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthError(userAborted = false))
            assertFalse(controller.canSubmitPassword())

            assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
            assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthException())
            assertFalse(controller.canSubmitPassword())
            assertFalse(controller.canFinalize(true, false, false))
        }
    }

    @Test
    fun api30PlusRequiresPlatformAuthSuccessBeforeFinalizeAndNeverFallsBackWhenBiometricKeyUnavailable() {
        val controller = BridgeAuthController(34, decision(34, strong = true))
        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertFalse(controller.canFinalize(true, false, false))

        assertEquals(BridgeAuthAction.TRY_BIOMETRIC_KEY, controller.onPlatformAuthSucceeded())
        assertTrue(controller.canFinalize(true, false, false))
        // 平台认证已成功但生物 MDK 不可读：不得回退主密码
        assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onBiometricKeyUnavailable())
        assertFalse(controller.canSubmitPassword())
        assertTrue(controller.canFinalize(true, false, false))
    }

    @Test
    fun api30PlusWithoutStrongBiometricUsesDeviceCredentialOnlyAndNoPassword() {
        val controller = BridgeAuthController(30, decision(30, strong = false))
        assertEquals(setOf(BridgeAuthenticator.DEVICE_CREDENTIAL), decision(30, false).allowedAuthenticators)
        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthError(userAborted = true))
        assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthException())
        assertFalse(controller.canSubmitPassword())
    }

    @Test
    fun api26To29WithoutStrongBiometricUsesMasterPasswordAsPrimaryAuth() {
        val controller = BridgeAuthController(28, decision(28, strong = false))
        assertTrue(controller.masterPasswordFallbackAvailable)
        assertEquals(BridgeAuthAction.SHOW_PASSWORD, controller.begin())
        assertTrue(controller.canSubmitPassword())
        assertTrue(controller.canFinalize(true, false, false))
    }

    @Test
    fun api26To29WithStrongBiometricRetainsMasterPasswordFallback() {
        val controller = BridgeAuthController(28, decision(28, strong = true))
        assertTrue(controller.masterPasswordFallbackAvailable)

        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertFalse(controller.canSubmitPassword())
        assertEquals(BridgeAuthAction.SHOW_PASSWORD, controller.onPlatformAuthError(userAborted = true))
        assertTrue(controller.canSubmitPassword())

        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertEquals(BridgeAuthAction.SHOW_PASSWORD, controller.onPlatformAuthException())
        assertTrue(controller.canSubmitPassword())

        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertEquals(BridgeAuthAction.TRY_BIOMETRIC_KEY, controller.onPlatformAuthSucceeded())
        assertEquals(BridgeAuthAction.SHOW_PASSWORD, controller.onBiometricKeyUnavailable())
        assertTrue(controller.canSubmitPassword())
        assertTrue(controller.canFinalize(true, false, false))
    }

    @Test
    fun finalizeRequiresForegroundAndBackgroundClearsAuthorizationState() {
        val api30 = BridgeAuthController(34, decision(34, strong = true))
        api30.begin()
        api30.onPlatformAuthSucceeded()
        assertTrue(api30.canFinalize(true, false, false))
        assertFalse(api30.canFinalize(false, false, false))
        assertFalse(api30.canFinalize(true, finishing = true, destroyed = false))
        assertFalse(api30.canFinalize(true, finishing = false, destroyed = true))
        api30.onBackground()
        assertFalse(api30.canFinalize(true, false, false))
        assertFalse(api30.platformAuthSucceeded)

        val api28 = BridgeAuthController(28, decision(28, strong = false))
        assertEquals(BridgeAuthAction.SHOW_PASSWORD, api28.begin())
        assertTrue(api28.canFinalize(true, false, false))
        api28.onBackground()
        assertFalse(api28.canSubmitPassword())
        assertFalse(api28.canFinalize(true, false, false))
    }

    @Test
    fun blockedPolicyDeniesEveryAction() {
        val blocked = BridgeAuthPolicy.decide(34, false, true, true, true)
        val controller = BridgeAuthController(34, blocked)
        assertEquals(BridgeAuthAction.DENIED, controller.begin())
        assertFalse(controller.canSubmitPassword())
        assertFalse(controller.canFinalize(true, false, false))
    }
    @Test
    fun api30PlusUserCancellationMapsToErrorActionAndNoPasswordFallback() {
        val controller = BridgeAuthController(30, decision(30, strong = true))
        assertEquals(BridgeAuthAction.LAUNCH_PLATFORM_AUTH, controller.begin())
        assertEquals(BridgeAuthAction.SHOW_ERROR, controller.onPlatformAuthError(userAborted = true))
        assertFalse(controller.canSubmitPassword())
        assertFalse(controller.canFinalize(isForeground = true, isFinishing = false, isDestroyed = false))
    }

}
