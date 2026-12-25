package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖 API 30+ 强生物/设备凭据、API 26–29 强生物/主密码、无安全锁屏/未受保护 vault 的认证矩阵。 */
class BridgeAuthPolicyTest {
    @Test
    fun noSecureLockScreenBlocksRegardlessOfOtherCapabilities() {
        val decision = BridgeAuthPolicy.decide(
            apiLevel = 34,
            hasSecureLockScreen = false,
            hasStrongBiometric = true,
            hasMasterPassword = true,
            hasVaultKey = true,
        )
        assertFalse(decision.allowed)
        assertEquals(BridgeAuthBlockReason.NO_SECURE_LOCK_SCREEN, decision.blockReason)
    }

    @Test
    fun unprotectedVaultBlocksBridge() {
        val noPassword = BridgeAuthPolicy.decide(34, true, true, hasMasterPassword = false, hasVaultKey = false)
        assertFalse(noPassword.allowed)
        assertEquals(BridgeAuthBlockReason.VAULT_NOT_PROTECTED, noPassword.blockReason)

        val noKey = BridgeAuthPolicy.decide(34, true, true, hasMasterPassword = true, hasVaultKey = false)
        assertFalse(noKey.allowed)
        assertEquals(BridgeAuthBlockReason.VAULT_NOT_PROTECTED, noKey.blockReason)
    }

    @Test
    fun api30PlusUsesStrongBiometricOrDeviceCredential() {
        val withBiometric = BridgeAuthPolicy.decide(34, true, true, true, true)
        assertTrue(withBiometric.allowed)
        assertTrue(withBiometric.platformAuthRequired)
        assertEquals(
            setOf(BridgeAuthenticator.BIOMETRIC_STRONG, BridgeAuthenticator.DEVICE_CREDENTIAL),
            withBiometric.allowedAuthenticators,
        )
        assertFalse("API 30+ 不得回退主密码", withBiometric.masterPasswordAllowed)
        assertNull(withBiometric.blockReason)

        val deviceCredentialOnly = BridgeAuthPolicy.decide(30, true, hasStrongBiometric = false, true, true)
        assertTrue(deviceCredentialOnly.allowed)
        assertTrue(deviceCredentialOnly.platformAuthRequired)
        assertEquals(setOf(BridgeAuthenticator.DEVICE_CREDENTIAL), deviceCredentialOnly.allowedAuthenticators)
        assertFalse("仅设备凭据也不得回退主密码", deviceCredentialOnly.masterPasswordAllowed)
    }

    @Test
    fun api26To29UsesStrongBiometricOrMasterPassword() {
        val biometric = BridgeAuthPolicy.decide(28, true, hasStrongBiometric = true, true, true)
        assertTrue(biometric.allowed)
        assertTrue(biometric.platformAuthRequired)
        assertEquals(setOf(BridgeAuthenticator.BIOMETRIC_STRONG), biometric.allowedAuthenticators)
        assertTrue(biometric.masterPasswordAllowed)

        val passwordOnly = BridgeAuthPolicy.decide(28, true, hasStrongBiometric = false, true, true)
        assertTrue(passwordOnly.allowed)
        assertFalse(passwordOnly.platformAuthRequired)
        assertTrue(passwordOnly.allowedAuthenticators.isEmpty())
        assertTrue(passwordOnly.masterPasswordAllowed)
    }

    @Test
    fun apiBelowMinimumIsBlocked() {
        val decision = BridgeAuthPolicy.decide(25, true, true, true, true)
        assertFalse(decision.allowed)
        assertEquals(BridgeAuthBlockReason.NO_AVAILABLE_AUTHENTICATION, decision.blockReason)
    }

    @Test
    fun pairingGatesSensitiveMethodsButAllowsAuthorizationWhilePending() {
        assertNull(
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                BridgePairingState.PENDING_PAIRING,
            )
        )
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_SEARCH,
                BridgePairingState.PENDING_PAIRING,
            ),
        )
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_GET_AUTHORIZATION_STATE,
                BridgePairingState.PENDING_PAIRING,
            ),
        )
        assertNull(
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_GET_ENTRY_SECRET,
                BridgePairingState.PAIRED,
            )
        )
        assertEquals(
            MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(
                MonicaBridgeContract.METHOD_REQUEST_AUTHORIZATION,
                BridgePairingState.UNPAIRED,
            ),
        )
    }
}

/** 覆盖 bridge 进程维护门禁的纯函数判定。 */
class BridgeMaintenanceGuardTest {
    @Test
    fun bridgeProcessIsRecognizedAndSkipsMaintenance() {
        assertTrue(BridgeMaintenanceGuard.isBridgeProcessName("takagi.ru.monica:bridge"))
        assertTrue(BridgeMaintenanceGuard.isBridgeProcessName(":bridge"))
        assertFalse(BridgeMaintenanceGuard.shouldRunMaintenance("takagi.ru.monica:bridge"))
    }

    @Test
    fun mainAndImeProcessesKeepMaintenance() {
        for (name in listOf("takagi.ru.monica", "takagi.ru.monica:ime", "takagi.ru.monica:remote", null, "")) {
            assertFalse("unexpected bridge process: $name", BridgeMaintenanceGuard.isBridgeProcessName(name))
            assertTrue(BridgeMaintenanceGuard.shouldRunMaintenance(name))
        }
    }
}
