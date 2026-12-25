package takagi.ru.monica.imebridge

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖首次确认登记、provisional 拒绝敏感方法、公钥变化、撤销与 server 身份变化。 */
class BridgePairingStoreTest {
    private val caller = testCaller()
    private val firstKey = testKeyPair()
    private val secondKey = testKeyPair()
    private val serverFingerprint = "ab".repeat(32)

    private fun tempFile(): File = Files.createTempFile("bridge-pairing", ".properties").toFile().apply {
        deleteOnExit()
    }

    private fun store(file: File = tempFile(), fingerprint: String = serverFingerprint): BridgePairingStore =
        BridgePairingStore(BridgePairingFileStorage(file), fingerprint)

    @Test
    fun startsUnpairedAndObserveOnlyRegistersProvisionalKey() {
        val pairing = store()
        assertEquals(BridgePairingState.UNPAIRED, pairing.state(caller, firstKey.publicKeyDer))
        assertFalse(pairing.isPaired(caller, firstKey.publicKeyDer))

        assertEquals(BridgePairingState.PENDING_PAIRING, pairing.observe(caller, firstKey.publicKeyDer))
        assertEquals(BridgePairingState.PENDING_PAIRING, pairing.state(caller, firstKey.publicKeyDer))
        assertFalse(pairing.isPaired(caller, firstKey.publicKeyDer))
        // 未确认前不能访问敏感方法
        assertEquals(
            dev.monicabridge.api.MonicaBridgeContract.STATUS_PAIRING_REQUIRED,
            BridgeAuthPolicy.requiredPairingStatus(
                dev.monicabridge.api.MonicaBridgeContract.METHOD_SEARCH,
                BridgePairingState.PENDING_PAIRING,
            ),
        )
    }

    @Test
    fun confirmPairingUpgradesKeyAndPersistsAcrossInstances() {
        val file = tempFile()
        val pairing = store(file)
        pairing.observe(caller, firstKey.publicKeyDer)
        pairing.confirmPairing(caller, firstKey.publicKeyDer)
        assertEquals(BridgePairingState.PAIRED, pairing.state(caller, firstKey.publicKeyDer))
        assertTrue(pairing.isPaired(caller, firstKey.publicKeyDer))
        // observe 已配对公钥保持 PAIRED
        assertEquals(BridgePairingState.PAIRED, pairing.observe(caller, firstKey.publicKeyDer))

        val reopened = store(file)
        assertEquals(BridgePairingState.PAIRED, reopened.state(caller, firstKey.publicKeyDer))
        assertEquals(BridgePairingState.UNPAIRED, reopened.state(caller, secondKey.publicKeyDer))
    }

    @Test
    fun publicKeyChangeRequiresRepairingAndDoesNotSilentlyTrust() {
        val pairing = store()
        pairing.observe(caller, firstKey.publicKeyDer)
        pairing.confirmPairing(caller, firstKey.publicKeyDer)

        // 新公钥只进入 provisional，原配对不被静默替换
        assertEquals(BridgePairingState.PENDING_PAIRING, pairing.observe(caller, secondKey.publicKeyDer))
        assertEquals(BridgePairingState.PENDING_PAIRING, pairing.state(caller, secondKey.publicKeyDer))
        assertEquals(BridgePairingState.PAIRED, pairing.state(caller, firstKey.publicKeyDer))

        pairing.confirmPairing(caller, secondKey.publicKeyDer)
        assertEquals(BridgePairingState.PAIRED, pairing.state(caller, secondKey.publicKeyDer))
        assertEquals(BridgePairingState.UNPAIRED, pairing.state(caller, firstKey.publicKeyDer))
    }

    @Test
    fun revokeRemovesPairingAndProvisionalKey() {
        val pairing = store()
        pairing.observe(caller, firstKey.publicKeyDer)
        pairing.confirmPairing(caller, firstKey.publicKeyDer)
        pairing.observe(caller, secondKey.publicKeyDer)
        pairing.revoke(caller)
        assertEquals(BridgePairingState.UNPAIRED, pairing.state(caller, firstKey.publicKeyDer))
        assertEquals(BridgePairingState.UNPAIRED, pairing.state(caller, secondKey.publicKeyDer))
    }

    @Test
    fun serverIdentityKeyChangeInvalidatesExistingPairing() {
        val file = tempFile()
        val pairing = store(file)
        pairing.observe(caller, firstKey.publicKeyDer)
        pairing.confirmPairing(caller, firstKey.publicKeyDer)
        assertEquals(BridgePairingState.PAIRED, pairing.state(caller, firstKey.publicKeyDer))

        val changedServer = store(file, fingerprint = "cd".repeat(32))
        assertEquals(BridgePairingState.UNPAIRED, changedServer.state(caller, firstKey.publicKeyDer))
        assertEquals(BridgePairingState.PENDING_PAIRING, changedServer.observe(caller, firstKey.publicKeyDer))
        changedServer.confirmPairing(caller, firstKey.publicKeyDer)
        assertEquals(BridgePairingState.PAIRED, changedServer.state(caller, firstKey.publicKeyDer))
    }

    @Test
    fun publicKeyFingerprintIsSha256HexOfEncodedKey() {
        val pairing = store()
        assertEquals(firstKey.fingerprintHex, pairing.publicKeyFingerprint(firstKey.publicKeyDer))
        assertEquals(64, pairing.publicKeyFingerprint(firstKey.publicKeyDer).length)
    }
    @Test
    fun storageListsPairedClientsAndRevokesCallerRecordsForSettingsPage() {
        val file = tempFile()
        val store = store(file)
        store.confirmPairing(caller, firstKey.publicKeyDer)
        store.observe(caller, secondKey.publicKeyDer)
        val storage = BridgePairingFileStorage(file)
        val callerKey = store.callerKey(caller)
        assertTrue(storage.listPaired().containsKey(callerKey))
        assertTrue(storage.listPending().containsKey(callerKey))

        storage.removeCaller(callerKey)
        assertFalse(storage.listPaired().containsKey(callerKey))
        assertFalse(storage.listPending().containsKey(callerKey))
        assertEquals(BridgePairingState.UNPAIRED, store.state(caller, firstKey.publicKeyDer))
    }

}
