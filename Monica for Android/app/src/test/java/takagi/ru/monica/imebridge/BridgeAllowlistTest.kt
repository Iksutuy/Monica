package takagi.ru.monica.imebridge

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖白名单默认关闭、UID/包名/唯一签名证书校验、移除与持久化。 */
class BridgeAllowlistTest {
    private val callerPackage = "org.fcitx.fcitx5.android"
    private val callerUid = 10123
    private val certBytes = ByteArray(32) { (it + 1).toByte() }
    private val certHex = BridgeCryptoUtils.hex(certBytes)

    private fun tempFile(): File = Files.createTempFile("bridge-allowlist", ".properties").toFile().apply {
        deleteOnExit()
    }

    private fun resolver(
        signers: Map<String, BridgeSignerResolution> = mapOf(callerPackage to BridgeSignerResolution.Exact(certBytes)),
        packages: Map<Int, List<String>> = mapOf(callerUid to listOf(callerPackage)),
    ) = FakeBridgeCallerResolver(packagesByUid = packages, signers = signers)

    @Test
    fun defaultsToDisabledAndEmptyAllowlist() {
        val store = BridgeConfigStore(tempFile())
        val allowlist = BridgeAllowlist(store, resolver())
        assertFalse(allowlist.isEnabled())
        assertTrue(allowlist.entries().isEmpty())
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.NOT_ALLOWLISTED),
            allowlist.verifyCaller(callerUid),
        )
    }

    @Test
    fun allowsOnlyExactPackageAndCurrentSignerCertificate() {
        val file = tempFile()
        val allowlist = BridgeAllowlist(BridgeConfigStore(file), resolver())
        assertTrue(allowlist.addEntry(callerPackage, certHex))
        allowlist.setEnabled(true)

        val decision = allowlist.verifyCaller(callerUid)
        assertTrue(decision is BridgeAllowlistDecision.Allowed)
        val caller = (decision as BridgeAllowlistDecision.Allowed).caller
        assertEquals(callerPackage, caller.packageName)
        assertEquals(callerUid, caller.uid)
        assertEquals(certHex, BridgeCryptoUtils.hex(caller.certificateSha256))

        // 重新打开配置（模拟主进程写入、bridge 进程读取）仍能校验通过
        val reopened = BridgeAllowlist(BridgeConfigStore(file), resolver())
        assertTrue(reopened.isEnabled())
        assertTrue(reopened.verifyCaller(callerUid) is BridgeAllowlistDecision.Allowed)
    }

    @Test
    fun rejectsMissingUidUnknownPackageAndUnlistedPackage() {
        val allowlist = BridgeAllowlist(BridgeConfigStore(tempFile()), resolver())
        allowlist.addEntry(callerPackage, certHex)
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.INVALID_UID),
            allowlist.verifyCaller(-1),
        )
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.NO_PACKAGE_FOR_UID),
            allowlist.verifyCaller(9999),
        )
        val other = BridgeAllowlist(BridgeConfigStore(tempFile()), resolver())
        other.addEntry("com.example.other", certHex)
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.NOT_ALLOWLISTED),
            other.verifyCaller(callerUid),
        )
    }

    @Test
    fun rejectsWrongCertificateEmptySignerAndMultipleSigners() {
        val wrongCert = ByteArray(32) { 0x7F }
        val mismatch = BridgeAllowlist(
            BridgeConfigStore(tempFile()),
            resolver(signers = mapOf(callerPackage to BridgeSignerResolution.Exact(wrongCert))),
        )
        mismatch.addEntry(callerPackage, certHex)
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.SIGNATURE_MISMATCH),
            mismatch.verifyCaller(callerUid),
        )

        val missing = BridgeAllowlist(
            BridgeConfigStore(tempFile()),
            resolver(signers = mapOf(callerPackage to BridgeSignerResolution.Missing)),
        )
        missing.addEntry(callerPackage, certHex)
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.NO_SIGNER),
            missing.verifyCaller(callerUid),
        )

        val multiple = BridgeAllowlist(
            BridgeConfigStore(tempFile()),
            resolver(signers = mapOf(callerPackage to BridgeSignerResolution.Multiple)),
        )
        multiple.addEntry(callerPackage, certHex)
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.MULTIPLE_SIGNERS),
            multiple.verifyCaller(callerUid),
        )
    }

    @Test
    fun removeEntryRevokesAccessAndRejectsInvalidInput() {
        val allowlist = BridgeAllowlist(BridgeConfigStore(tempFile()), resolver())
        assertFalse(allowlist.addEntry("", certHex))
        assertFalse(allowlist.addEntry(callerPackage, "not-a-cert"))
        assertTrue(allowlist.addEntry(callerPackage, certHex))
        assertTrue(allowlist.removeEntry(callerPackage))
        assertFalse(allowlist.removeEntry(callerPackage))
        assertEquals(
            BridgeAllowlistDecision.Denied(BridgeDenyReason.NOT_ALLOWLISTED),
            allowlist.verifyCaller(callerUid),
        )
    }

    @Test
    fun signerSetPolicyRejectsEmptyAndMultipleSigners() {
        val single = BridgeSignerSetPolicy.resolve(listOf(certBytes))
        assertTrue(single is BridgeSignerResolution.Exact)
        assertEquals(
            BridgeCryptoUtils.hex(BridgeCryptoUtils.sha256(certBytes)),
            BridgeCryptoUtils.hex((single as BridgeSignerResolution.Exact).certificateSha256),
        )

        assertEquals(BridgeSignerResolution.Missing, BridgeSignerSetPolicy.resolve(emptyList()))
        assertEquals(BridgeSignerResolution.Missing, BridgeSignerSetPolicy.resolve(listOf(null)))
        assertEquals(BridgeSignerResolution.Missing, BridgeSignerSetPolicy.resolve(listOf(ByteArray(0))))
        assertEquals(
            BridgeSignerResolution.Multiple,
            BridgeSignerSetPolicy.resolve(listOf(certBytes, ByteArray(32) { 0x44 })),
        )
        // 长度 2 但含空证书仍必须按多签名/异常拒绝，不能降级为单签名。
        assertEquals(
            BridgeSignerResolution.Multiple,
            BridgeSignerSetPolicy.resolve(listOf(certBytes, null)),
        )
    }
}
