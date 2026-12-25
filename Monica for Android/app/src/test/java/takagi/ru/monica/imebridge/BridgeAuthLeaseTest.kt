package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** C-2：成功授权后 Activity finish/后台不得锁定 vault；取消/失败路径才锁定。 */
class BridgeAuthLeaseTest {
    private var now = 40_000_000L
    private val mdk = testMdk()
    private val source = FakeBridgeVaultKeySource(mdk)
    private val repository = BridgeCredentialRepository(
        FakeBridgeLocalEntrySource(
            listOf(BridgeLocalMetadataRow(1, "Mail", mdkEncrypt(mdk, "alice"), "mail.example.com", "", "")),
            mapOf(1L to BridgeLocalSecretRow(1, mdkEncrypt(mdk, "s3cret!"))),
        ),
        "Local",
    )

    private fun unlockedSession(): BridgeVaultSession {
        val session = BridgeVaultSession(
            BridgeVaultKeyProvider(source),
            repository,
            nowMs = { now },
        )
        assertEquals(BridgeVaultUnlockResult.SUCCESS, session.unlockWithPassword("correct-master-password"))
        assertTrue(session.isUnlocked())
        return session
    }

    @Test
    fun successfulApprovalKeepsVaultUsableAfterBackgroundUntilTtlOrExplicitLock() {
        val session = unlockedSession()
        val lease = BridgeAuthLease()
        lease.onApprovalPublished(true)

        // 模拟 publishResult(true) 后 finish -> onStop/onDestroy 的后台清理
        lease.lockVaultOnBackgroundIfNeeded(session)
        assertTrue("成功后 Activity 后台不得锁定 vault", session.isUnlocked())
        assertEquals(listOf("1"), session.search("mail", 10).map { it.entryId })
        assertEquals(BridgeSecretLookup.Success("s3cret!"), session.getSecret("1"))

        // 60s TTL 仍生效
        now += MonicaBridgeContract.SESSION_TTL_MS + 1
        assertFalse(session.isUnlocked())
        assertTrue(session.search("mail", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, session.getSecret("1"))
    }

    @Test
    fun successfulApprovalLeavesExplicitCloseAndScreenOffLockPossible() {
        val session = unlockedSession()
        val lease = BridgeAuthLease()
        lease.onApprovalPublished(true)
        lease.lockVaultOnBackgroundIfNeeded(session)
        assertTrue(session.isUnlocked())

        // closeAuthorization / screen-off receiver / allowlist/配对撤销显式调用 lock()
        session.lock()
        assertFalse(session.isUnlocked())
        assertTrue(session.search("mail", 10).isEmpty())
    }

    @Test
    fun cancelledOrFailedApprovalLocksVaultOnBackground() {
        val session = unlockedSession()
        val lease = BridgeAuthLease()
        lease.onApprovalPublished(false)
        lease.lockVaultOnBackgroundIfNeeded(session)
        assertFalse("取消/失败后必须锁定 vault", session.isUnlocked())
        assertTrue(session.search("mail", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, session.getSecret("1"))

        // 未发布任何结果时同样默认锁定（fail-closed）
        val session2 = unlockedSession()
        val lease2 = BridgeAuthLease()
        assertTrue(lease2.shouldLockVaultOnBackground())
        lease2.lockVaultOnBackgroundIfNeeded(session2)
        assertFalse(session2.isUnlocked())
    }
}
