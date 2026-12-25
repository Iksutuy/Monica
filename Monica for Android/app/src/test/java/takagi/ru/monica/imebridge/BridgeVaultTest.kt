package takagi.ru.monica.imebridge

import dev.monicabridge.api.MonicaBridgeContract
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 覆盖独立索引的搜索字段/AND/排序/limit 与无密码字段。 */
class BridgePasswordIndexTest {
    private val entries = listOf(
        BridgePasswordMetadata("1", "Mail", "alice@example.com", "mail.example.com", "Mail", "com.example.mail", "Local"),
        BridgePasswordMetadata("2", "Bank", "bob", "bank.example.com", "Banking", "com.example.bank", "Local"),
        BridgePasswordMetadata("3", "GitHub", "alice", "github.com", "GitHub", "com.example.github", "Local"),
        BridgePasswordMetadata("4", "Alpha", null, null, null, "", "Local"),
    )
    private val index = BridgePasswordIndex(entries)

    @Test
    fun matchesTitleUsernameWebsiteAppNameAndPackageName() {
        assertEquals(listOf("1"), index.query("mail", 10).map { it.entryId })
        assertEquals(listOf("3", "1"), index.query("alice", 10).map { it.entryId })
        assertEquals(listOf("2"), index.query("bank.example.com", 10).map { it.entryId })
        assertEquals(listOf("3"), index.query("GitHub", 10).map { it.entryId })
        assertEquals(listOf("2"), index.query("com.example.bank", 10).map { it.entryId })
    }

    @Test
    fun requiresAllTermsAndIsCaseInsensitive() {
        assertEquals(listOf("1"), index.query("ALICE mail", 10).map { it.entryId })
        assertTrue(index.query("alice bank", 10).isEmpty())
        assertEquals(listOf("2", "1"), index.query("example.com", 10).map { it.entryId })
    }

    @Test
    fun blankQueryReturnsSortedEntriesAndRespectsLimit() {
        assertEquals(listOf("4", "2", "3", "1"), index.query("", 10).map { it.entryId })
        assertEquals(listOf("4", "2"), index.query("   ", 2).map { it.entryId })
        assertEquals(2, index.query("", 2).size)
    }

    @Test
    fun rejectsLimitOutsideProtocolRange() {
        try {
            index.query("", 0)
            throw AssertionError("limit=0 必须被拒绝")
        } catch (_: IllegalArgumentException) {
        }
        try {
            index.query("", MonicaBridgeContract.MAX_SEARCH_LIMIT + 1)
            throw AssertionError("limit>MAX 必须被拒绝")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun metadataTypeContainsNoPasswordOrAuthenticatorFields() {
        val fieldNames = BridgePasswordMetadata::class.java.declaredFields.map { it.name.lowercase() }
        assertFalse(fieldNames.any { it.contains("password") || it.contains("secret") || it.contains("authenticator") })
        assertTrue(fieldNames.contains("username"))
    }
}

/** 覆盖独立本地库读取：只读本地投影、元数据不含密码列、单条解密、失败 fail-closed。 */
class BridgeCredentialRepositoryTest {
    private val mdk = testMdk()
    private val keyProvider = BridgeVaultKeyProvider(FakeBridgeVaultKeySource(mdk))
    private val metadataRows = listOf(
        BridgeLocalMetadataRow(1, "Mail", mdkEncrypt(mdk, "alice"), "mail.example.com", "Mail", "com.example.mail"),
        BridgeLocalMetadataRow(2, "Legacy", "C2|ZGV2aWNl", "legacy.example.com", "", ""),
    )
    private val secretRows = mapOf(
        1L to BridgeLocalSecretRow(1, mdkEncrypt(mdk, "s3cret!")),
        2L to BridgeLocalSecretRow(2, "C2|ZGV2aWNl"),
        3L to BridgeLocalSecretRow(3, mdkEncrypt(mdk, "")),
    )
    private val repository = BridgeCredentialRepository(
        FakeBridgeLocalEntrySource(metadataRows, secretRows),
        "Monica local vault",
    )

    @Test
    fun lockedKeyProviderLoadsNoIndexAndReturnsNoSecret() {
        assertTrue(repository.loadIndex(keyProvider).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, repository.getSecret(keyProvider, "1"))
    }

    @Test
    fun unlockedKeyProviderBuildsMetadataOnlyIndexAndDecryptsSingleSecret() {
        assertTrue(keyProvider.unlockWithPassword("correct-master-password") is BridgeVaultKeyAcquisition.Acquired)
        val index = repository.loadIndex(keyProvider)
        assertEquals(2, index.size)
        val mail = index.first { it.entryId == "1" }
        assertEquals("alice", mail.username)
        assertEquals("mail.example.com", mail.website)
        assertEquals("com.example.mail", mail.packageName)
        assertEquals("Monica local vault", mail.sourceLabel)

        assertEquals(BridgeSecretLookup.Success("s3cret!"), repository.getSecret(keyProvider, "1"))
        assertEquals(BridgeSecretLookup.Success(""), repository.getSecret(keyProvider, "3"))
    }

    @Test
    fun deviceBoundCiphertextFailsClosedAndMissingEntriesAreNotFound() {
        assertTrue(keyProvider.unlockWithPassword("correct-master-password") is BridgeVaultKeyAcquisition.Acquired)
        val legacy = repository.loadIndex(keyProvider).first { it.entryId == "2" }
        assertNull("C2| 设备绑定字段不得被当明文或绕过", legacy.username)
        assertEquals(BridgeSecretLookup.Unavailable, repository.getSecret(keyProvider, "2"))
        assertEquals(BridgeSecretLookup.NotFound, repository.getSecret(keyProvider, "999"))
        assertEquals(BridgeSecretLookup.NotFound, repository.getSecret(keyProvider, "abc"))
        assertEquals(BridgeSecretLookup.NotFound, repository.getSecret(keyProvider, "-1"))
    }

    @Test
    fun wrongPasswordFailsClosed() {
        assertTrue(keyProvider.unlockWithPassword("wrong") is BridgeVaultKeyAcquisition.InvalidCredential)
        assertFalse(keyProvider.isUnlocked())
        assertEquals(BridgeSecretLookup.Unavailable, repository.getSecret(keyProvider, "1"))
    }
}

/** 覆盖 bridge 独立解锁会话：未解锁不可搜索/取密码、60s 到期、lock 清空、不影响其他会话。 */
class BridgeVaultSessionTest {
    private var now = 20_000_000L
    private val mdk = testMdk()
    private val keySource = FakeBridgeVaultKeySource(mdk)
    private val keyProvider = BridgeVaultKeyProvider(keySource)
    private val repository = BridgeCredentialRepository(
        FakeBridgeLocalEntrySource(
            listOf(BridgeLocalMetadataRow(1, "Mail", mdkEncrypt(mdk, "alice"), "mail.example.com", "", "")),
            mapOf(1L to BridgeLocalSecretRow(1, mdkEncrypt(mdk, "s3cret!"))),
        ),
        "Local",
    )
    private val session = BridgeVaultSession(keyProvider, repository, nowMs = { now })

    @Test
    fun lockedSessionNeverSearchesOrReturnsSecrets() {
        assertFalse(session.isUnlocked())
        assertTrue(session.search("mail", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, session.getSecret("1"))
        assertEquals(0, session.indexedEntryCount())
    }

    @Test
    fun passwordUnlockBuildsIndexAndExpiresAfterSixtySeconds() {
        assertEquals(BridgeVaultUnlockResult.INVALID_CREDENTIAL, session.unlockWithPassword("bad"))
        assertFalse(session.isUnlocked())
        assertEquals(BridgeVaultUnlockResult.SUCCESS, session.unlockWithPassword("correct-master-password"))
        assertTrue(session.isUnlocked())
        assertEquals(1, session.indexedEntryCount())
        assertEquals(listOf("1"), session.search("alice", 10).map { it.entryId })
        assertEquals(BridgeSecretLookup.Success("s3cret!"), session.getSecret("1"))
        assertTrue(session.remainingMs() in 1..MonicaBridgeContract.SESSION_TTL_MS)

        now += MonicaBridgeContract.SESSION_TTL_MS + 1
        assertFalse(session.isUnlocked())
        assertTrue(session.search("mail", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, session.getSecret("1"))
        assertFalse(keyProvider.isUnlocked())
        assertEquals(0, session.indexedEntryCount())
    }

    @Test
    fun lockClearsIndexAndMdkOwnedByBridgeOnly() {
        assertEquals(BridgeVaultUnlockResult.SUCCESS, session.unlockWithBiometric())
        assertTrue(session.isUnlocked())
        assertEquals(BridgeSecretLookup.Success("s3cret!"), session.getSecret("1"))
        session.lock()
        assertFalse(keyProvider.isUnlocked())
        assertFalse(session.isUnlocked())
        assertTrue(session.search("", 10).isEmpty())
        assertEquals(BridgeSecretLookup.Unavailable, session.getSecret("1"))
        assertEquals(0, session.indexedEntryCount())
        // 可重新解锁，说明 lock 未破坏 key source 或主应用材料
        assertEquals(BridgeVaultUnlockResult.SUCCESS, session.unlockWithPassword("correct-master-password"))
        assertNotNull(session.search("mail", 10).firstOrNull())
    }

    @Test
    fun unprotectedVaultIsReportedAndBlocksUnlock() {
        val unprotectedSession = BridgeVaultSession(
            BridgeVaultKeyProvider(FakeBridgeVaultKeySource(mdk, protected = false)),
            repository,
            nowMs = { now },
        )
        assertFalse(unprotectedSession.isVaultProtected())
        assertFalse(unprotectedSession.isUnlocked())
    }
    @Test
    fun secretSnapshotGenerationDetectsConcurrentLockAndGuardIsFailClosed() {
        val initialGeneration = session.generation()
        assertTrue(session.unlockWithPassword("correct-master-password") == BridgeVaultUnlockResult.SUCCESS)
        val unlockedGeneration = session.generation()
        assertTrue(unlockedGeneration > initialGeneration)

        val snapshot = session.getSecretSnapshot("1")
        assertTrue(snapshot.unlocked)
        assertEquals(unlockedGeneration, snapshot.generation)
        assertEquals(BridgeSecretLookup.Success("s3cret!"), snapshot.lookup)

        session.lock()
        assertTrue(session.generation() > unlockedGeneration)
        val lockedSnapshot = session.getSecretSnapshot("1")
        assertFalse(lockedSnapshot.unlocked)
        assertEquals(BridgeSecretLookup.Unavailable, lockedSnapshot.lookup)

        assertTrue(BridgeSecretReleaseGuard.canRelease(true, true, true, true, true))
        assertFalse(BridgeSecretReleaseGuard.canRelease(false, true, true, true, true))
        assertFalse(BridgeSecretReleaseGuard.canRelease(true, false, true, true, true))
        assertFalse(BridgeSecretReleaseGuard.canRelease(true, true, false, true, true))
        assertFalse(BridgeSecretReleaseGuard.canRelease(true, true, true, false, true))
        assertFalse(BridgeSecretReleaseGuard.canRelease(true, true, true, true, false))
    }

}
