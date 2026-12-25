package takagi.ru.monica.imebridge

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** I-10：SecurityManager bridge 只读接口与本地库投影的隔离回归。 */
class BridgeSecurityIsolationTest {
    private fun appDir(): File {
        val candidates = listOf(
            File("src/main/java/takagi/ru/monica/imebridge"),
            File("app/src/main/java/takagi/ru/monica/imebridge"),
            File("Monica for Android/app/src/main/java/takagi/ru/monica/imebridge"),
            File("../src/main/java/takagi/ru/monica/imebridge"),
            File("../app/src/main/java/takagi/ru/monica/imebridge"),
        )
        var dir: File? = candidates.firstOrNull { it.isDirectory }?.absoluteFile
        while (dir != null) {
            if (File(dir, "src/main/AndroidManifest.xml").isFile) return dir
            dir = dir.parentFile
        }
        error("app module directory not found")
    }

    private fun methodBody(source: String, name: String): String {
        val signature = "fun $name("
        val start = source.indexOf(signature)
        assertTrue("missing $name", start >= 0)
        val open = source.indexOf('{', start)
        assertTrue("missing body for $name", open >= 0)
        var depth = 0
        var index = open
        while (index < source.length) {
            when (source[index]) {
                '{' -> depth++
                '}' -> {
                    depth--
                    if (depth == 0) return source.substring(open, index + 1)
                }
            }
            index++
        }
        error("unterminated body for $name")
    }

    @Test
    fun securityManagerBridgeMethodsDoNotTouchSharedSessionOrProcessMdk() {
        val source = File(appDir(), "src/main/java/takagi/ru/monica/security/SecurityManager.kt").readText()
        val forbidden = listOf(
            "processCachedMdk",
            "SessionManager",
            "SecondarySessionManager",
            "canAccessVaultNow",
            "markVaultAuthenticated",
            "markSecondaryVaultAuthenticated",
            "getMdkForCrypto",
        )
        for (name in listOf(
            "readBridgeMdkWithPassword",
            "readBridgeMdkWithBiometric",
            "hasBridgeVaultKeyMaterial",
            "hasBridgeMasterPasswordMaterial",
        )) {
            val body = methodBody(source, name)
            assertTrue("$name must be non-empty", body.length > 20)
            for (token in forbidden) {
                assertFalse("$name must not touch $token", body.contains(token))
            }
        }
    }

    @Test
    fun bridgeLocalDaoMetadataProjectionNeverSelectsPassword() {
        val source = File(appDir(), "src/main/java/takagi/ru/monica/data/PasswordEntryDao.kt").readText()
        val start = source.indexOf("getBridgeLocalMetadataRows")
        assertTrue(start >= 0)
        val annotationStart = source.lastIndexOf("@Query", start)
        val query = source.substring(annotationStart, start)
        val selectClause = query.substringAfter("SELECT").substringBefore("FROM").lowercase()
        assertFalse("metadata projection must not select password", selectClause.contains("password"))
        assertFalse("metadata projection must not select authenticator", selectClause.contains("authenticator"))
        assertTrue(query.contains("keepassDatabaseId IS NULL"))
        assertTrue(query.contains("bitwarden_vault_id IS NULL"))
        assertTrue(query.contains("mdbx_database_id IS NULL"))
        assertTrue(query.contains("isDeleted = 0"))
        assertTrue(query.contains("isArchived = 0"))
    }

    @Test
    fun bridgeMdkApisAreOnlyReferencedFromBridgePackage() {
        val root = File(appDir(), "src/main/java/takagi/ru/monica")
        val apis = listOf("readBridgeMdkWithPassword", "readBridgeMdkWithBiometric", "hasBridgeVaultKeyMaterial")
        val allowedDirs = setOf("security", "imebridge")
        root.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { file ->
            val relative = file.relativeTo(root).invariantSeparatorsPath
            val topPackage = relative.substringBefore('/')
            val text = file.readText()
            apis.forEach { api ->
                if (text.contains(api) && topPackage !in allowedDirs) {
                    error("$api referenced outside bridge/security: $relative")
                }
            }
        }
    }
    @Test
    fun bridgeSpecificUnwrapAndValidateNeverLockSharedSessions() {
        val prepared = File(appDir(), "src/main/java/takagi/ru/monica/security/PreparedSecureStore.kt").readText()
        val unwrapBody = methodBody(prepared, "unwrapForBridge")
        assertTrue(unwrapBody.contains("checkActive(lockSharedSessions = false)"))
        for (token in listOf("SessionManager", "SecondarySessionManager", "clearRuntimeUnlockCache", "markLocked")) {
            assertFalse("unwrapForBridge must not call $token", unwrapBody.contains(token))
        }

        val openBody = methodBody(prepared, "openForBridge")
        for (token in listOf(
            "SessionManager",
            "SecondarySessionManager",
            "clearRuntimeUnlockCache",
            "markLocked",
            "refreshPreferenceCache",
            "validate(",
        )) {
            assertFalse("openForBridge must not call $token", openBody.contains(token))
        }
        assertTrue(openBody.contains("validateForBridge"))
        assertTrue(openBody.contains("openRaw"))

        val securityManager = File(appDir(), "src/main/java/takagi/ru/monica/security/SecurityManager.kt").readText()
        val factoryBody = methodBody(securityManager, "createForBridge")
        for (token in listOf("SessionManager", "SecondarySessionManager", "clearRuntimeUnlockCache", "markLocked")) {
            assertFalse("createForBridge must not call $token", factoryBody.contains(token))
        }
        assertTrue(factoryBody.contains("openForBridge"))

        val bridgeSource = File(
            appDir(),
            "src/main/java/takagi/ru/monica/imebridge/AndroidBridgeVaultKeySource.kt",
        ).readText()
        assertTrue(bridgeSource.contains("SecurityManager.createForBridge("))
        assertFalse("bridge source must not use plain SecurityManager(context)", bridgeSource.contains("SecurityManager(appContext)"))

        val recovery = File(appDir(), "src/main/java/takagi/ru/monica/security/LocalVaultRecovery.kt").readText()
        val validateBody = methodBody(recovery, "validateForBridge")
        for (token in listOf(
            "SessionManager",
            "SecondarySessionManager",
            "clearRuntimeUnlockCache",
            "markLocked",
            "refreshPreferenceCache",
            "refreshSameCredentialMirror",
        )) {
            assertFalse("validateForBridge must not call $token", validateBody.contains(token))
        }
        assertTrue(validateBody.contains("checkMirror"))
        assertTrue(validateBody.contains("unwrapForBridge"))
    }

}
