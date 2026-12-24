package takagi.ru.monica.imebridge

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 静态回归门禁：bridge 代码/Manifest 必须维持独立进程与隔离边界。 */
class BridgeIsolationGuardTest {
    private fun moduleDir(): File {
        val candidates = listOf(
            File("src/main/java/takagi/ru/monica/imebridge"),
            File("app/src/main/java/takagi/ru/monica/imebridge"),
            File("Monica for Android/app/src/main/java/takagi/ru/monica/imebridge"),
            File("../src/main/java/takagi/ru/monica/imebridge"),
            File("../app/src/main/java/takagi/ru/monica/imebridge"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("bridge source dir not found from ${File(".").absolutePath}")
    }

    private fun appDir(): File {
        var dir: File? = moduleDir().absoluteFile
        while (dir != null) {
            if (File(dir, "src/main/AndroidManifest.xml").isFile) return dir
            dir = dir.parentFile
        }
        error("app module directory not found from ${moduleDir().absolutePath}")
    }

    private fun stripComments(source: String): String =
        source.replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), "")
            .lineSequence()
            .filterNot { it.trimStart().startsWith("//") }
            .joinToString("\n")

    @Test
    fun bridgeSourcesNeverTouchImeOrSharedSessionOrProcessMdk() {
        val bridgeDir = moduleDir()
        val forbidden = listOf(
            "ImePasswordIndex",
            "ImeVaultSourceCache",
            "ImeVaultCredentialRepository",
            "SecondarySessionManager",
            "SessionManager",
            "processCachedMdk",
            "canAccessVaultNow",
            "AutofillPasswordSource",
            "AutofillLogger",
            "AutofillDiagnostics",
            "FaviconCache",
            "decryptData(",
            "WorkManager",
            "android.util.Log",
        )
        val files = bridgeDir.listFiles()?.filter { it.isFile && it.name.endsWith(".kt") }.orEmpty()
        assertTrue("bridge source files missing", files.isNotEmpty())
        for (file in files) {
            val code = stripComments(file.readText())
            for (token in forbidden) {
                if (file.name == "BridgeLogger.kt" && token == "android.util.Log") continue
                assertFalse(
                    "${file.name} 不允许出现隔离违禁符号 $token",
                    code.contains(token),
                )
            }
        }
    }

    @Test
    fun bridgeAuthActivityHasHardeningFlags() {
        val authFile = File(moduleDir(), "MonicaBridgeAuthActivity.kt")
        val code = authFile.readText()
        assertTrue(code.contains("FLAG_SECURE"))
        assertTrue(code.contains("setFilterTouchesWhenObscured(true)"))
        assertTrue(code.contains("setHideOverlayWindows(true)"))
        assertTrue(code.contains("ACTION_AUTHORIZE"))
        assertTrue(code.contains("EXTRA_AUTH_TOKEN"))
        assertFalse("AuthActivity 不得依赖主应用会话", code.contains("SessionManager"))
        assertFalse("AuthActivity 不得调用自动放行", code.contains("canAccessVaultNow"))
    }

    @Test
    fun manifestDeclaresIndependentBridgeProcessAndImeQuery() {
        val manifest = File(appDir(), "src/main/AndroidManifest.xml").readText()
            .replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")
        val serviceBlock = componentBlock(manifest, "MonicaImeBridgeService")
        assertTrue(serviceBlock.contains("android:process=\":bridge\""))
        assertFalse(serviceBlock.contains("android:process=\":ime\""))
        assertFalse("bridge service 不声明自定义权限", serviceBlock.contains("android:permission"))

        val authBlock = componentBlock(manifest, "MonicaBridgeAuthActivity")
        assertTrue(authBlock.contains("android:process=\":bridge\""))
        assertTrue(authBlock.contains("android:excludeFromRecents=\"true\""))
        assertTrue(authBlock.contains("android:exported=\"true\""))
        assertFalse("认证页不设 showWhenLocked", authBlock.contains("showWhenLocked"))

        val queries = manifest.substringAfter("<queries>").substringBefore("</queries>")
        assertTrue("需要 IME 查询可见性", queries.contains("android.view.InputMethod"))
        assertFalse("不得申请 QUERY_ALL_PACKAGES", manifest.contains("QUERY_ALL_PACKAGES"))
    }

    @Test
    fun applicationSkipsMaintenanceInBridgeProcess() {
        val app = File(appDir(), "src/main/java/takagi/ru/monica/MonicaApplication.kt").readText()
        assertTrue(app.contains("BridgeMaintenanceGuard.isBridgeProcess(this)"))
    }

    private fun componentBlock(manifest: String, name: String): String {
        val index = manifest.indexOf(name)
        assertTrue("manifest missing $name", index >= 0)
        val start = manifest.lastIndexOf("<", index)
        val end = manifest.indexOf(">", manifest.indexOf(">", index) + 1)
        val nextClose = manifest.indexOf("/>", index)
        val openEnd = manifest.indexOf(">", index)
        return if (nextClose in index until (openEnd + 1)) {
            manifest.substring(start, nextClose + 2)
        } else {
            manifest.substring(start, manifest.indexOf("</", openEnd))
        }
    }
}
