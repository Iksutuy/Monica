package takagi.ru.monica.imebridge

import android.app.ActivityManager
import android.app.Application
import android.content.Context
import android.os.Build
import android.os.Process
import java.io.File

/**
 * bridge 独立进程的后台维护门禁。
 *
 * 安全边界（Task 0.4 审计 C-5）：`:bridge` 进程只允许认证、密码索引读取与 AIDL 调用，
 * 不得启动自动备份、同步、WorkManager、通知/网络维护、favicon 下载等后台任务。应用
 * 入口 [takagi.ru.monica.MonicaApplication] 在启动时调用本对象，若当前进程是 bridge
 * 进程则跳过所有维护初始化。
 *
 * 线程安全：无状态纯函数，可任意线程调用。
 */
object BridgeMaintenanceGuard {
    /** bridge 进程名后缀；与 Manifest `android:process=":bridge"` 保持一致。 */
    const val BRIDGE_PROCESS_SUFFIX = ":bridge"

    private const val DEFAULT_PACKAGE_NAME = "takagi.ru.monica"

    /**
     * 判断进程名是否为 bridge 独立进程。
     *
     * @param processName 当前进程名（可为空，例如系统未返回）。
     * @return 进程名以 `:bridge` 结尾或等于完整 bridge 进程名时为 true。
     */
    fun isBridgeProcessName(processName: String?): Boolean {
        if (processName.isNullOrBlank()) return false
        return processName.endsWith(BRIDGE_PROCESS_SUFFIX) ||
            processName == "$DEFAULT_PACKAGE_NAME$BRIDGE_PROCESS_SUFFIX"
    }

    /**
     * 判断当前进程是否应运行后台维护任务。
     *
     * @param processName 当前进程名；为空时按可维护处理（主进程/未知进程保持原行为）。
     * @return bridge 进程返回 false，其余返回 true。
     */
    fun shouldRunMaintenance(processName: String?): Boolean = !isBridgeProcessName(processName)

    /**
     * 读取当前应用的进程名。
     *
     * API 28+ 直接使用 [Application.getProcessName]；API 26–27 通过
     * [ActivityManager.getRunningAppProcesses] 按当前 pid 查找，失败时返回 null。
     */
    fun currentProcessName(context: Context): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return Application.getProcessName()
        }
        // API 26–27：先读 /proc/self/cmdline（进程启动早期即可用），再回退 ActivityManager。
        runCatching {
            File("/proc/self/cmdline").readText().trim { it <= ' ' }.substringBefore('\u0000')
        }.getOrNull()?.takeIf { it.isNotBlank() }?.let { return it }
        return runCatching {
            val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            val pid = Process.myPid()
            manager?.runningAppProcesses?.firstOrNull { it.pid == pid }?.processName
        }.getOrNull()
    }

    /**
     * 判断当前进程是否为 bridge 进程；用于应用入口跳过维护初始化。
     *
     * @param context 任意应用上下文。
     * @return 当前进程为 `:bridge` 时返回 true。
     */
    fun isBridgeProcess(context: Context): Boolean =
        isBridgeProcessName(currentProcessName(context))
}
