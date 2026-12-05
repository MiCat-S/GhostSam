package com.snothin.ghostsam.data.device

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Log
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import com.snothin.ghostsam.data.channel.ExploitChannel
import com.snothin.ghostsam.data.channel.SuController
import com.snothin.ghostsam.data.prefs.ExploitPrefs
import com.snothin.ghostsam.data.prefs.KsudVariant
import com.snothin.ghostsam.data.prefs.SettingsPrefs

/** KernelSU activation probe. A Shizuku grant != root; on Samsung, file probes alone are unreliable
 *  (/sys/module hidden; app uid cannot read /proc/modules) - prefer the channel probe once ready. */
object KernelSuProbe {
    private const val PACKAGE_KERNELSU = "me.weishu.kernelsu"

    private const val PACKAGE_KERNELSU_NEXT = "com.rifsxd.ksunext"

    private const val PACKAGE_BAKASU = "com.resukisu.resukisu"

    private const val PACKAGE_BAKASU_ALT = "org.bakasu.bakasu"

    /** KernelSU-Next manager signing-cert SHA-256 (upstream + Samsung-Root-Managers builds):
     *  normal and -spoofed share the cert while spoofed names are random. */
    private val KSU_NEXT_MANAGER_CERT_SHA256S = setOf(
        "79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7",
        "ac107c8f63dbce8875ee1a62012c3d8f8d99a09fbf6ca2207f159f55e47618b5",
    )

    /** BakaSU (Samsung-Root-Managers) manager signing-cert SHA-256 for fallback/renamed package scan. */
    private val BAKASU_MANAGER_CERT_SHA256S = setOf(
        "61e388dda40c78b8c1d3261be82edf67412c82fe9a39f0d9035685146b55ab57",
    )

    @Volatile
    private var ksuNextCertPackages: List<String> = emptyList()

    @Volatile
    private var bakaCertPackages: List<String> = emptyList()

    @Volatile
    private var certScanAt = 0L

    @Volatile
    private var fullScanAt = 0L

    @Volatile
    private var cacheLoaded = false

    private const val CERT_SCAN_TTL_MS = 60_000L

    private const val FULL_SCAN_TTL_MS = 5 * 60_000L

    private val SPOOFED_PACKAGE_RE = Regex("^[a-z]{6}\\.[a-z]{6}\\.[a-z]{6}$")

    private const val CACHE_PREFS = "ksu_next_manager_cache"
    private const val KEY_PACKAGES = "packages"
    private const val KEY_BAKA_PACKAGES = "baka_packages"
    private const val LOG_TAG = "GhostSam"

    private fun loadCache(context: Context) {
        if (cacheLoaded) return
        cacheLoaded = true
        runCatching {
            val prefs = context.getSharedPreferences(CACHE_PREFS, Context.MODE_PRIVATE)
            prefs.getString(KEY_PACKAGES, null)?.let { raw ->
                val cached = raw.split(',').filter { it.isNotBlank() }
                if (cached.isNotEmpty()) {
                    ksuNextCertPackages = (cached + ksuNextCertPackages).distinct()
                        .sortedBy { if (it == PACKAGE_KERNELSU_NEXT) 0 else 1 }
                }
            }
            prefs.getString(KEY_BAKA_PACKAGES, null)?.let { raw ->
                val cached = raw.split(',').filter { it.isNotBlank() }
                if (cached.isNotEmpty()) {
                    bakaCertPackages = (cached + bakaCertPackages).distinct()
                        .sortedBy { if (it == PACKAGE_BAKASU) 0 else 1 }
                }
            }
        }
    }

    private fun persistCache(context: Context) {
        runCatching {
            context.getSharedPreferences(CACHE_PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_PACKAGES, ksuNextCertPackages.joinToString(","))
                .putString(KEY_BAKA_PACKAGES, bakaCertPackages.joinToString(","))
                .apply()
        }
    }

    private fun refreshCertPackages(context: Context) {
        val variant = SettingsPrefs.effectiveKsudVariant(context)
        if (variant != KsudVariant.Next && variant != KsudVariant.Baka) return
        val targetCerts = when (variant) {
            KsudVariant.Next -> KSU_NEXT_MANAGER_CERT_SHA256S
            KsudVariant.Baka -> BAKASU_MANAGER_CERT_SHA256S
            else -> return
        }
        loadCache(context)
        if (managerPackageCandidates(context).any { launchIntentVisible(context, it) }) return
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - certScanAt < CERT_SCAN_TTL_MS) return
        certScanAt = now
        runCatching {
            val started = android.os.SystemClock.elapsedRealtime()
            val pm = context.packageManager
            val resolved = pm.queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                0,
            )
            val packages = resolved.map { it.activityInfo.packageName }.distinct()
            val spoofCandidates = packages.filter { SPOOFED_PACKAGE_RE.matches(it) }
            var discovered = certMatches(pm, spoofCandidates, targetCerts)
            var fullRan = false
            if (discovered.isEmpty() && now - fullScanAt >= FULL_SCAN_TTL_MS) {
                fullScanAt = now
                fullRan = true
                discovered = certMatches(pm, packages, targetCerts)
            }
            if (variant == KsudVariant.Next) {
                if (discovered.isNotEmpty()) {
                    ksuNextCertPackages = (discovered + ksuNextCertPackages).distinct()
                        .sortedBy { if (it == PACKAGE_KERNELSU_NEXT) 0 else 1 }
                    persistCache(context)
                } else if (fullRan) {
                    ksuNextCertPackages = emptyList()
                    persistCache(context)
                }
            } else {
                if (discovered.isNotEmpty()) {
                    bakaCertPackages = (discovered + bakaCertPackages).distinct()
                        .sortedBy { if (it == PACKAGE_BAKASU) 0 else 1 }
                    persistCache(context)
                } else if (fullRan) {
                    bakaCertPackages = emptyList()
                    persistCache(context)
                }
            }
            Log.i(
                LOG_TAG,
                "${variant.label} manager scan: launcher=${packages.size} prefilter=${spoofCandidates.size} " +
                    "full=$fullRan found=${discovered.size} ms=${android.os.SystemClock.elapsedRealtime() - started}",
            )
        }
    }

    private fun certMatches(
        pm: PackageManager,
        packages: List<String>,
        targetCerts: Set<String>,
    ): List<String> {
        if (packages.isEmpty()) return emptyList()
        val pool = Executors.newFixedThreadPool(minOf(4, packages.size))
        return try {
            pool.invokeAll(packages.map { pkg -> Callable<String?> { certMatched(pm, pkg, targetCerts) } })
                .mapNotNull { runCatching { it.get() }.getOrNull() }
        } finally {
            pool.shutdown()
        }
    }

    private fun certMatched(pm: PackageManager, pkg: String, targetCerts: Set<String>): String? {
        val info = runCatching {
            pm.getPackageInfo(
                pkg,
                PackageManager.PackageInfoFlags.of(
                    PackageManager.GET_SIGNING_CERTIFICATES.toLong(),
                ),
            )
        }.getOrNull() ?: return null
        val signers = info.signingInfo?.apkContentsSigners ?: return null
        val matched = signers.any { signer ->
            MessageDigest.getInstance("SHA-256")
                .digest(signer.toByteArray())
                .toSha256Hex() in targetCerts
        }
        return if (matched) pkg else null
    }

    private fun ByteArray.toSha256Hex(): String =
        joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    /** Manager package candidates strictly by effective variant (uapi is not interchangeable;
     *  a cross-variant fallback lands the user on a manager for another kernel). */
    fun managerPackageCandidates(context: Context): List<String> {
        loadCache(context)
        return when (SettingsPrefs.effectiveKsudVariant(context)) {
            KsudVariant.Default, KsudVariant.MiCat -> listOf(PACKAGE_KERNELSU)
            KsudVariant.Next ->
                if (PACKAGE_KERNELSU_NEXT in ksuNextCertPackages) ksuNextCertPackages
                else ksuNextCertPackages + PACKAGE_KERNELSU_NEXT
            KsudVariant.Baka ->
                (bakaCertPackages + listOf(PACKAGE_BAKASU, PACKAGE_BAKASU_ALT)).distinct()
        }
    }

    fun preferredManagerPackage(context: Context): String {
        val candidates = managerPackageCandidates(context)
        return candidates.firstOrNull { launchIntentVisible(context, it) } ?: candidates.first()
    }

    /** Rooted but su denied: rooted = this-boot receipt or module fallback; denied = SuController.isAvailable
     *  false. A no-ksu session has no su by design (unless upgraded - then expect a pending grant). */
    fun isRootedWithSuDenied(context: Context): Boolean {
        if (SuController.isAvailable()) return false
        if (ExploitPrefs.receiptMode(context) == "noksu" && !ExploitPrefs.isKsudUpgraded(context)) return false
        val token = ExploitPrefs.currentBootToken()
        return (token != null && ExploitPrefs.isReceiptVerified(context, token)) || isActive()
    }

    fun isManagerInstalled(context: Context): Boolean =
        managerPackageCandidates(context).any { launchIntentVisible(context, it) }

    fun probeManagerInstalled(context: Context): Boolean {
        if (isManagerInstalled(context)) return true
        refreshCertPackages(context)
        return isManagerInstalled(context)
    }

    private fun launchIntentVisible(context: Context, pkg: String): Boolean = runCatching {
        context.packageManager.getLaunchIntentForPackage(pkg) != null
    }.getOrDefault(false)

    fun isActive(): Boolean {
        if (File("/sys/module/kernelsu").exists()) return true
        return runCatching {
            File("/proc/modules").readText().lineSequence()
                .any { it.startsWith("kernelsu ") }
        }.getOrDefault(false)
    }

    fun isActiveViaShizuku(): Boolean = runCatching {
        val process = ExploitChannel.exec(
            arrayOf("sh", "-c", "grep -q '^kernelsu ' /proc/modules && su -c id"),
        )
        val output = readProcessBounded(process)
        process.waitFor() == 0 && output.contains("uid=0")
    }.getOrDefault(false)

    fun isModuleLoadedViaChannel(): Boolean {
        val now = android.os.SystemClock.elapsedRealtime()
        if (moduleProbeAt != 0L && now - moduleProbeAt < MODULE_PROBE_TTL_MS) return moduleProbeValue
        val result = runCatching {
            val process = ExploitChannel.exec(
                arrayOf("sh", "-c", "grep -q '^kernelsu ' /proc/modules && echo LOADED"),
            )
            val output = readProcessBounded(process)
            process.waitFor()
            output.contains("LOADED")
        }.getOrDefault(false)
        moduleProbeValue = result
        moduleProbeAt = now
        return result
    }

    private const val MODULE_PROBE_TTL_MS = 5_000L

    @Volatile
    private var moduleProbeValue: Boolean = false

    @Volatile
    private var moduleProbeAt: Long = 0L

    private fun readProcessBounded(process: Process, timeoutMs: Long = 5_000): String {
        val holder = arrayOf("")
        val reader = Thread {
            runCatching { holder[0] = process.inputStream.bufferedReader().use { it.readText() } }
        }.apply { isDaemon = true }
        reader.start()
        reader.join(timeoutMs)
        if (reader.isAlive) runCatching { process.destroy() }
        return holder[0]
    }

    enum class SuAuthState { Rooted, Denied, Unavailable }

    private const val SU_AUTH_PROBE =
        "grep -q '^kernelsu ' /proc/modules && { command -v su; su -c id; } || echo NO_MODULE"

    private const val SU_AUTH_NO_MODULE = "NO_MODULE"

    // Module check comes first: after a reboot su binaries may linger while the module is gone;
    // that is "needs re-exploit", NOT "not granted".
    fun suAuthState(): SuAuthState = runCatching {
        val process = ExploitChannel.exec(arrayOf("sh", "-c", SU_AUTH_PROBE))
        val output = readProcessBounded(process)
        process.waitFor()
        when {
            output.contains(SU_AUTH_NO_MODULE) -> SuAuthState.Unavailable
            output.contains("uid=0") -> SuAuthState.Rooted
            output.lineSequence().any { it.contains("su") } -> SuAuthState.Denied
            else -> SuAuthState.Unavailable
        }
    }.getOrDefault(SuAuthState.Unavailable)
}
