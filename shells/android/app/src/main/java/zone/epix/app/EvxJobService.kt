package zone.epix.app

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.epix_ffi.EpixNode
import uniffi.epix_ffi.MobileWakeResult
import uniffi.epix_ffi.NodeState

/** Xite sync and EVX share one revocable wake. No Activity or browser is needed. */
class EvxJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var work: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        if (foreground || running) return false
        refresh?.cancel()
        running = true
        val deadline = SystemClock.elapsedRealtime() + BUDGET_MS
        EvxStatus.show(this, params, BUDGET_MS)
        work = scope.launch {
            var retry = true
            var next: ULong? = null
            try {
                val wake = withTimeoutOrNull(BUDGET_MS) { startNode() }
                val remaining = deadline - SystemClock.elapsedRealtime()
                if (wake != null && remaining > 0 && !foreground) {
                    val (node, generation) = wake
                    val result = withContext(Dispatchers.IO) {
                        node.runMobileBackground(generation, remaining.toULong())
                    }
                    deliverNotifications(node, result)
                    // A native exponential retry may outlast the next sync.
                    // Use it for EVX-only failures and cold boot errors.
                    retry = !result.success && result.nextSyncMs == null
                    if (!retry) {
                        val due = withContext(Dispatchers.IO) { node.evxNextWakeMs() }
                        next = nextDelay(due, result.success, result.nextSyncMs)
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.w(TAG, "Background wake failed", error)
                retry = true
            } catch (error: LinkageError) {
                Log.w(TAG, "Background runtime unavailable", error)
                retry = true
            }
            ensureActive()
            finishWork()
            jobFinished(params, retry && !foreground)
            // Android queues jobFinished on Main. Reuse the job ID only after that callback.
            if (!retry && !foreground) enqueue(applicationContext, next)
        }
        return true
    }

    /** Alert delivery is independent of an unrelated EVX job's retry. */
    private suspend fun deliverNotifications(node: EpixNode, result: MobileWakeResult) {
        if ((!result.newMail && !result.newActivity) || foreground || revoke == null) return
        if (!EvxStatus.notifyActivity(this, result.newMail, result.newActivity)) return
        withContext(Dispatchers.IO) { node.acknowledgeMobileNotifications(result.notificationToken) }
    }

    private suspend fun startNode(): Pair<EpixNode, ULong>? {
        val node = EmbeddedNodeHost.nativeHandle()
        if (foreground) return null
        val generation = node.beginEvxBackground()
        if (generation == 0uL) return null
        revoke = { node.cancelEvxBackground(generation) }
        val request = withContext(Dispatchers.IO) {
            val prefs = getSharedPreferences(MainActivity::class.java.simpleName, Context.MODE_PRIVATE)
            StartupRequest(
                filesDir.absolutePath, "dashboard.epix", BuildConfig.VERSION_NAME,
                prefs.getBoolean(MainActivity.PREF_TOR_CLEARNET, true), MainActivity.UI_PORT,
            )
        }
        if (foreground || !EmbeddedNodeHost.ensureBackgroundStarted(request).succeeded) return null
        return node to generation
    }

    override fun onStopJob(params: JobParameters): Boolean {
        // The system already releases this job. A cancelled waiter cannot call jobFinished
        // or start background work after the process-owned boot returns.
        work?.cancel()
        finishWork()
        return !foreground
    }

    private fun finishWork() {
        work = null
        revoke?.invoke()
        revoke = null
        running = false
        EvxStatus.clear(this)
    }

    override fun onDestroy() {
        scope.cancel()
        if (work != null) finishWork()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "EpixEVX"
        private const val JOB_ID = 0x455658
        private const val BUDGET_MS = 120_000L

        // Activity and JobService callbacks share the main thread. Cancel obsolete wake
        // queries when visibility changes or a previously queued job starts.
        private val main = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        private var foreground = false
        private var running = false
        private var revoke: (() -> Unit)? = null
        private var refresh: Job? = null

        private fun nextDelay(due: ULong?, success: Boolean, sync: ULong?): ULong? {
            if (due == null || sync == null) return due
            // A failed or expired sweep may still report zero. Avoid busy polling.
            if (sync == 0uL && (!success || due == 0uL)) return 60_000uL
            return if (success) due else minOf(900_000uL, sync)
        }

        internal fun visibilityChanged(context: Context, active: Boolean) {
            foreground = active
            refresh?.cancel()
            if (active) {
                revoke?.invoke()
                revoke = null
            }
            val node = EmbeddedNodeHost.node ?: return
            node.evxSetForeground(active)
            if (active || running) return
            val app = context.applicationContext
            refresh = main.launch {
                try {
                    if (withContext(Dispatchers.IO) { node.state() } == NodeState.SERVING) {
                        enqueue(app, withContext(Dispatchers.IO) { node.evxNextWakeMs() })
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    Log.w(TAG, "Could not read the background schedule", error)
                }
            }
        }

        private fun enqueue(app: Context, delayMs: ULong?) {
            refresh = main.launch {
                val scheduler = app.getSystemService(JobScheduler::class.java) ?: return@launch
                if (delayMs == null) {
                    scheduler.cancel(JOB_ID)
                    return@launch
                }
                val request = JobInfo.Builder(JOB_ID, ComponentName(app, EvxJobService::class.java))
                    .setPersisted(true)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setMinimumLatency(delayMs.coerceAtMost(Long.MAX_VALUE.toULong()).toLong())
                    .setBackoffCriteria(60_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                    .build()
                try {
                    if (scheduler.schedule(request) != JobScheduler.RESULT_SUCCESS) {
                        Log.w(TAG, "Could not schedule the next background wake")
                    }
                } catch (error: IllegalStateException) {
                    Log.w(TAG, "JobScheduler rejected the background wake", error)
                }
            }
        }
    }
}
