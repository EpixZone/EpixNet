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
import uniffi.epix_ffi.NodeState

/** Each OS wake owns a single revocable EVX generation. No Activity or browser is needed. */
class EvxJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var work: Job? = null
    private var revoke: (() -> Unit)? = null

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
                    retry = !withContext(Dispatchers.IO) {
                        node.runEvxBackground(generation, remaining.toULong())
                    }
                    if (!retry) next = withContext(Dispatchers.IO) { node.evxNextWakeMs() }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.w(TAG, "EVX wake failed", error)
                retry = true
            } catch (error: LinkageError) {
                Log.w(TAG, "EVX runtime unavailable", error)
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
        // or run EVX after the process-owned boot returns.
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
        private var refresh: Job? = null

        internal fun visibilityChanged(context: Context, active: Boolean) {
            foreground = active
            refresh?.cancel()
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
                    Log.w(TAG, "Could not read the EVX wake schedule", error)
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
                        Log.w(TAG, "Could not schedule the next EVX wake")
                    }
                } catch (error: IllegalStateException) {
                    Log.w(TAG, "JobScheduler rejected the EVX wake", error)
                }
            }
        }
    }
}
