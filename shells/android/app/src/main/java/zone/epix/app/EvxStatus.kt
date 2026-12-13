package zone.epix.app

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobParameters
import android.app.job.JobService
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log

/** A status indicator for the existing OS job. It grants no execution time. */
internal object EvxStatus {
    private const val CHANNEL = "evx_jobs"
    private const val ID = 0x455658

    fun needsPermission(context: Context) = Build.VERSION.SDK_INT >= 33 &&
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED

    fun show(service: JobService, params: JobParameters, timeoutMs: Long) {
        try {
            val manager = service.getSystemService(NotificationManager::class.java) ?: return
            if (needsPermission(service) || !manager.areNotificationsEnabled()) return
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, "EVX background jobs", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Shows an icon while scheduled EVX work is running."
                    setShowBadge(false)
                    setSound(null, null)
                    enableVibration(false)
                },
            )
            val open = PendingIntent.getActivity(
                service, ID, Intent(service, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val status = Notification.Builder(service, CHANNEL)
                .setSmallIcon(R.drawable.ic_evx_running)
                .setColor(0xff7045bd.toInt())
                .setContentTitle("EVX job running")
                .setContentText("Connecting to peers and running scheduled work.")
                .setContentIntent(open)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setTimeoutAfter(timeoutMs)
                .build()
            if (Build.VERSION.SDK_INT >= 34) {
                service.setNotification(params, ID, status, JobService.JOB_END_NOTIFICATION_POLICY_REMOVE)
            } else {
                manager.notify(ID, status)
            }
        } catch (error: RuntimeException) {
            // Permission can be revoked between the check and the call to Android.
            Log.w("EpixEVX", "Status icon unavailable", error)
        }
    }

    fun clear(context: Context) {
        // Android 14+ owns removal on completion, preemption and process death.
        if (Build.VERSION.SDK_INT < 34) {
            runCatching { context.getSystemService(NotificationManager::class.java)?.cancel(ID) }
        }
    }
}
