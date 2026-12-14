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

/** Independent channels for a transient wake indicator and a persistent mail alert. */
internal object EvxStatus {
    private const val CHANNEL = "evx_jobs"
    private const val ID = 0x455658
    private const val MAIL_CHANNEL = "new_mail"
    private const val MAIL_ID = 0x4d4149

    fun needsPermission(context: Context) = Build.VERSION.SDK_INT >= 33 &&
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED

    fun show(service: JobService, params: JobParameters, timeoutMs: Long) {
        try {
            val manager = service.getSystemService(NotificationManager::class.java) ?: return
            if (needsPermission(service) || !manager.areNotificationsEnabled()) return
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, "Background activity", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Shows an icon during xite sync and scheduled EVX jobs."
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
                .setContentTitle("EpixNet is working in the background")
                .setContentText("Checking for updates and running scheduled jobs.")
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

    /** No sender, subject, xite, identity or message count crosses the native boundary. */
    fun notifyActivity(context: Context, mail: Boolean, activity: Boolean): Boolean {
        val title = when {
            mail && activity -> "New mail and xite activity"
            mail -> "New mail"
            else -> "New xite activity"
        }
        val body = if (activity) "Open EpixNet to see what’s new." else "Open EpixNet to check your inbox."
        val channelId = if (mail) MAIL_CHANNEL else "xite_activity"
        val label = if (mail) "New mail" else "Xite activity"
        val id = if (mail) MAIL_ID else 0x584954
        try {
            val manager = context.getSystemService(NotificationManager::class.java) ?: return false
            if (needsPermission(context) || !manager.areNotificationsEnabled()) return false
            manager.createNotificationChannel(
                NotificationChannel(channelId, label, NotificationManager.IMPORTANCE_DEFAULT),
            )
            val channel = manager.getNotificationChannel(channelId) ?: return false
            if (channel.importance == NotificationManager.IMPORTANCE_NONE) return false
            val open = PendingIntent.getActivity(
                context, id, Intent(context, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val alert = Notification.Builder(context, channelId)
                .setSmallIcon(R.drawable.ic_new_mail)
                .setContentTitle(title)
                .setContentText(body)
                .setContentIntent(open)
                .setCategory(if (mail) Notification.CATEGORY_EMAIL else Notification.CATEGORY_SOCIAL)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .build()
            manager.notify(id, alert)
            return true
        } catch (_: RuntimeException) {
            // A permission change must not retry a completed sync or EVX job.
            Log.w("EpixEVX", "Xite notification unavailable")
            return false
        }
    }

    fun clear(context: Context) {
        // Android 14+ owns removal on completion, preemption and process death.
        if (Build.VERSION.SDK_INT < 34) {
            runCatching { context.getSystemService(NotificationManager::class.java)?.cancel(ID) }
        }
    }
}
