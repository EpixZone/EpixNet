package zone.epix.app

import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper

/** The panel is the only consumer. Never put these in intents, logs or preferences. */
internal class NearbyHotspotCredentials(val ssid: String, val password: String) {
    override fun toString() = "[private Wi-Fi details]"
}

internal data class NearbyHotspotStatus(
    val requested: Boolean = false,
    val credentials: NearbyHotspotCredentials? = null,
    val problem: String? = null,
)

internal fun hotspotPermissions(sdk: Int): List<String> = when {
    sdk >= 33 -> listOf("android.permission.NEARBY_WIFI_DEVICES")
    sdk >= 29 -> nearbyPermissionRequest(listOf("android.permission.ACCESS_FINE_LOCATION"), sdk)
    else -> emptyList()
}

internal fun missingHotspotPermissions(context: Context) = hotspotPermissions(Build.VERSION.SDK_INT)
    .filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }

internal fun hotspotUnavailable(context: Context): String? = when {
    Build.VERSION.SDK_INT < 29 || !context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI) ->
        "This device cannot host a local Wi-Fi hotspot."
    Build.VERSION.SDK_INT <= 32 && context.getSystemService(LocationManager::class.java)?.isLocationEnabled != true ->
        "Android requires Location to be on. Check Android settings to use a hotspot."
    else -> null
}

/**
 * One foreground-service-owned reservation, always requested by a user action.
 * Android supplies no public cancel handle until onStarted. A callback arriving
 * after cancellation must release its own reservation without affecting a retry.
 */
internal class NearbyHotspot(
    private val context: Context,
    private val bluetoothActive: () -> Boolean,
    private val changed: () -> Unit,
) {
    private val main = Handler(Looper.getMainLooper())
    private var current: Request? = null
    var status = NearbyHotspotStatus()
        private set

    private fun problem(): String? {
        if (!bluetoothActive()) return "Start Bluetooth discovery before hosting a hotspot."
        hotspotUnavailable(context)?.let { return it }
        if (missingHotspotPermissions(context).isNotEmpty()) return "Allow nearby Wi-Fi access to host a hotspot."
        return null
    }

    fun start(prepareForeground: () -> Unit) {
        if (current != null) return
        problem()?.let { stop(it); return }
        val wifi = context.applicationContext.getSystemService(WifiManager::class.java)
        if (wifi == null) {
            stop("Android Wi-Fi is unavailable.")
            return
        }
        val request = Request()
        current = request
        status = NearbyHotspotStatus(requested = true)
        try {
            prepareForeground()
            changed()
            main.postDelayed(request, 20_000)
            wifi.startLocalOnlyHotspot(request, main)
        } catch (_: SecurityException) {
            stop("Android denied hotspot access. Check permissions and try again.")
        } catch (_: RuntimeException) {
            stop("Android could not start a hotspot. Try again from EpixNet.")
        }
    }

    fun checkAccess() {
        if (current != null) problem()?.let { stop(it) }
    }

    fun stop(reason: String? = null) {
        val old = current
        val next = NearbyHotspotStatus(problem = reason)
        if (old == null && status == next) return
        current = null
        status = next
        if (old != null) {
            main.removeCallbacks(old)
            old.reservation?.let(::release)
            old.reservation = null
        }
        changed()
    }

    private fun release(reservation: WifiManager.LocalOnlyHotspotReservation) {
        try { reservation.close() } catch (_: RuntimeException) { /* Wi-Fi service already closed. */ }
    }

    // Legacy Android may quote both fields. Modern SoftApConfiguration returns plain text.
    @Suppress("DEPRECATION")
    private fun credentials(reservation: WifiManager.LocalOnlyHotspotReservation): NearbyHotspotCredentials? {
        val name: String?
        val password: String?
        if (Build.VERSION.SDK_INT >= 30) {
            val config = reservation.softApConfiguration
            name = config.ssid
            password = config.passphrase
        } else {
            val config = reservation.wifiConfiguration ?: return null
            name = config.SSID?.removeSurrounding("\"")
            password = config.preSharedKey?.removeSurrounding("\"")
        }
        if (name.isNullOrBlank() || password.isNullOrBlank()) return null
        return NearbyHotspotCredentials(name, password)
    }

    private inner class Request : WifiManager.LocalOnlyHotspotCallback(), Runnable {
        var reservation: WifiManager.LocalOnlyHotspotReservation? = null

        override fun run() {
            if (current === this && reservation == null) stop("The hotspot did not start in time.")
        }

        override fun onStarted(value: WifiManager.LocalOnlyHotspotReservation) {
            if (current !== this || reservation != null) {
                if (value !== reservation) release(value)
                return
            }
            main.removeCallbacks(this)
            reservation = value
            problem()?.let { stop(it); return }
            val details = try { credentials(value) } catch (_: RuntimeException) { null }
            if (details == null) {
                stop("Android did not provide a protected Wi-Fi network.")
                return
            }
            status = NearbyHotspotStatus(requested = true, credentials = details)
            changed()
        }

        override fun onStopped() {
            if (current === this) stop("Android stopped the hotspot.")
        }

        override fun onFailed(reason: Int) {
            if (current !== this) return
            stop(when (reason) {
                ERROR_NO_CHANNEL -> "No Wi-Fi channel is available. Try again later."
                ERROR_INCOMPATIBLE_MODE -> "Another Wi-Fi mode is using the hotspot."
                ERROR_TETHERING_DISALLOWED -> "Android does not allow hotspot sharing on this device."
                else -> "Android could not start a hotspot."
            })
        }
    }
}
