package android.net.wifi

import android.os.Handler

class WifiManager {
    val requests = mutableListOf<LocalOnlyHotspotCallback>()
    var exception: RuntimeException? = null
    fun startLocalOnlyHotspot(callback: LocalOnlyHotspotCallback, @Suppress("UNUSED_PARAMETER") handler: Handler) {
        exception?.let { throw it }
        requests.add(callback)
    }
    class SoftApConfiguration(val ssid: String?, val passphrase: String?)
    class WifiConfiguration(val SSID: String?, val preSharedKey: String?)
    class LocalOnlyHotspotReservation(name: String = "temporary-ssid", password: String? = "temporary-secret") {
        val softApConfiguration = SoftApConfiguration(name, password)
        val wifiConfiguration: WifiConfiguration? = WifiConfiguration("\"$name\"", password?.let { "\"$it\"" })
        var closes = 0
        fun close() { closes++ }
    }
    open class LocalOnlyHotspotCallback {
        open fun onStarted(value: LocalOnlyHotspotReservation) {}
        open fun onStopped() {}
        open fun onFailed(reason: Int) {}
        companion object {
            const val ERROR_NO_CHANNEL = 1
            const val ERROR_INCOMPATIBLE_MODE = 3
            const val ERROR_TETHERING_DISALLOWED = 4
        }
    }
}
