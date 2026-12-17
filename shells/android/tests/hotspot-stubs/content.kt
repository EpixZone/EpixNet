package android.content

import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager

class Context {
    val applicationContext get() = this
    val packageManager = PackageManager()
    val wifi = WifiManager()
    val location = LocationManager()
    val granted = mutableSetOf<String>()
    fun checkSelfPermission(permission: String) = if (permission in granted) PackageManager.PERMISSION_GRANTED else -1
    fun <T> getSystemService(type: Class<T>): T? = type.cast(when (type) {
        WifiManager::class.java -> wifi
        LocationManager::class.java -> location
        else -> null
    })
}
