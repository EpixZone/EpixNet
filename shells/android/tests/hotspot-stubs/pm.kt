package android.content.pm

class PackageManager {
    var wifi = true
    fun hasSystemFeature(feature: String) = wifi && feature == FEATURE_WIFI
    companion object {
        const val FEATURE_WIFI = "android.hardware.wifi"
        const val PERMISSION_GRANTED = 0
    }
}
