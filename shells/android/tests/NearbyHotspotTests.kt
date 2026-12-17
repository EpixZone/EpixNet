package zone.epix.app

import android.content.Context
import android.net.wifi.WifiManager.LocalOnlyHotspotReservation
import android.os.Build
import android.os.Handler

private const val FINE = "android.permission.ACCESS_FINE_LOCATION"
private const val COARSE = "android.permission.ACCESS_COARSE_LOCATION"
private const val WIFI = "android.permission.NEARBY_WIFI_DEVICES"

private fun permissionsAndLifetime() {
    check(hotspotPermissions(29) == listOf(FINE))
    check(hotspotPermissions(31).toSet() == setOf(FINE, COARSE))
    check(hotspotPermissions(32).toSet() == setOf(FINE, COARSE))
    check(hotspotPermissions(33) == listOf(WIFI))
    for (sdk in listOf(29, 30, 31, 32, 33, 37)) {
        Build.VERSION.SDK_INT = sdk
        val context = Context()
        var bluetooth = false
        val hotspot = NearbyHotspot(context, { bluetooth }) {}
        hotspot.start { error("Cannot start with Bluetooth off") }
        bluetooth = true
        hotspot.start { error("Cannot start without runtime permissions") }
        context.granted.addAll(hotspotPermissions(sdk))
        context.location.isLocationEnabled = false
        if (sdk <= 32) {
            hotspot.start { error("Legacy Android requires Location") }
            context.location.isLocationEnabled = true
        }
        check(context.wifi.requests.isEmpty())
        var promoted = 0
        hotspot.start { promoted++ }
        hotspot.start { error("Only one request is allowed") }
        check(promoted == 1 && hotspot.status.requested && hotspot.status.credentials == null)
        val reservation = LocalOnlyHotspotReservation()
        val callback = context.wifi.requests.single()
        callback.onStarted(reservation)
        check(Handler.deadline == null)
        val credentials = checkNotNull(hotspot.status.credentials)
        check(credentials.ssid == "temporary-ssid" && credentials.password == "temporary-secret")
        check(!hotspot.status.toString().contains("temporary-"))
        if (sdk % 2 == 0) bluetooth = false else context.granted.clear()
        hotspot.checkAccess()
        check(reservation.closes == 1 && !hotspot.status.requested && hotspot.status.credentials == null)
        hotspot.stop()
        callback.onStopped()
        check(reservation.closes == 1 && hotspot.status == NearbyHotspotStatus())
    }
}

private fun cancellationAndFailure() {
    Build.VERSION.SDK_INT = 33
    val context = Context()
    context.granted.add(WIFI)
    val hotspot = NearbyHotspot(context, { true }) {}
    hotspot.start {}
    val first = context.wifi.requests.single()
    hotspot.stop()
    check(Handler.deadline == null)
    hotspot.start {}
    val active = context.wifi.requests.last()
    val stale = LocalOnlyHotspotReservation()
    first.onStarted(stale)
    first.onFailed(1)
    first.onStopped()
    check(stale.closes == 1 && hotspot.status.requested)
    checkNotNull(Handler.deadline).run()
    check(!hotspot.status.requested && Handler.deadline == null)
    val late = LocalOnlyHotspotReservation()
    active.onStarted(late)
    check(late.closes == 1)

    hotspot.start {}
    val unsecured = LocalOnlyHotspotReservation(password = null)
    context.wifi.requests.last().onStarted(unsecured)
    check(!hotspot.status.requested && unsecured.closes == 1)
    hotspot.start {}
    context.wifi.requests.last().onFailed(3)
    check(hotspot.status.problem != null && Handler.deadline == null)
    hotspot.start {}
    val reservation = LocalOnlyHotspotReservation()
    context.wifi.requests.last().onStarted(reservation)
    context.wifi.requests.last().onStopped()
    check(reservation.closes == 1 && hotspot.status.credentials == null)
    context.wifi.exception = SecurityException("temporary-secret")
    hotspot.start {}
    check(!hotspot.status.requested && !hotspot.status.toString().contains("temporary-secret"))
    check(Handler.deadline == null)
}

fun main() {
    permissionsAndLifetime()
    cancellationAndFailure()
    println("Nearby hotspot checks passed")
}
