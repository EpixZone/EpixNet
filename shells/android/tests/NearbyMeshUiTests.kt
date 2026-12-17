package zone.epix.app

// Compile with the production NearbyTransport.kt and NearbyMeshControls.kt.
fun main() {
    val ble = NearbyKind.BLE
    val wifi = NearbyKind.WIFI_AWARE
    val both = setOf(ble, wifi)
    fun action(
        selected: Set<NearbyKind>,
        bluetooth: NearbyState = NearbyState.STOPPED,
        aware: NearbyState = NearbyState.STOPPED,
        connections: Int = 0,
        failed: Boolean = false,
    ) = nearbyMeshAction(
        selected,
        mapOf(ble to NearbyStatus(bluetooth, ""), wifi to NearbyStatus(aware, "")),
        mapOf(ble to connections),
        failed,
    )

    // Stop clears both selections before the service publishes its final state.
    check(action(emptySet(), NearbyState.DISCOVERING, connections = 1) == null)
    check(action(setOf(ble), NearbyState.UNSUPPORTED) == null)
    check(action(setOf(ble)) == NearbyMeshAction.START)
    check(action(setOf(ble), failed = true) == NearbyMeshAction.RETRY)
    check(action(setOf(ble), connections = 1)?.label == "Stop nearby mesh")
    check(action(setOf(wifi), connections = 1) == NearbyMeshAction.START)
    for (state in listOf(NearbyState.STARTING, NearbyState.DISCOVERING)) {
        check(action(setOf(ble), state) == NearbyMeshAction.STOP)
        check(action(setOf(wifi), aware = state) == NearbyMeshAction.STOP)
        check(action(both, NearbyState.FAILED, state) == NearbyMeshAction.STOP)
    }
    for (state in listOf(NearbyState.FAILED, NearbyState.UNAVAILABLE, NearbyState.PERMISSION_REQUIRED)) {
        check(action(setOf(ble), state) == NearbyMeshAction.RETRY)
        check(action(both, state, connections = 1) == NearbyMeshAction.STOP)
    }
    println("Nearby mesh panel checks passed")
}
