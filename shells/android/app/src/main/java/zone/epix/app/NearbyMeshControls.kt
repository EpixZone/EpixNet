package zone.epix.app

/** A switch opts in immediately. The button acts only on selected radios. */
internal enum class NearbyMeshAction(val label: String) {
    START("Start nearby mesh"),
    RETRY("Retry nearby mesh"),
    STOP("Stop nearby mesh"),
}

internal fun nearbyMeshAction(
    selected: Set<NearbyKind>,
    statuses: Map<NearbyKind, NearbyStatus>,
    connections: Map<NearbyKind, Int>,
    startFailed: Boolean,
): NearbyMeshAction? {
    var retry = startFailed
    for (kind in selected) {
        // A live radio takes priority over a failure on the other radio.
        if ((connections[kind] ?: 0) > 0) return NearbyMeshAction.STOP
        when (statuses[kind]?.state) {
            NearbyState.STARTING, NearbyState.DISCOVERING -> return NearbyMeshAction.STOP
            NearbyState.FAILED, NearbyState.UNAVAILABLE, NearbyState.PERMISSION_REQUIRED -> retry = true
            NearbyState.STOPPED, NearbyState.UNSUPPORTED, null -> Unit
        }
    }
    if (selected.all { statuses[it]?.state == NearbyState.UNSUPPORTED }) return null
    return if (retry) NearbyMeshAction.RETRY else NearbyMeshAction.START
}
