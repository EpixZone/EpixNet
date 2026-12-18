package zone.epix.app

import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** Activity-owned permission prompts and controls. The service owns all radio work. */
internal class NearbyMeshUi(
    private val activity: AppCompatActivity,
    private val scope: CoroutineScope,
    private val showDialog: (AlertDialog, () -> Unit) -> Unit,
) {
    private var dialog: AlertDialog? = null
    private var pendingEnable = emptySet<NearbyKind>()
    private var observer: Job? = null
    private var updating = false
    private val switches = mutableMapOf<NearbyKind, Switch>()
    private val details = mutableMapOf<NearbyKind, TextView>()
    private var summary: TextView? = null
    private var actionButton: Button? = null
    private var failure: String? = null
    private val hotspot = NearbyHotspotPanel(activity)
    private val permissionPrompt = activity.registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        val kinds = pendingEnable
        pendingEnable = emptySet()
        if (kinds.isNotEmpty() && !activity.isDestroyed && !activity.isFinishing) enableGranted(kinds)
    }

    fun show() {
        dialog?.let { it.show(); return }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(12), dp(24), dp(12))
        }
        content.addView(label("Connect directly to nearby EpixNet devices without internet. Your device can relay mesh traffic while connected."))
        if (Build.VERSION.SDK_INT in 29..32) {
            val discovery = if (Build.VERSION.SDK_INT <= 30) "nearby discovery and hotspots" else "Wi-Fi Aware and hotspots"
            content.addView(label("Android requires location permission for $discovery on this version. Nearby mesh does not read your position. On this version, finding new devices pauses while EpixNet is closed."))
        }
        summary = label("").apply {
            setPadding(0, dp(16), 0, dp(12))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        content.addView(summary)
        for (kind in NearbyKind.entries) {
            val capability = capability(kind)
            val toggle = Switch(activity).apply {
                text = if (kind == NearbyKind.BLE) "Bluetooth" else "Wi-Fi Aware"
                textSize = 17f
                minimumHeight = dp(56)
                isEnabled = capability.supported
                setOnCheckedChangeListener { _, checked ->
                    if (!updating) {
                        failure = null
                        if (checked) requestEnable(setOf(kind)) else {
                            NearbyMeshSettings.setWanted(activity, kind, false)
                            NearbyMeshService.resumeIfWanted(activity)
                            render(NearbyMeshSettings.state.value)
                        }
                    }
                }
            }
            switches[kind] = toggle
            content.addView(toggle, LinearLayout.LayoutParams(-1, -2))
            details[kind] = label(capability.detail).apply { setPadding(0, 0, 0, dp(16)) }
            content.addView(details.getValue(kind))
        }
        val sheet = AlertDialog.Builder(activity).setTitle("Nearby mesh")
            .setView(ScrollView(activity).apply { addView(content) })
            .setPositiveButton("Done", null).create()
        hotspot.attach(content, sheet)
        actionButton = Button(activity).apply {
            isAllCaps = false
            minimumHeight = dp(48)
        }
        content.addView(actionButton, LinearLayout.LayoutParams(-1, -2))
        content.addView(Button(activity).apply {
            text = "Android radio settings"
            isAllCaps = false
            minimumHeight = dp(48)
            setOnClickListener {
                runCatching { activity.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                    .onFailure { activity.startActivity(Intent(Settings.ACTION_SETTINGS)) }
            }
        }, LinearLayout.LayoutParams(-1, -2))
        dialog = sheet
        showDialog(sheet) {
            hotspot.detach()
            observer?.cancel()
            observer = null
            dialog = null
            summary = null
            actionButton = null
            switches.clear()
            details.clear()
        }
        render(NearbyMeshSettings.state.value)
        observer = scope.launch { NearbyMeshSettings.state.collect(::render) }
    }

    private fun requestEnable(kinds: Set<NearbyKind>) {
        if (pendingEnable.isNotEmpty()) return
        val supported = kinds.filter { capability(it).supported }.toSet()
        if (supported.isEmpty()) return
        val permissions = nearbyPermissionRequest(
            supported.flatMap { NearbyMeshSettings.missing(activity, it) }, Build.VERSION.SDK_INT,
        ).toMutableSet()
        if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            permissions.add("android.permission.POST_NOTIFICATIONS")
        }
        if (permissions.isEmpty()) enableGranted(supported) else {
            pendingEnable = supported
            runCatching { permissionPrompt.launch(permissions.toTypedArray()) }.onFailure {
                pendingEnable = emptySet()
                failure = "Permission could not be requested. Try again from EpixNet."
                render(NearbyMeshSettings.state.value)
            }
        }
    }

    private fun enableGranted(kinds: Set<NearbyKind>) {
        failure = null
        for (kind in kinds) {
            val granted = capability(kind).supported && NearbyMeshSettings.missing(activity, kind).isEmpty()
            NearbyMeshSettings.setWanted(activity, kind, granted)
            if (!granted) failure = "Nearby permission was not granted. You can allow it in Android's app settings."
        }
        if (!NearbyMeshService.resumeIfWanted(activity, explicit = true)) {
            failure = "Nearby connections could not start. Keep EpixNet open and try again."
        }
        render(NearbyMeshSettings.state.value)
    }

    private fun render(state: NearbyUiState) {
        updating = true
        val selected = NearbyKind.entries.filter { NearbyMeshSettings.wanted(activity, it) }.toSet()
        val action = nearbyMeshAction(selected, state.statuses, state.connections, failure != null)
        val message = failure ?: when {
            selected.isEmpty() -> "Turn on a radio to start nearby mesh."
            action == null -> "The selected radios are unavailable."
            action == NearbyMeshAction.STOP -> "Nearby mesh is on."
            action == NearbyMeshAction.RETRY -> "Nearby mesh could not start."
            else -> state.policy
        }
        if (summary?.text != message) summary?.text = message
        actionButton?.apply {
            visibility = if (action == null) View.GONE else View.VISIBLE
            text = action?.label
            setOnClickListener {
                when (action) {
                    NearbyMeshAction.STOP -> stopNearby()
                    NearbyMeshAction.START, NearbyMeshAction.RETRY -> requestEnable(selected)
                    null -> Unit
                }
            }
        }
        for (kind in NearbyKind.entries) {
            val supported = capability(kind)
            switches[kind]?.isEnabled = supported.supported
            switches[kind]?.isChecked = kind in selected
            val count = state.connections[kind] ?: 0
            details[kind]?.text = when {
                !supported.supported -> supported.detail
                kind !in selected -> "Off"
                NearbyMeshSettings.missing(activity, kind).isNotEmpty() -> "Nearby permission is needed"
                kind == NearbyKind.BLE && state.fastWifi > 0 -> if (count == 1) {
                    "1 nearby connection over Wi-Fi"
                } else {
                    "$count nearby connections · ${state.fastWifi} over Wi-Fi"
                }
                count > 0 -> if (count == 1) "1 nearby connection" else "$count nearby connections"
                else -> state.statuses[kind]?.detail ?: "Starting"
            }
        }
        hotspot.render(state, NearbyKind.BLE in selected)
        updating = false
    }

    private fun stopNearby() {
        // Match the notification's Stop action. Leave global mesh policy alone.
        pendingEnable = emptySet()
        failure = null
        NearbyKind.entries.forEach { NearbyMeshSettings.setWanted(activity, it, false) }
        NearbyMeshService.resumeIfWanted(activity)
        render(NearbyMeshSettings.state.value)
    }

    private fun capability(kind: NearbyKind): NearbyCapability = when {
        Build.VERSION.SDK_INT < 29 -> NearbyCapability(false, "Nearby radio connections require Android 10 or later")
        kind == NearbyKind.BLE -> NearbyCapability(
            activity.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE),
            "Bluetooth Low Energy is not supported on this device",
        )
        else -> NearbyCapability(
            activity.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE),
            "Wi-Fi Aware is not supported on this device",
        )
    }

    private fun label(value: String) = TextView(activity).apply {
        text = value
        textSize = 14f
        gravity = Gravity.START
    }
    private fun dp(value: Int) = (value * activity.resources.displayMetrics.density + 0.5f).toInt()
}
