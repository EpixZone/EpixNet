package zone.epix.app

import android.app.AlertDialog
import android.content.pm.PackageManager
import android.os.Build
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

/** Sharing is a separate one-shot choice. Merely enabling Bluetooth never prompts for Wi-Fi. */
internal class NearbyHotspotPanel(private val activity: AppCompatActivity) {
    private var panel: Views? = null
    private var permissionPending = false
    private var error: String? = null
    private val permissions = activity.registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        if (permissionPending && !activity.isDestroyed && !activity.isFinishing) {
            permissionPending = false
            if (missingHotspotPermissions(activity).isEmpty()) setSharing(true)
            else showError("Wi-Fi permission was not granted.")
        }
    }

    fun attach(parent: LinearLayout, dialog: AlertDialog) {
        if (Build.VERSION.SDK_INT < 29 || !activity.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI)) return
        panel = Views(dialog).also { parent.addView(it.content) }
    }

    fun detach() {
        panel?.hideDetails()
        panel = null
        permissionPending = false
        error = null
    }

    fun render(state: NearbyUiState, selected: Boolean) {
        val views = panel ?: return
        val active = selected && state.statuses[NearbyKind.BLE]?.state == NearbyState.DISCOVERING
        views.content.visibility = if (active) View.VISIBLE else View.GONE
        if (!active) {
            views.hideDetails()
            permissionPending = false
            error = null
            return
        }
        val status = state.hotspot
        val issue = error ?: status.problem
        views.note.text = when {
            issue != null -> "$issue EpixNet can still use Bluetooth or shared Wi-Fi."
            status.credentials != null -> "Hotspot on. On the other phone, join this network in Wi-Fi settings, then return to EpixNet."
            status.requested -> "Starting a local Wi-Fi hotspot…"
            else -> "EpixNet uses shared Wi-Fi automatically. If needed, host a temporary hotspot without internet. This may disconnect your current Wi-Fi."
        }
        val requested = status.requested
        views.action.isEnabled = !permissionPending
        views.action.text = if (requested) "Stop Wi-Fi hotspot" else "Start Wi-Fi hotspot"
        views.action.setOnClickListener {
            if (requested) setSharing(false) else requestSharing()
        }
        if (views.revealed !== status.credentials) views.hideDetails()
        views.show.visibility = if (status.credentials == null) View.GONE else View.VISIBLE
    }

    private fun requestSharing() {
        if (permissionPending) return
        hotspotUnavailable(activity)?.let { showError(it); return }
        val missing = missingHotspotPermissions(activity)
        if (missing.isEmpty()) { setSharing(true); return }
        permissionPending = true
        panel?.action?.isEnabled = false
        runCatching { permissions.launch(missing.toTypedArray()) }.onFailure {
            permissionPending = false
            showError("Android could not request Wi-Fi access.")
        }
    }

    private fun setSharing(enabled: Boolean) {
        error = null
        panel?.hideDetails()
        if (!NearbyMeshService.setHotspot(activity, enabled)) {
            showError("Android could not change the hotspot. Try again from EpixNet.")
        } else {
            refresh()
        }
    }

    private fun showError(message: String) {
        error = message
        refresh()
    }

    private fun refresh() = render(NearbyMeshSettings.state.value, NearbyMeshSettings.wanted(activity, NearbyKind.BLE))

    private inner class Views(private val dialog: AlertDialog) {
        private fun button() = Button(activity).apply {
            minimumHeight = (48 * resources.displayMetrics.density).toInt()
            isAllCaps = false
        }

        val note = TextView(activity).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        val action = button()
        val show = button().apply {
            text = "Show joining details"
            setOnClickListener { if (revealed == null) showDetails() else hideDetails() }
        }
        private val details = TextView(activity).apply {
            visibility = View.GONE
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            if (Build.VERSION.SDK_INT >= 29) importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO
        }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            addView(note)
            addView(details)
            addView(show, LinearLayout.LayoutParams(-1, -2))
            addView(action, LinearLayout.LayoutParams(-1, -2))
        }
        var revealed: NearbyHotspotCredentials? = null
            private set
        private var addedSecure = false

        private fun showDetails() {
            val credentials = NearbyMeshSettings.state.value.hotspot.credentials ?: return
            val window = dialog.window ?: return
            val secure = WindowManager.LayoutParams.FLAG_SECURE
            addedSecure = window.attributes.flags and secure == 0
            if (addedSecure) window.addFlags(secure)
            revealed = credentials
            details.text = "Network  ${credentials.ssid}\nPassword  ${credentials.password}"
            details.visibility = View.VISIBLE
            show.text = "Hide joining details"
        }

        fun hideDetails() {
            details.text = ""
            details.visibility = View.GONE
            revealed = null
            show.text = "Show joining details"
            if (addedSecure) dialog.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            addedSecure = false
        }
    }
}
