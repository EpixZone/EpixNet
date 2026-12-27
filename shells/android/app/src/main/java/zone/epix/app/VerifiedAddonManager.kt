package zone.epix.app

import android.net.Uri
import android.os.Handler
import android.os.Looper
import java.io.File
import java.lang.ref.WeakReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.mozilla.geckoview.AllowOrDeny
import org.mozilla.geckoview.GeckoResult
import org.mozilla.geckoview.GeckoRuntime
import org.mozilla.geckoview.GeckoSession
import org.mozilla.geckoview.GeckoWebExecutor
import org.mozilla.geckoview.WebRequest
import org.mozilla.geckoview.WebExtension
import org.mozilla.geckoview.WebExtensionController
import uniffi.epix_ffi.AddonAction
import uniffi.epix_ffi.AddonCandidate
import uniffi.epix_ffi.AddonEngine
import uniffi.epix_ffi.AddonErrorCode
import uniffi.epix_ffi.AddonFailure
import uniffi.epix_ffi.AddonEngineOutcome
import uniffi.epix_ffi.AddonInstalled
import uniffi.epix_ffi.AddonInventory
import uniffi.epix_ffi.AddonPhase
import uniffi.epix_ffi.AddonSession
import uniffi.epix_ffi.EpixNode

internal interface AddonHost {
    val addonHostActive: Boolean
    fun onAddonsChanged()
    fun askAddonPermission(title: String, message: String, answer: (Boolean) -> Unit)
    fun onAddonNewTab(source: WebExtension, details: WebExtension.CreateTabDetails): GeckoResult<GeckoSession>?
    fun onAddonPopup(source: WebExtension, action: WebExtension.Action): GeckoResult<GeckoSession>?
    fun onAddonOptions(source: WebExtension)
    fun onAddonCloseTab(session: GeckoSession): Boolean
    fun onAddonSelectTab(session: GeckoSession): Boolean
}

/** Process-owned ordinary extensions. It never installs wallet delegates or a native message host. */
internal object VerifiedAddonManager {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val main = Handler(Looper.getMainLooper())
    private val lifecycle = AddonLifecycle()
    private var host = WeakReference<AddonHost>(null)
    private var runtime: GeckoRuntime? = null
    private var profile: AddonProfile? = null
    private val startupMutex = Mutex()
    private var snapshot: AddonSession? = null
    private var sessionNode: EpixNode? = null
    private var refreshing = false
    private var maintenance = false
    private var operationFailure: String? = null
    private var installResult: GeckoResult<WebExtension>? = null
    private var candidate: AddonCandidate? = null
    private var stageUri: String? = null
    private var stagedReceipt: AddonProfile.Receipt? = null
    private var mozillaSession: GeckoSession? = null
    private var cancelDownload: (() -> Unit)? = null
    private var approved = emptyList<AddonProfile.Receipt>()
    private var updateId: String? = null
    private var pendingConsent: (() -> Unit)? = null
    private val optionalDenials = mutableSetOf<() -> Unit>()
    private val sessions = mutableSetOf<GeckoSession>()
    private val actions = mutableMapOf<String, WebExtension.Action>()
    private val pageActions = mutableMapOf<Pair<String, GeckoSession>, WebExtension.Action>()
    var extensions: List<WebExtension> = emptyList()
        private set
    var message: String = "Start the node to manage extensions."
        private set
    val installing: Boolean get() = lifecycle.pending != null
    val busy: Boolean get() = refreshing || maintenance || installing
    val ownership get() = snapshot?.managed.orEmpty()
    val canInstall: Boolean get() = !busy && snapshot?.needsReconciliation == false

    suspend fun prepareProfile(files: File): AddonProfile = startupMutex.withLock {
        if (runtime != null) checkNotNull(profile)
        else withContext(Dispatchers.IO) { AddonProfile.prepare(files) }.also { profile = it }
    }

    suspend fun initialize(value: GeckoRuntime, preparedProfile: AddonProfile): Boolean {
        checkMain()
        check(runtime == null || runtime === value)
        runtime = value; profile = preparedProfile
        val controller = value.webExtensionController
        controller.setPromptDelegate(promptDelegate)
        // Migrate older grants through Gecko before opening tabs. Keep the extension
        // and its data so the user can inspect or uninstall it.
        val extensions = controller.list().await()
        for (extension in extensions) {
            val meta = extension.metaData
            if (extension.isBuiltIn || !meta.enabled) continue
            val permissions = meta.requiredPermissions.toList() + meta.optionalPermissions + meta.grantedOptionalPermissions
            if (AddonPolicy.conflicts(permissions)) {
                val disabled = controller.disable(extension, WebExtensionController.EnableSource.USER).await()
                check(!disabled.metaData.enabled) { "Unable to disable an extension that controls network settings." }
            }
        }
        return extensions.any { it.isBuiltIn && controlsProxy(it) }
    }

    private fun controlsProxy(extension: WebExtension): Boolean {
        val meta = extension.metaData
        return meta.enabled && ("proxy" in meta.requiredPermissions || "proxy" in meta.grantedOptionalPermissions)
    }

    suspend fun checkProxyMigration() {
        val extensions = checkNotNull(runtime).webExtensionController.list().await()
        check(extensions.none(::controlsProxy)) { "A previous extension still controls browser routing. Try again." }
    }

    fun attach(value: AddonHost): Long {
        checkMain()
        lifecycle.pending?.let(::cancel)
        pendingConsent?.invoke(); pendingConsent = null
        optionalDenials.toList().forEach { it() }; optionalDenials.clear()
        host = WeakReference(value)
        return lifecycle.attach()
    }

    fun detach(token: Long) {
        checkMain()
        if (!lifecycle.attached(token)) return
        val request = lifecycle.detach(token)
        if (request != null) cancel(request)
        pendingConsent?.invoke(); pendingConsent = null
        optionalDenials.toList().forEach { it() }
        optionalDenials.clear()
        host.clear()
    }

    fun refresh() {
        checkMain()
        if (busy) return
        operationFailure = null
        scope.launch { refreshNow() }
    }

    private suspend fun refreshNow() {
        if (refreshing || runtime == null || lifecycle.pending != null) return
        refreshing = true; changed()
        try {
            val node = checkNotNull(EmbeddedNodeHost.node) { "Start the node to manage extensions." }
            val storage = checkNotNull(profile)
            val engine = checkNotNull(runtime).webExtensionController.list().await().filterNot { it.isBuiltIn }
            val receipts = mutableListOf<AddonProfile.Receipt>()
            val state = withContext(Dispatchers.IO) {
                val opened = if (sessionNode !== node || snapshot == null) node.addonOpenSession(storage.profileId, AddonEngine.GECKO) else checkNotNull(snapshot)
                val native = storage.ledger()
                val inventory = engine.map { ext ->
                    // Inventory every ID, but never attest a store package as a verified xite.
                    val receipt = storage.approvedReceipt(ext.id, ext.metaData.version, native)
                    if (receipt != null) receipts.add(receipt)
                    AddonInstalled(ext.id, ext.metaData.version, receipt?.xiteHash, ext.metaData.enabled)
                }
                node.addonReconcile(opened.sessionId, AddonInventory(inventory, storage.hasStagedPackages()))
            }
            sessionNode = node; snapshot = state; extensions = engine
            approved = receipts.filter { receipt ->
                receipt.fromMozilla || state.managed.any {
                    it.addonId == receipt.addonId && it.version == receipt.version && it.archiveSha256 == receipt.sha256
                }
            }
            // A complete engine inventory is authoritative only after the core has reconciled it.
            if (!state.needsReconciliation) withContext(Dispatchers.IO) {
                val native = storage.ledger()
                native.pending?.let { pending ->
                    if (pending in approved) storage.finishInstall(pending) else storage.clearPending()
                }
                for (record in native.confirmed) {
                    val removed = if (record.fromMozilla) engine.none { it.id == record.addonId }
                        else state.managed.none { it.addonId == record.addonId }
                    if (removed) storage.removed(record.addonId)
                }
            }
            engine.forEach { ext -> if (managed(ext)) bind(ext) }
            message = operationFailure ?: when {
                state.operation?.phase == AddonPhase.STAGED -> "A verified update is staged. Restart the app to finish installing it."
                state.needsReconciliation -> "An interrupted or changed extension needs review before another install."
                else -> "Extensions are ready."
            }
        } catch (error: Exception) {
            snapshot = null
            approved = emptyList()
            message = error.message ?: "Extension state is unavailable."
        } finally { refreshing = false; changed() }
    }

    fun install(source: String, updateId: String? = null) {
        checkMain()
        if (!canInstall || currentHost() == null) return
        operationFailure = null
        val request = lifecycle.begin()
        val session = checkNotNull(snapshot)
        val node = checkNotNull(sessionNode)
        message = "Verifying the xite publisher and package…"; changed()
        scope.launch {
            try {
                val prepared = withContext(Dispatchers.IO) {
                    node.addonPrepare(session.sessionId, source, if (updateId == null) AddonAction.Install else AddonAction.Update(updateId))
                }
                check(AddonPolicy.permits(prepared.addonId, prepared.requiredPermissions, prepared.optionalPermissions)) { "This extension requests a reserved capability." }
                check(lifecycle.prepared(request, prepared.operationId, prepared.addonId, prepared.version, prepared.expiresAtMs.toLong())) { "The extension request was cancelled." }
                candidate = prepared
                this@VerifiedAddonManager.updateId = updateId
                verifyCurrentEngine(prepared.addonId, updateId)
                val staged = withContext(Dispatchers.IO) { node.addonStage(session.sessionId, prepared.operationId, prepared.archiveSha256) }
                val receipt = receipt(prepared)
                val installed = installStaged(request, File(staged.path), receipt)
                withContext(Dispatchers.IO) {
                    check(checkNotNull(profile).installedHash(installed.id) == prepared.archiveSha256) { "Installed archive differs from the verified package." }
                    node.addonReport(session.sessionId, prepared.operationId, AddonEngineOutcome.Installed(installed.id, installed.metaData.version, prepared.archiveSha256))
                    checkNotNull(profile).finishInstall(receipt)
                }
                message = "${prepared.name} installed."
            } catch (error: Exception) {
                val prepared = candidate?.takeIf { it.operationId == request.operationId }
                val postponed = error is WebExtension.InstallException && error.code == WebExtension.InstallException.ErrorCodes.ERROR_POSTPONED
                val recorded = if (postponed && prepared != null && lifecycle.mayComplete(request, prepared.addonId, prepared.version)) {
                    withContext(Dispatchers.IO) {
                        runCatching {
                            val storage = checkNotNull(profile)
                            check(storage.ledger().pending == receipt(prepared) && storage.stagedHash(prepared.addonId) == prepared.archiveSha256) { "The staged archive differs from approval." }
                            node.addonReport(session.sessionId, prepared.operationId, AddonEngineOutcome.Staged(prepared.addonId, prepared.version, prepared.archiveSha256))
                        }.isSuccess
                    }
                } else false
                if (recorded) message = "The verified update is staged. Restart the app to finish installing it."
                else {
                    rememberFailure(error, "Extension installation failed.")
                    withContext(Dispatchers.IO) { runCatching { node.addonCancel(session.sessionId, request.operationId) } }
                }
            } finally {
                finishRequest(request)
            }
        }
    }

    /** The caller has intercepted a user tap on the Mozilla site before the download starts. */
    fun installFromMozilla(session: GeckoSession, source: String, cache: File) {
        checkMain()
        if (!canInstall || currentHost() == null || session !in sessions) return
        operationFailure = null
        val request = lifecycle.begin()
        mozillaSession = session
        message = "Downloading the extension from addons.mozilla.org…"; changed()
        scope.launch {
            var archive: File? = null
            try {
                val file = withContext(Dispatchers.IO) { File.createTempFile("amo-", ".xpi", cache) }
                archive = file
                check(lifecycle.live(request)) { "The extension request was cancelled." }
                val receipt = downloadFromMozilla(source, file)
                check(lifecycle.prepared(request, null, receipt.addonId, receipt.version, System.currentTimeMillis() + 300_000)) {
                    "The extension request was cancelled."
                }
                verifyCurrentEngine(receipt.addonId, null)
                val installed = installStaged(request, file, receipt)
                withContext(Dispatchers.IO) { checkNotNull(profile).finishInstall(receipt) }
                message = "${installed.metaData.name ?: installed.id} installed."
            } catch (error: Exception) {
                if (lifecycle.live(request)) rememberFailure(error, "Could not install the extension from addons.mozilla.org.")
            } finally {
                withContext(Dispatchers.IO) { archive?.delete() }
                finishRequest(request)
            }
        }
    }

    private suspend fun downloadFromMozilla(source: String, file: File): AddonProfile.Receipt {
        // Use the same Gecko route as the tab. Never follow a redirect to a different package.
        val executor = GeckoWebExecutor(checkNotNull(runtime))
        try {
            return withTimeout(120_000) {
                val job = coroutineContext.job
                cancelDownload = { job.cancel() }
                // Gecko documents fetch flags as combinable, but its @IntDef omits flag = true.
                @Suppress("WrongConstant")
                val response = executor.fetch(
                    WebRequest.Builder(source).build(),
                    GeckoWebExecutor.FETCH_FLAGS_ANONYMOUS or GeckoWebExecutor.FETCH_FLAGS_NO_REDIRECTS,
                ).await { it.body?.close() }
                response.body.use { body ->
                    check(response.isSecure && response.statusCode == 200 && response.uri == source && !response.redirected && body != null) {
                        "Unable to download this extension from addons.mozilla.org."
                    }
                    cancelDownload = { job.cancel(); runCatching { body.close() } }
                    withContext(Dispatchers.IO) { MozillaAddon.stage(body, file) { ensureActive() } }
                }
            }
        } finally { cancelDownload = null }
    }

    private suspend fun installStaged(request: AddonLifecycle.Request, file: File, receipt: AddonProfile.Receipt): WebExtension {
        check(lifecycle.live(request)) { "The extension request was cancelled." }
        val uri = Uri.fromFile(file).toString()
        stageUri = uri
        stagedReceipt = receipt
        message = "Checking the Mozilla signature…"; changed()
        val expiry = scope.launch {
            delay((request.expiry - System.currentTimeMillis()).coerceAtLeast(0))
            if (lifecycle.pending === request && request.phase != AddonLifecycle.Phase.APPROVED) cancel(request)
        }
        try {
            val result = checkNotNull(runtime).webExtensionController.install(uri)
            installResult = result
            val installed = result.await()
            check(lifecycle.mayComplete(request, installed.id, installed.metaData.version) && permitted(installed)) {
                "Installation finished after its approval was cancelled or changed."
            }
            return installed
        } finally { expiry.cancel() }
    }

    private suspend fun finishRequest(request: AddonLifecycle.Request) {
        pendingConsent?.invoke(); pendingConsent = null
        if (lifecycle.finish(request)) {
            installResult = null; candidate = null; stageUri = null; updateId = null
            stagedReceipt = null; mozillaSession = null
        }
        changed(); refreshNow()
    }

    fun cancel() { lifecycle.pending?.let(::cancel) }
    private fun cancel(request: AddonLifecycle.Request) {
        lifecycle.reconcile(request)
        pendingConsent?.invoke(); pendingConsent = null
        installResult?.cancel()
        if (mozillaSession != null) {
            cancelDownload?.invoke()
            return
        }
        val session = snapshot ?: return
        scope.launch(Dispatchers.IO) { runCatching { sessionNode?.addonCancel(session.sessionId, request.operationId) } }
    }

    fun setEnabled(extension: WebExtension, enabled: Boolean) {
        if (busy || !managed(extension) || !permitted(extension)) return
        operationFailure = null
        maintenance = true; changed()
        scope.launch {
            try {
                val controller = checkNotNull(runtime).webExtensionController
                if (enabled) {
                    val current = controller.list().await().singleOrNull { it.id == extension.id }
                    val owned = approval(extension)
                    check(current != null && owned != null && managed(current) && permitted(current)) { "The installed extension changed." }
                    check(withContext(Dispatchers.IO) { checkNotNull(profile).installedHash(current.id) } == owned.sha256) { "The installed extension archive changed." }
                    controller.enable(current, WebExtensionController.EnableSource.USER).await()
                }
                else controller.disable(extension, WebExtensionController.EnableSource.USER).await()
            } catch (error: Exception) { rememberFailure(error, "Unable to change extension state.") }
            finally { maintenance = false; refreshNow() }
        }
    }

    fun uninstall(extension: WebExtension) {
        if (busy || AddonPolicy.reserved(extension.id) || extension.isBuiltIn) return
        val session = snapshot ?: return
        val node = sessionNode ?: return
        operationFailure = null
        maintenance = true; changed()
        scope.launch {
            try {
                val operation = if (managed(extension) && !fromMozilla(extension)) withContext(Dispatchers.IO) { node.addonBeginUninstall(session.sessionId, extension.id) } else null
                checkNotNull(runtime).webExtensionController.uninstall(extension).awaitVoid()
                withContext(Dispatchers.IO) {
                    if (operation != null) node.addonReport(session.sessionId, operation.operationId, AddonEngineOutcome.Uninstalled(extension.id))
                    checkNotNull(profile).removed(extension.id)
                }
            } catch (error: Exception) { rememberFailure(error, "Unable to remove extension.") }
            finally { maintenance = false; refreshNow() }
        }
    }

    fun clickAction(extension: WebExtension, session: GeckoSession) {
        if (!managed(extension) || !extension.metaData.enabled || busy) return
        checkNotNull(runtime).webExtensionController.setTabActive(session, true)
        val action = pageActions[extension.id to session]?.let { override -> actions[extension.id]?.let { override.withDefault(it) } ?: override } ?: actions[extension.id]
        if (action != null) action.takeUnless { it.enabled == false }?.click()
        else currentHost()?.onAddonOptions(extension)
    }

    fun bindSession(session: GeckoSession) {
        sessions.add(session)
        extensions.filter(::managed).forEach { bindSession(it, session) }
    }
    fun unbindSession(session: GeckoSession) {
        if (session === mozillaSession) cancel()
        sessions.remove(session)
        pageActions.keys.filter { it.second === session }.forEach { pageActions.remove(it) }
        extensions.forEach { session.webExtensionController.setTabDelegate(it, null); session.webExtensionController.setActionDelegate(it, null) }
    }
    fun selectSession(session: GeckoSession) { sessions.forEach { runtime?.webExtensionController?.setTabActive(it, it === session) } }

    private fun bind(extension: WebExtension) {
        if (!permitted(extension)) return
        extension.setActionDelegate(actionDelegate)
        extension.tabDelegate = tabDelegate
        sessions.forEach { bindSession(extension, it) }
    }
    private fun bindSession(extension: WebExtension, session: GeckoSession) {
        session.webExtensionController.setActionDelegate(extension, actionDelegate)
        session.webExtensionController.setTabDelegate(extension, object : WebExtension.SessionTabDelegate {
            override fun onCloseTab(source: WebExtension?, value: GeckoSession): GeckoResult<AllowOrDeny> =
                if (source?.id == extension.id && managed(extension) && currentHost()?.onAddonCloseTab(value) == true) GeckoResult.allow() else GeckoResult.deny()
            override fun onUpdateTab(source: WebExtension, value: GeckoSession, details: WebExtension.UpdateTabDetails): GeckoResult<AllowOrDeny> {
                if (source.id != extension.id || value !in sessions || !managed(extension) ||
                    !AddonPolicy.permitsNavigation(extension.metaData.baseUrl, details.url)) return GeckoResult.deny()
                if (details.active == true && currentHost()?.onAddonSelectTab(value) != true) return GeckoResult.deny()
                return GeckoResult.allow()
            }
        })
    }
    private val actionDelegate = object : WebExtension.ActionDelegate {
        override fun onBrowserAction(extension: WebExtension, session: GeckoSession?, action: WebExtension.Action) {
            if (!managed(extension)) return
            if (session == null) actions[extension.id] = action else if (session in sessions) pageActions[extension.id to session] = action
            changed()
        }
        override fun onPageAction(extension: WebExtension, session: GeckoSession?, action: WebExtension.Action) = onBrowserAction(extension, session, action)
        override fun onTogglePopup(extension: WebExtension, action: WebExtension.Action): GeckoResult<GeckoSession>? =
            if (managed(extension)) currentHost()?.onAddonPopup(extension, action) else null
        override fun onOpenPopup(extension: WebExtension, action: WebExtension.Action): GeckoResult<GeckoSession>? = onTogglePopup(extension, action)
    }
    private val tabDelegate = object : WebExtension.TabDelegate {
        override fun onOpenOptionsPage(source: WebExtension) {
            if (managed(source)) currentHost()?.onAddonOptions(source)
        }
        override fun onNewTab(source: WebExtension, details: WebExtension.CreateTabDetails): GeckoResult<GeckoSession>? =
            if (managed(source) && AddonPolicy.permitsNavigation(source.metaData.baseUrl, details.url)) currentHost()?.onAddonNewTab(source, details) else null
    }
    private val promptDelegate = object : WebExtensionController.PromptDelegate {
        override fun onInstallPromptRequest(extension: WebExtension, permissions: Array<String>, origins: Array<String>, dataCollectionPermissions: Array<String>): GeckoResult<WebExtension.PermissionPromptResponse> {
            val result = GeckoResult<WebExtension.PermissionPromptResponse>()
            val denied = WebExtension.PermissionPromptResponse(false, false, false)
            val request = lifecycle.pending
            val receipt = stagedReceipt
            if (request == null || receipt == null || !permitted(extension) || AddonPolicy.conflicts(permissions.asList()) ||
                extension.metaData.downloadUrl != stageUri ||
                !lifecycle.prompt(request, extension.id, extension.metaData.version, System.currentTimeMillis())) return GeckoResult.fromValue(denied)
            val host = currentHost() ?: return GeckoResult.fromValue(denied)
            var settled = false
            fun deny() { if (!settled) { settled = true; result.complete(denied) } }
            pendingConsent = ::deny
            val xite = candidate
            val source = if (xite == null) "Source: addons.mozilla.org"
                else "Publisher: ${xite.publisher}\nPackage: ${xite.innerPath}"
            val meta = extension.metaData
            val access = (xite?.requiredPermissions.orEmpty() + xite?.hostPermissions.orEmpty() +
                meta.requiredPermissions + meta.requiredOrigins + permissions + origins).distinct()
            val collection = (meta.requiredDataCollectionPermissions.toList() + dataCollectionPermissions).distinct()
            val text = "$source\nExtension: ${extension.id}\nVersion: ${meta.version}\n\nMozilla signature verified.\n\n" +
                "Required permissions and host access:\n${access.joinToString("\n").ifEmpty { "None" }}\n\n" +
                "Data collection:\n${collection.joinToString("\n").ifEmpty { "None" }}\n\n" +
                "Xites share this browser's loopback host. Host access can cover multiple xites."
            host.askAddonPermission("Install ${meta.name ?: xite?.name ?: extension.id}?", text) { allowed ->
                if (!allowed || settled || !lifecycle.live(request)) { deny(); return@askAddonPermission }
                scope.launch {
                    try {
                        verifyCurrentEngine(receipt.addonId, updateId)
                        check(!settled && lifecycle.approve(request, System.currentTimeMillis())) { "The approval expired or was cancelled." }
                        withContext(Dispatchers.IO) { checkNotNull(profile).beginInstall(receipt) }
                        if (!settled && lifecycle.live(request)) {
                            settled = true; result.complete(WebExtension.PermissionPromptResponse(true, false, false))
                        } else deny()
                    } catch (_: Exception) { deny() }
                }
            }
            return result
        }
        override fun onUpdatePrompt(extension: WebExtension, newPermissions: Array<String>, newOrigins: Array<String>, newDataCollectionPermissions: Array<String>): GeckoResult<AllowOrDeny> = GeckoResult.deny()
        override fun onOptionalPrompt(extension: WebExtension, permissions: Array<String>, origins: Array<String>, dataCollectionPermissions: Array<String>): GeckoResult<AllowOrDeny> {
            if (busy || !managed(extension) || !permitted(extension) || !AddonPolicy.permits(extension.id, permissions.toList(), emptyList())) return GeckoResult.deny()
            val owner = approval(extension) ?: return GeckoResult.deny()
            val host = currentHost() ?: return GeckoResult.deny()
            val result = GeckoResult<AllowOrDeny>(); var settled = false
            lateinit var deny: () -> Unit
            fun answer(allowed: Boolean) {
                if (settled) return
                settled = true; optionalDenials.remove(deny)
                result.complete(if (allowed && !busy && currentHost() === host && owner == approval(extension)) AllowOrDeny.ALLOW else AllowOrDeny.DENY)
            }
            deny = { answer(false) }; optionalDenials.add(deny)
            host.askAddonPermission("Additional extension permissions", "${extension.metaData.name ?: extension.id}\n\n${(permissions.toList() + origins.toList() + dataCollectionPermissions.toList()).joinToString("\n")}\n\nLoopback host access may cover multiple xites.", ::answer)
            return result
        }
    }

    private suspend fun verifyCurrentEngine(addonId: String, updating: String?) {
        val current = checkNotNull(runtime).webExtensionController.list().await()
        val existing = current.filter { it.id == addonId }
        val storage = checkNotNull(profile)
        val expected = snapshot?.managed?.firstOrNull { it.addonId == updating }
        if (updating == null) {
            check(existing.isEmpty()) { "This extension is already installed. Manage it in Extensions." }
            check(withContext(Dispatchers.IO) { storage.installedHash(addonId) } == null) { "This extension ID already has a profile archive." }
        } else {
            check(updating == addonId && expected != null && existing.size == 1 && existing.single().metaData.version == expected.version && permitted(existing.single())) { "The installed extension changed while verifying its update." }
            check(withContext(Dispatchers.IO) { storage.installedHash(updating) } == expected.archiveSha256) { "The installed extension archive changed." }
        }
        check(!withContext(Dispatchers.IO) { storage.hasStagedPackages() }) { "Another extension update is staged." }
    }

    private fun rememberFailure(error: Exception, fallback: String) {
        operationFailure = when {
            error is AddonFailure.Rejected && error.code == AddonErrorCode.CANCELLED -> null
            error is AddonFailure.Rejected -> error.detail.ifBlank { fallback }
            error is WebExtension.InstallException -> when (error.code) {
                WebExtension.InstallException.ErrorCodes.ERROR_USER_CANCELED -> null
                WebExtension.InstallException.ErrorCodes.ERROR_SIGNEDSTATE_REQUIRED -> "The package has no valid Mozilla signature."
                WebExtension.InstallException.ErrorCodes.ERROR_CORRUPT_FILE -> "Gecko rejected the package because it is corrupt or its Mozilla signature is invalid."
                else -> error.message ?: fallback
            }
            else -> error.message ?: fallback
        }
        message = operationFailure ?: "Extension installation cancelled."
    }

    private fun receipt(value: AddonCandidate) = AddonProfile.Receipt(value.addonId, value.version, value.archiveSha256)
    private fun permitted(extension: WebExtension): Boolean = !extension.isBuiltIn && !extension.metaData.temporary &&
        extension.metaData.signedState == WebExtension.SignedStateFlags.SIGNED &&
        extension.metaData.blocklistState == WebExtension.BlocklistStateFlags.NOT_BLOCKED &&
        AddonPolicy.permits(extension.id, extension.metaData.requiredPermissions.toList(),
            extension.metaData.optionalPermissions.toList() + extension.metaData.grantedOptionalPermissions)
    private fun approval(extension: WebExtension) = approved.singleOrNull {
        it.addonId == extension.id && it.version == extension.metaData.version
    }
    fun fromMozilla(extension: WebExtension) = approval(extension)?.fromMozilla == true
    private fun managed(extension: WebExtension) = approval(extension) != null
    private fun currentHost(): AddonHost? = host.get()?.takeIf { it.addonHostActive }
    private fun changed() { currentHost()?.onAddonsChanged() }
    private fun checkMain() = check(Looper.myLooper() === Looper.getMainLooper())
    private suspend fun GeckoResult<Void>.awaitVoid(): Unit = suspendCancellableCoroutine { continuation ->
        withHandler(main).accept({ if (continuation.isActive) continuation.resume(Unit) }, { error -> if (continuation.isActive) continuation.resumeWithException(error ?: IllegalStateException("Gecko operation failed")) })
    }
}

internal suspend fun <T : Any> GeckoResult<T>.await(discard: (T) -> Unit = {}): T = suspendCancellableCoroutine { continuation ->
    val main = Handler(Looper.getMainLooper())
    withHandler(main).accept({ value ->
        if (value != null) continuation.resume(value) { _, unused, _ -> runCatching { discard(unused) } }
        else if (continuation.isActive) continuation.resumeWithException(IllegalStateException("Gecko returned no result"))
    }, { error -> if (continuation.isActive) continuation.resumeWithException(error ?: IllegalStateException("Gecko operation failed")) })
    continuation.invokeOnCancellation { main.post { cancel() } }
}
