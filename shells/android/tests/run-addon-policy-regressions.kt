package zone.epix.app

fun main() {
    var checks = 0
    fun expect(value: Boolean) { check(value); checks++ }
    for (id in listOf("wallet@epix.zone", "THEME@EPIX.ZONE", "browser-ext@epix.zone", "installer@epix.zone", "Other@EPIX.Zone", "zone.epix.nmh", "epix-internal-ui")) {
        expect(!AddonPolicy.permits(id, emptyList(), emptyList()))
    }
    for (permission in listOf("nativeMessaging", "nativeMessagingFromContent", "nativeMessagingFromAddon",
        "geckoViewAddons", "experiment_apis", "experiments.network", "management", "mozillaAddons",
        "mozillaAddonsTheme", "proxy", "dns", "privacy", "browserSettings", "Proxy", "DNS", "BROWSERSETTINGS")) {
        expect(AddonPolicy.conflicts(listOf("storage", permission)))
        expect(!AddonPolicy.permits("extension@example.invalid", listOf(permission), emptyList()))
        expect(!AddonPolicy.permits("extension@example.invalid", emptyList(), listOf(permission)))
    }
    expect(AddonPolicy.permits("extension@example.invalid", listOf("tabs", "storage"), listOf("bookmarks")))
    val base = "moz-extension://test-extension/"
    for (url in listOf("https://example.com/", "http://127.0.0.1:43110/site/", "$base/options.html", "about:blank")) {
        expect(AddonPolicy.permitsNavigation(base, url))
    }
    for (url in listOf("moz-extension://wallet-extension/popup.html", "file:///data/private", "javascript:alert(1)", "resource://android/assets/", "chrome://geckoview/", "https://name:secret@example.com/", "not a URL")) {
        expect(!AddonPolicy.permitsNavigation(base, url))
    }
    val state = AddonLifecycle()
    val firstAttachment = state.attach()
    val first = state.begin()
    expect(!state.approve(first, 0))
    expect(state.prepared(first, "operation-one", "extension@example.invalid", "1", 100))
    expect(!state.prompt(first, "wallet@epix.zone", "1", 1))
    expect(!state.prompt(first, "extension@example.invalid", "2", 1))
    expect(!state.prompt(first, "extension@example.invalid", "1", 100))
    expect(state.prompt(first, "extension@example.invalid", "1", 99))
    expect(!state.prompt(first, "extension@example.invalid", "1", 99))
    expect(!state.approve(first, 100))
    expect(state.approve(first, 99))
    expect(state.mayComplete(first, "extension@example.invalid", "1"))
    expect(!state.mayComplete(first, "extension@example.invalid", "2"))
    expect(state.detach(firstAttachment) === first)
    expect(!state.mayComplete(first, "extension@example.invalid", "1"))
    val nextAttachment = state.attach()
    expect(!state.attached(firstAttachment))
    expect(state.attached(nextAttachment))
    expect(state.detach(firstAttachment) == null)
    expect(!state.live(first))
    expect(runCatching { state.begin() }.isFailure)
    expect(state.finish(first))
    val second = state.begin()
    expect(!state.finish(first))
    expect(state.pending === second)
    expect(state.prepared(second, "operation-two", "other@example.invalid", "3", 200))
    expect(state.prompt(second, "other@example.invalid", "3", 150))
    state.reconcile(second)
    expect(!state.approve(second, 151))
    expect(state.detach(nextAttachment) === second)
    expect(state.finish(second))
    expect(runCatching { state.begin() }.isFailure)
    for (text in listOf(
        "// normal generated prefs\nuser_pref(\"unrelated\", 42);\nuser_pref(\"extensions.update.enabled\", false);",
        "user_pref(\"xpinstall.signatures.required\", true); user_pref(\"xpinstall.signatures.dev-root\",false);",
        "user_pref(\"unrelated\", \"line\\nquote\\\"\"); /*comment*/ user_pref(\"extensions.update.autoUpdateDefault\",false);",
    )) expect(runCatching { GeckoAddonPrefs.check(text) }.isSuccess)
    for (text in listOf(
        "user_pref(\"extensions.update.enabled\",true);",
        "user_pref(\"xpinstall.signatures.required\",false);",
        "user_pref(\"xpinstall.signatures.dev-root\",true);",
        "user_pref(\"xpinstall.signatures.weakSignaturesTemporarilyAllowed\",true);",
        "user_pref(\"extensions.update.enabled\",false);user_pref(\"extensions.update.enabled\",true);",
        "user_pref(\"extensions.\\u0075pdate.enabled\",true);",
        "user_pref(\"extensions.update.autoUpdateDefault\",\"false\");",
        "/* never closed", "user_pref(\"x\",false);exec();", "user_pref(\"x\", 1.5);",
    )) expect(runCatching { GeckoAddonPrefs.check(text) }.isFailure)
    expect(AddonProfile.selectProfile("[General]\nStartWithLastProfile=1\n[Profile0]\nName=default\nIsRelative=1\nPath=abc.default\nDefault=1") == "abc.default")
    for (text in listOf(
        "[Profile0]\nIsRelative=1\nPath=../../other", "[Profile0]\nIsRelative=0\nPath=/tmp/other",
        "[Profile0]\nIsRelative=1\nPath=.", "[Profile0]\nIsRelative=1\nPath=..",
        "[Profile0]\nIsRelative=1\nPath=a\n[Profile1]\nIsRelative=1\nPath=b",
        "[Profile0]\nIsRelative=1\nPath=a\n[InstallFoo]\nDefault=a",
    )) expect(runCatching { AddonProfile.selectProfile(text) }.isFailure)
    val folder = java.nio.file.Files.createTempDirectory("epix-addon-profile-test-").toFile()
    try {
        val profile = AddonProfile.prepare(folder)
        expect(AddonProfile.hex64(profile.profileId))
        expect(AddonProfile.prepare(folder).profileId == profile.profileId)
        val runtimeConfig = profile.browserRuntimeConfig(55331, true)
        expect(runtimeConfig.readText().startsWith(AddonProfile.CONFIG))
        expect(runtimeConfig.readText().contains("network.proxy.socks_port: 55331"))
        expect(runtimeConfig.readText().contains("network.proxy.failover_direct: false"))
        expect(runtimeConfig.readText().contains("network.proxy.allow_bypass: false"))
        expect(runtimeConfig.readText().contains("network.proxy.type: 1"))
        expect(runtimeConfig.readText().contains("network.proxy.no_proxies_on: 'localhost, 127.0.0.1'"))
        expect(runtimeConfig.readText().contains("network.proxy.socks5_remote_dns: true"))
        expect(runtimeConfig.readText().contains("network.dns.blockDotOnion: true"))
        expect(runtimeConfig.readText().contains("network.dns.disablePrefetch: true"))
        expect(runtimeConfig.readText().contains("media.peerconnection.enabled: false"))
        expect(runtimeConfig.readText().contains("network.http.http3.enable: false"))
        expect(runtimeConfig.readText().contains("network.webtransport.enabled: false"))
        expect(".epix.zone" !in runtimeConfig.readText())
        expect(profile.configFile.readText() == AddonProfile.CONFIG)
        expect(profile.browserRuntimeConfig(55332, false).readText().contains("network.proxy.type: 0"))
        expect(runtimeConfig.readText().contains("network.dns.blockDotOnion: true"))
        expect(runCatching { profile.browserRuntimeConfig(0, true) }.isFailure)
        expect(runCatching { profile.browserRuntimeConfig(65536, true) }.isFailure)

        val pin = java.io.File(folder, "epix-gecko-profile-path")
        val pinned = pin.readBytes()
        for (invalid in listOf("mozilla/.", "mozilla/..")) {
            pin.writeText(invalid)
            expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
            expect(!java.io.File(folder, invalid + "/epix-addon-profile-id").exists())
        }
        pin.writeBytes(pinned)
        expect(AddonProfile.prepare(folder).profileId == profile.profileId)
        java.io.File(profile.directory, "extensions").mkdir()
        val archive = java.io.File(profile.directory, "extensions/test@example.invalid.xpi")
        archive.writeText("fixture archive")
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(archive.readBytes()).joinToString("") { "%02x".format(it) }
        val receipt = AddonProfile.Receipt("test@example.invalid", "1", hash)
        expect(profile.approvedReceipt(receipt.addonId, receipt.version, profile.ledger())?.xiteHash == null)
        profile.beginInstall(receipt)
        expect(profile.approvedReceipt(receipt.addonId, receipt.version, profile.ledger())?.xiteHash == hash)
        expect(profile.approvedReceipt(receipt.addonId, "2", profile.ledger())?.xiteHash == null)
        expect(AddonProfile.prepare(folder).ledger().pending == receipt)
        profile.finishInstall(receipt)
        expect(AddonProfile.prepare(folder).ledger().confirmed == listOf(receipt))
        val ledgerFile = java.io.File(profile.directory, "epix-addon-receipts.bin")
        val ledgerBytes = ledgerFile.readBytes()
        ledgerFile.delete()
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        ledgerFile.writeBytes(ledgerBytes)
        archive.writeText("unapproved replacement")
        expect(profile.approvedReceipt(receipt.addonId, receipt.version, profile.ledger())?.xiteHash == null)
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        archive.writeText("fixture archive")
        profile.configFile.delete()
        expect(runCatching { profile.browserRuntimeConfig(55331, true) }.isFailure)
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        profile.configFile.writeText(AddonProfile.CONFIG)
        java.io.File(profile.directory, "prefs.js").writeText("user_pref(\"extensions.update.enabled\", true);")
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        java.io.File(profile.directory, "prefs.js").delete()
        val staged = java.io.File(profile.directory, "extensions/staged").apply { mkdir() }
        java.io.File(staged,"test@example.invalid.xpi").writeText("fixture archive")
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        profile.beginInstall(receipt)
        expect(runCatching { AddonProfile.prepare(folder) }.isSuccess)
        java.io.File(staged,"other@example.invalid.xpi").writeText("foreign")
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
    } finally { folder.deleteRecursively() }
    receiptOriginRegressions(::expect)
    mozillaAddonRegressions(::expect)
    engineFileRegressions(::expect)
    println("Addon policy/lifecycle/profile: $checks checks passed")
}

private fun receiptOriginRegressions(expect: (Boolean) -> Unit) {
    val folder = java.nio.file.Files.createTempDirectory("epix-receipts-").toFile()
    try {
        val profile = AddonProfile.prepare(folder)
        val file = java.io.File(profile.directory, "epix-addon-receipts.bin")
        val extensions = java.io.File(profile.directory, "extensions").apply { mkdir() }
        val xite = AddonProfile.Receipt("xite@example.invalid", "1", "a".repeat(64))
        fun legacy(confirmed: List<AddonProfile.Receipt>, pending: AddonProfile.Receipt?) {
            java.io.DataOutputStream(file.outputStream()).use { out ->
                fun write(r: AddonProfile.Receipt) {
                    out.writeUTF(r.addonId); out.writeUTF(r.version); out.writeUTF(r.sha256)
                }
                out.writeUTF("epix-gecko-addons-1"); out.writeUTF(profile.profileId)
                out.writeInt(confirmed.size); confirmed.forEach(::write)
                out.writeBoolean(pending != null); pending?.let(::write)
            }
        }
        val update = xite.copy(version = "2", sha256 = "b".repeat(64))
        legacy(listOf(xite), update)
        expect(AddonProfile.prepare(folder).ledger() == AddonProfile.Ledger(listOf(xite), update))
        profile.clearPending()
        expect(runCatching { profile.beginInstall(update.copy(fromMozilla = true)) }.isFailure)
        expect(profile.ledger() == AddonProfile.Ledger(listOf(xite), null))

        val id = "amo@example.invalid"
        val archive = java.io.File(extensions, "$id.xpi").apply { writeText("Mozilla package") }
        val amo = AddonProfile.Receipt(id, "1", checkNotNull(profile.installedHash(id)), fromMozilla = true)
        profile.beginInstall(amo)
        val pending = AddonProfile.prepare(folder).ledger()
        expect(pending == AddonProfile.Ledger(listOf(xite), amo))
        expect(profile.approvedReceipt(id, "1", pending) == amo)
        expect(profile.approvedReceipt(id, "1", pending)?.xiteHash == null)
        expect(runCatching { profile.finishInstall(amo.copy(fromMozilla = false)) }.isFailure)
        profile.finishInstall(amo)
        val installed = AddonProfile.prepare(folder).ledger()
        expect(installed == AddonProfile.Ledger(listOf(xite, amo), null))
        expect(profile.approvedReceipt(id, "1", installed) == amo)
        expect(profile.approvedReceipt(id, "2", installed) == null)
        expect(profile.approvedReceipt(id, "1", installed)?.xiteHash == null)
        for (invalid in listOf(amo.copy(fromMozilla = false), amo.copy(addonId = "wallet@epix.zone"),
            amo.copy(version = "v".repeat(129)), amo.copy(sha256 = "invalid"))) {
            expect(runCatching { profile.beginInstall(invalid) }.isFailure)
            expect(profile.ledger() == installed)
        }
        archive.writeText("unapproved bytes")
        expect(profile.approvedReceipt(id, "1", installed) == null)
        expect(runCatching { AddonProfile.prepare(folder) }.isFailure)
        archive.delete()
        profile.removed(id)
        expect(profile.ledger() == AddonProfile.Ledger(listOf(xite), null))

        // At capacity an update still fits. A new install must stop before engine handoff.
        val full = List(128) { xite.copy(addonId = "$it@example.invalid") }
        legacy(full, null)
        expect(runCatching { profile.beginInstall(amo) }.isFailure)
        profile.beginInstall(full.first().copy(version = "2"))
        expect(profile.ledger().confirmed == full)
    } finally { folder.deleteRecursively() }
}
