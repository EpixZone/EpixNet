package zone.epix.app

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.SequenceInputStream
import java.security.MessageDigest
import java.util.Collections
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

internal fun mozillaAddonRegressions(expect: (Boolean) -> Unit) {
    val domain = "https://addons.mozilla.org"
    val page = "$domain/en-US/firefox/addon/example/"
    val path = "/firefox/downloads/file/1234/example-1.0.xpi"
    val url = domain + path
    expect(MozillaAddon.isInstallLink(page, url, true, false))
    expect(MozillaAddon.isInstallLink(domain, "$url?src=search", true, false))
    expect(!MozillaAddon.isInstallLink(page, url, false, false))
    expect(!MozillaAddon.isInstallLink(page, url, true, true))
    expect(!MozillaAddon.isInstallLink(null, url, true, false))
    for (origin in listOf("http://addons.mozilla.org", "$domain.invalid", "$domain@evil.invalid",
        "https://user@addons.mozilla.org", "https://example.org", "$domain:8080", "bad url")) {
        expect(!MozillaAddon.isInstallLink(origin, url, true, false))
        expect(!MozillaAddon.isInstallLink(page, origin + path, true, false))
    }
    for (target in listOf("$url#fragment", "$url.exe", "$domain/example.xpi", url.replace("1234", "latest"),
        url.replace("example", "../example"), url.replace("example", "a%2fb"), url.replace(".xpi", "?file=.xpi"))) {
        expect(!MozillaAddon.isInstallLink(page, target, true, false))
    }

    fun archive(json: String, names: List<String> = listOf("manifest.json")): ByteArray {
        val bytes = ByteArrayOutputStream()
        ZipOutputStream(bytes).use { zip ->
            for (name in names) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(json.toByteArray())
                zip.closeEntry()
            }
        }
        return bytes.toByteArray()
    }
    val id = "test@example.invalid"
    val settings = """{"gecko":{"id":"$id"}}"""
    val valid = """{"manifest_version":3,"name":"Example","version":"1.0","browser_specific_settings":$settings,"permissions":["storage"]}"""
    val file = File.createTempFile("amo-test-", ".xpi")
    try {
        fun stage(bytes: ByteArray) = MozillaAddon.stage(bytes.inputStream(), file)
        val bytes = archive(valid)
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        expect(stage(bytes) == AddonProfile.Receipt(id, "1.0", digest, fromMozilla = true))
        expect(file.readBytes().contentEquals(bytes))
        expect(stage(archive(valid.replace("browser_specific_settings", "applications").replace(":3", ":2"))).addonId == id)
        fun rejects(json: String) = expect(runCatching { stage(archive(json)) }.isFailure)
        for (badId in listOf("", "..", "a/b", "wallet@epix.zone", "x".repeat(256))) rejects(valid.replace(id, badId))
        rejects(valid.replace("browser_specific_settings", "unknown"))
        rejects(valid.replace("1.0", "a".repeat(129)))
        rejects(valid.replace("1.0", "1\\n0"))
        rejects(valid.replace(":3", ":4"))
        rejects(valid.replace("storage", "nativeMessaging"))
        rejects(valid + " ".repeat(1024 * 1024))
        for (extra in listOf(
            """{"name":"duplicate"}""", """{"theme":{}}""", """{"experiment_apis":{}}""",
            """{"applications":{"gecko":{"id":"other@example.invalid"}}}""",
            """{"optional_permissions":["Proxy"]}""", """{"optional_host_permissions":["privacy"]}""",
            """{"host_permissions":[1]}""",
        )) rejects(valid.dropLast(1) + "," + extra.drop(1))
        expect(runCatching { stage(archive(valid, listOf("content/manifest.json"))) }.isFailure)
        expect(runCatching { stage(archive(valid, listOf("manifest.json", "MANIFEST.JSON"))) }.isFailure)
        val cancelled = runCatching {
            MozillaAddon.stage(bytes.inputStream(), file) { throw java.util.concurrent.CancellationException() }
        }
        expect(cancelled.exceptionOrNull() is java.util.concurrent.CancellationException)
        expect(file.length() == 0L)
        val block = ByteArray(64 * 1024)
        SequenceInputStream(Collections.enumeration(List(513) { block.inputStream() })).use { large ->
            expect(runCatching { MozillaAddon.stage(large, file) }.exceptionOrNull() is IllegalStateException)
            expect(file.length() <= 32L * 1024 * 1024)
        }
    } finally {
        file.delete()
    }
}
