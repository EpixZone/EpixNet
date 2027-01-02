package zone.epix.app

import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.net.URI
import java.net.URISyntaxException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.StandardOpenOption.TRUNCATE_EXISTING
import java.nio.file.StandardOpenOption.WRITE
import java.security.MessageDigest
import java.util.zip.ZipFile

/** Inspect the exact AMO archive that Gecko will verify and present for approval. */
internal object MozillaAddon {
    private const val MAX_ARCHIVE = 32 * 1024 * 1024
    private val download = Regex("""/firefox/downloads/file/[0-9]+/[A-Za-z0-9_-][A-Za-z0-9_.+-]*\.xpi""")
    private val extensionId = Regex("[A-Za-z0-9@._{}-]{1,255}")
    private val unsupported = setOf("theme", "langpack_id", "dictionaries", "experiment_apis", "theme_experiment")

    private fun URI.isMozilla(): Boolean = scheme.equals("https", ignoreCase = true) &&
        rawAuthority?.lowercase() in listOf("addons.mozilla.org", "addons.mozilla.org:443")

    fun isInstallLink(trigger: String?, url: String, hasUserGesture: Boolean, isRedirect: Boolean): Boolean {
        if (!hasUserGesture || isRedirect || trigger == null || url.length > 4096) return false
        return try {
            val target = URI(url)
            URI(trigger).isMozilla() && target.isMozilla() && target.rawFragment == null &&
                download.matches(target.rawPath.orEmpty())
        } catch (_: URISyntaxException) {
            false
        }
    }

    /** The caller owns the response stream and the pre-created private temporary file. */
    fun stage(input: InputStream, file: File, checkActive: () -> Unit = {}): AddonProfile.Receipt {
        val hash = MessageDigest.getInstance("SHA-256")
        Files.newOutputStream(file.toPath(), WRITE, TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { output ->
            val buffer = ByteArray(32 * 1024)
            var size = 0
            while (true) {
                checkActive()
                val count = input.read(buffer)
                if (count < 0) break
                size += count
                check(size <= MAX_ARCHIVE) { "Extension exceeds the 32 MiB package limit." }
                hash.update(buffer, 0, count)
                output.write(buffer, 0, count)
            }
        }
        val manifest = ZipFile(file).use { readManifest(it) }
        check((manifest["manifest_version"] as? JsonNumber)?.value in listOf("2", "3") &&
            unsupported.none { it in manifest }) { "Only ordinary Firefox extensions are supported." }
        val id = addonId(manifest)
        val required = permissions(manifest, "permissions") + permissions(manifest, "host_permissions")
        val optional = permissions(manifest, "optional_permissions") + permissions(manifest, "optional_host_permissions")
        check(AddonPolicy.permits(id, required, optional)) { "This extension requests a reserved capability." }
        check((required + optional).sumOf { it.toByteArray().size } <= 65536) { "Extension permission list is too large." }
        text(manifest["name"], 256)
        val version = text(manifest["version"], 128)
        val digest = hash.digest().joinToString("") { "%02x".format(it) }
        return AddonProfile.Receipt(id, version, digest, fromMozilla = true)
    }

    private fun readManifest(zip: ZipFile): Map<*, *> {
        check(zip.size() in 1..8192) { "Invalid extension archive entry count." }
        val entry = zip.entries().asSequence().singleOrNull { it.name.equals("manifest.json", ignoreCase = true) }
        check(entry != null && entry.name == "manifest.json" && entry.size in 1L..1048576L) {
            "Expected one root manifest.json of at most 1 MiB."
        }
        val data = ByteArray(entry.size.toInt())
        DataInputStream(zip.getInputStream(entry)).use {
            it.readFully(data)
            check(it.read() == -1) { "Extension manifest size mismatch." }
        }
        return StrictAddonJson.parse(data.decodeToString(throwOnInvalidSequence = true)) as? Map<*, *>
            ?: error("Invalid extension manifest.")
    }

    private fun addonId(manifest: Map<*, *>): String {
        fun id(field: String): String? {
            val gecko = (manifest[field] as? Map<*, *>)?.get("gecko") as? Map<*, *>
            return gecko?.get("id") as? String
        }
        val ids = listOfNotNull(id("browser_specific_settings"), id("applications")).distinct()
        val value = ids.singleOrNull()
        check(value != null && extensionId.matches(value) && AddonProfile.validId(value)) {
            "An explicit, unambiguous extension ID is required."
        }
        return value
    }

    private fun text(value: Any?, limit: Int): String {
        check(value is String && value.isNotBlank() && value.toByteArray().size <= limit && value.none { it.isISOControl() }) {
            "Invalid text in the extension manifest."
        }
        return value
    }

    private fun permissions(manifest: Map<*, *>, field: String): List<String> {
        if (field !in manifest) return emptyList()
        val list = manifest[field] as? List<*>
        check(list != null && list.size <= 256 && list.distinct().size == list.size) { "Invalid extension permission list." }
        return list.map { text(it, 2048) }
    }
}
