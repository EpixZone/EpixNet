import com.android.build.api.artifact.SingleArtifact
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.Properties
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing config lives outside the repo. Put the key details in
// shells/android/keystore.properties (gitignored; copy keystore.properties.example)
// or the EPIX_KEYSTORE_* env vars. When neither is present, `assembleRelease`
// still builds but is left unsigned, and debug builds are unaffected. See
// shells/android/RELEASE-SIGNING.md for the one-time keystore setup.
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        FileInputStream(keystorePropsFile).use { load(it) }
    }
}

// Version from the release tag (EPIX_VERSION, set by CI), else a dev default.
// versionCode must be a monotonically increasing integer for the Play Store,
// so derive it from the semver: major*1_000_000 + minor*1_000 + patch (a
// higher versionName always yields a higher code). BuildConfig.VERSION_NAME
// carries the name into the app so the node reports the tagged version too.
val epixVersion = System.getenv("EPIX_VERSION")?.takeIf { it.isNotBlank() } ?: "0.3.0"
val epixVersionCode = System.getenv("EPIX_VERSION_CODE")?.let { value ->
    value.toIntOrNull()?.takeIf { it in 1..2_100_000_000 }
        ?: throw GradleException("EPIX_VERSION_CODE must be an integer from 1 to 2100000000")
} ?: run {
    val n = Regex("""\d+""").findAll(epixVersion).map { it.value.toIntOrNull() ?: 0 }.toList()
    (n.getOrElse(0) { 0 }) * 1_000_000 + (n.getOrElse(1) { 0 }) * 1_000 + (n.getOrElse(2) { 0 })
}

// EPIX_XITES_LITE=1 turns on "xites lite": the app reports serverInfo.xites_lite
// and the dashboard leaves community xites out of its featured tiles. Play
// Store bundles require it. Direct-download APKs leave it unset and keep them.
val epixXitesLite = System.getenv("EPIX_XITES_LITE") == "1"

// Play uploads must never silently use an unsigned bundle or a debug key.
val validatePlaySigning by tasks.registering {
    doLast {
        val cfg = android.signingConfigs.getByName("release")
        if (cfg.storeFile?.isFile != true || cfg.storePassword.isNullOrBlank() ||
            cfg.keyAlias.isNullOrBlank() || cfg.keyPassword.isNullOrBlank()) {
            throw GradleException("Configure release signing before building a Play bundle; see RELEASE-SIGNING.md")
        }
        if (epixVersionCode !in 1..2_100_000_000) {
            throw GradleException("Set a valid, increasing EPIX_VERSION_CODE for the Play upload")
        }
        if (!epixXitesLite) {
            throw GradleException("Set EPIX_XITES_LITE=1 for the Play bundle; see RELEASE-SIGNING.md")
        }
    }
}

android {
    namespace = "zone.epix.app"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        applicationId = "zone.epix.app"
        minSdk = 26
        targetSdk = 36
        versionCode = epixVersionCode
        versionName = epixVersion
        buildConfigField("boolean", "EPIX_XITES_LITE", epixXitesLite.toString())
        // The Rust core is prebuilt per-ABI into src/main/jniLibs by cargo-ndk.
        ndk { abiFilters += listOf("arm64-v8a") }
    }

    signingConfigs {
        create("release") {
            val storeFilePath =
                keystoreProps.getProperty("storeFile") ?: System.getenv("EPIX_KEYSTORE_FILE")
            if (!storeFilePath.isNullOrBlank()) {
                storeFile = file(storeFilePath)
                storePassword =
                    keystoreProps.getProperty("storePassword") ?: System.getenv("EPIX_KEYSTORE_PASSWORD")
                keyAlias =
                    keystoreProps.getProperty("keyAlias") ?: System.getenv("EPIX_KEY_ALIAS")
                keyPassword =
                    keystoreProps.getProperty("keyPassword") ?: System.getenv("EPIX_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Only sign when the keystore is actually configured; otherwise the
            // release APK is unsigned rather than failing the build.
            signingConfigs.getByName("release").let { cfg ->
                if (cfg.storeFile != null) {
                    signingConfig = cfg
                }
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    packaging {
        // JNA ships its own per-ABI natives; keep only what we target.
        jniLibs.keepDebugSymbols += "**/libepix_ffi.so"
    }
}

// Stage the Epix Wallet WebExtension (the forked Keplr's Firefox build) into
// assets so MainActivity can installBuiltIn it. The wallet build is pinned by
// shells/wallet-ext.rev (an epix-wallet commit); this stages that build's
// versioned wallet-<rev> release, matching the desktop build (build.rs). It
// prefers the repo staging dir shells/wallet-ext when that already holds the
// pinned rev (populated by build.rs or a local wallet build), else downloads
// the release. A pin bump re-stages; an unchanged pin reuses the staged copy.
// On Android the native shell owns Gecko routing. Adapt the staged manifest
// after verification, retaining the native messaging bridge for the wallet UI.
val walletRev =
    layout.projectDirectory.file("../../wallet-ext.rev").asFile
        .takeIf { it.exists() }?.readText()?.trim().orEmpty()
// Match the desktop development override. Its content is tracked as a task
// input, and removing the override restores the pinned release on the next build.
val walletDist = providers.environmentVariable("EPIX_WALLET_DIST").orNull
    ?.takeIf { it.isNotBlank() }?.let { file(it) }

fun walletDistUrl(rev: String) =
    "https://github.com/EpixZone/epix-wallet/releases/download/wallet-$rev/epix-wallet-firefox.zip"

val stageWalletExt by tasks.registering {
    val dest = layout.projectDirectory.dir("src/main/assets/extensions/wallet").asFile
    val staged = layout.projectDirectory.dir("../../wallet-ext").asFile
    val stagedStamp = layout.projectDirectory.file("../../wallet-ext.rev-stamp").asFile
    // The rev this assets copy was staged from (assets/extensions is gitignored).
    val destStamp = File(dest.parentFile, "wallet.rev-stamp")
    // Re-stage older copies that had the proxy permission.
    val pinnedStamp = "manifest-v2:$walletRev"
    outputs.dir(dest)
    outputs.file(destStamp)
    inputs.property("walletRev", walletRev)
    inputs.property("walletDist", walletDist?.absolutePath.orEmpty())
    walletDist?.let { inputs.dir(it) }
    doLast {
        if (walletRev.isEmpty())
            throw GradleException("wallet pin ../../wallet-ext.rev is missing or empty")
        val manifest = File(dest, "manifest.json")
        val current = destStamp.takeIf { it.exists() }?.readText()?.trim()
        if (walletDist == null && manifest.exists() && current == pinnedStamp) return@doLast
        if (walletDist != null && !File(walletDist, "manifest.json").isFile) {
            throw GradleException("EPIX_WALLET_DIST must contain a built Firefox wallet manifest")
        }

        dest.deleteRecursively()
        dest.mkdirs()
        // Reuse shells/wallet-ext only when it already holds the pinned rev.
        val stagedOk = File(staged, "manifest.json").exists() &&
            stagedStamp.takeIf { it.exists() }?.readText()?.trim() == walletRev
        if (walletDist != null) {
            walletDist.copyRecursively(dest, overwrite = true)
        } else if (stagedOk) {
            staged.copyRecursively(dest, overwrite = true)
            File(dest, "README.md").delete()
        } else {
            val zip = File.createTempFile("epix-wallet", ".zip")
            uri(walletDistUrl(walletRev)).toURL().openStream().use { input ->
                zip.outputStream().use { input.copyTo(it) }
            }
            val checksumFile = layout.projectDirectory.file("../../wallet-ext.sha256").asFile
            val expected = checksumFile.readLines().firstOrNull {
                it.trim().endsWith("epix-wallet-firefox.zip")
            }?.trim()?.substringBefore(' ')
            val actual = MessageDigest.getInstance("SHA-256")
                .digest(zip.readBytes()).joinToString("") { "%02x".format(it) }
            if (expected == null || actual != expected) {
                zip.delete()
                throw GradleException("Wallet archive does not match shells/wallet-ext.sha256")
            }
            copy {
                from(zipTree(zip))
                into(dest)
            }
            zip.delete()
        }
        // Native messaging from a built-in extension needs geckoViewAddons.
        @Suppress("UNCHECKED_CAST")
        val json = groovy.json.JsonSlurper().parse(manifest) as MutableMap<String, Any>
        val perms = (json["permissions"] as MutableList<String>)
        // A proxy.onRequest listener can override Gecko's proxy on every request,
        // including while a cached wallet status still reflects the previous route.
        for (key in listOf("permissions", "optional_permissions")) {
            (json[key] as? MutableList<*>)?.removeAll { it == "proxy" }
        }
        if (!perms.contains("geckoViewAddons")) {
            perms.add("geckoViewAddons")
        }
        // ensureBuiltIn reuses an extension with the same manifest version,
        // including cached scripts. Releases need a version tied to the pin;
        // development overrides need one tied to their actual file contents.
        val hash = if (walletDist != null) {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update("manifest-v2:".toByteArray())
            walletDist.walkTopDown().filter { it.isFile }
                .sortedBy { it.relativeTo(walletDist).invariantSeparatorsPath }
                .forEach { source ->
                    digest.update(source.relativeTo(walletDist).invariantSeparatorsPath.toByteArray())
                    digest.update(0.toByte())
                    digest.update(source.readBytes())
                }
            digest.digest().joinToString("") { "%02x".format(it) }
        } else {
            MessageDigest.getInstance("SHA-256").digest(walletRev.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }
        // Four numeric components fit the WebExtension version format. Keep
        // pinned and local versions distinct even if their hash prefixes match.
        // A new major version replaces the listener even for an unchanged pin.
        json["version"] = (if (walletDist == null) "2." else "0.") +
            hash.take(12).chunked(4).joinToString(".") { it.toInt(16).toString() }
        manifest.writeText(groovy.json.JsonOutput.prettyPrint(groovy.json.JsonOutput.toJson(json)))
        destStamp.writeText(walletDist?.let { "local:${it.absolutePath}" } ?: pinnedStamp)
    }
}
tasks.named("preBuild") { dependsOn(stageWalletExt) }
val validateStoreWallet by tasks.registering(Exec::class) {
    dependsOn(stageWalletExt)
    commandLine("python3", "../../../scripts/check-mobile-wallet.py",
        "src/main/assets/extensions/wallet", "--release")
    workingDir(layout.projectDirectory)
}
tasks.matching { it.name == "bundleRelease" }.configureEach {
    dependsOn(validatePlaySigning, validateStoreWallet)
}

// GeckoView 161 can deliver a final history update after the browsing context
// has lost both references to its window (Mozilla bug 1891706, comment 53).
// Only skip dispatch when no window remains. Live dispatch errors still surface.
// Review this workaround when updating GeckoView. Never edit the cached AAR.
abstract class GuardDetachedGeckoWindow : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceAssets: DirectoryProperty
    @get:OutputDirectory
    abstract val outputAssets: DirectoryProperty
    @get:Inject
    abstract val files: FileSystemOperations

    @TaskAction
    fun transform() {
        files.sync {
            from(sourceAssets)
            into(outputAssets)
            exclude("omni.ja")
        }
        patchSessionStore(sourceAssets.file("omni.ja").get().asFile, outputAssets.file("omni.ja").get().asFile)
    }

    private fun patchSessionStore(archive: File, output: File) {
        ZipFile(archive).use { zip ->
            val module = zip.getEntry("modules/GeckoViewSessionStore.sys.mjs")
            val source = zip.getInputStream(module).use { it.readBytes() }
            val digest = MessageDigest.getInstance("SHA-256").digest(source).joinToString("") { "%02x".format(it) }
            check(digest == "929163ca2d8f48065987a6b9c1f52305f03174991410c8b409e4c8a052f55fb8") {
                "GeckoView session store changed. Review the detached window guard before upgrading."
            }
            val updated = source.toString(Charsets.UTF_8).replace("win.WindowEventDispatcher", "win?.WindowEventDispatcher")
            ZipOutputStream(output.outputStream().buffered()).use { patched ->
                for (entry in zip.entries()) {
                    // Keep the upstream order, compression method and local ZIP timestamps.
                    val target = if (entry.method == ZipEntry.STORED) ZipEntry(entry)
                        else ZipEntry(entry.name).apply { timeLocal = entry.timeLocal }
                    patched.putNextEntry(target)
                    if (entry.name == module.name) patched.write(updated.toByteArray())
                    else zip.getInputStream(entry).use { it.copyTo(patched) }
                    patched.closeEntry()
                }
            }
        }
    }
}

androidComponents.onVariants { variant ->
    val variantName = variant.name.replaceFirstChar { it.uppercase() }
    val guard = tasks.register<GuardDetachedGeckoWindow>("guardDetachedGeckoWindow$variantName")
    variant.artifacts.use(guard)
        .wiredWithDirectories(GuardDetachedGeckoWindow::sourceAssets, GuardDetachedGeckoWindow::outputAssets)
        .toTransform(SingleArtifact.ASSETS)
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    // The browser surface (Firefox engine as a library).
    implementation("org.mozilla.geckoview:geckoview:161.0.20261118180411")
    // The UniFFI-generated Kotlin bindings load the core through JNA.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
