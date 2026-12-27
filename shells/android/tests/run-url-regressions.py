#!/usr/bin/env python3
"""Compile the shell's URL methods and test them on a connected Android emulator.

Set ANDROID_HOME, JAVA_HOME and KOTLINC (the kotlinc executable). ANDROID_JAR can
override the compile platform. D8_JAR can
override the SDK's dex compiler (Kotlin 2.3 needs R8/D8 8.13.19+). Tests use real
Android Uri/Intent implementations; browser widgets are small test doubles.
The shared Rust core and GeckoView rendering are not exercised by this script.
"""
import os
import pathlib
import re
import subprocess
import tempfile


source = (pathlib.Path(__file__).resolve().parents[1]
          / "app/src/main/java/zone/epix/app/MainActivity.kt").read_text()
sdk = pathlib.Path(os.environ["ANDROID_HOME"])
android_jar = pathlib.Path(os.environ.get("ANDROID_JAR", sdk / "platforms/android-36/android.jar"))
adb = str(sdk / "platform-tools/adb")


def method(name):
    start = source.index("    private fun " + name + "(")
    if name in {"searchUrl", "nodeUrl"}:
        end = source.index("\n\n", start)
    else:
        end = source.index("\n    }", start) + len("\n    }")
    return source[start:end].replace("private fun", "fun", 1)


def constant(name):
    return re.search(r"^        (?:private|internal) (?:const )?val " + name + r" = .+$",
                     source, re.MULTILINE)[0].strip().split(" ", 1)[1]


stub = r'''
import android.content.Intent
import android.net.Uri

object Context { const val INPUT_METHOD_SERVICE = "input" }
class InputMethodManager { fun hideSoftInputFromWindow(token: Any, flags: Int) {} }
class AddressBar { val windowToken = Any(); fun clearFocus() {} }
class Session { var url = ""; fun loadUri(value: String) { url = value } }
class Tab { val session = Session() }
class Shell {
    var nodeBase = "http://127.0.0.1:42222"
    var disposed = false
    var localUiReady = true
    var pendingTarget = "dashboard.epix"
    var restoredUrls: List<String>? = null
    var currentDisplay = "dashboard.epix"
    val currentTab = Tab()
    val tabs = listOf(currentTab)
    val addressBar = AddressBar()
    fun getSystemService(name: String): Any = InputMethodManager()
'''
checks = r'''
}
fun main() {
    val shell = Shell()
    var failures = 0
    fun verify(condition: Boolean, message: String) {
        if (!condition) { failures++; println("FAIL: $message") }
    }
    val base = "http://127.0.0.1:42222/"
    for (link in listOf(
        "epix://talk.epix/posts/42?sort=new#reply",
        "epix://talk.epix/a%20b?q=a%2Fb#c%20d",
        "epix://dashboard.epix?review=path#section",
    )) {
        val uri = Uri.parse(link)
        val path = uri.encodedPath.orEmpty().ifEmpty { "/" }
        val query = uri.encodedQuery?.let { "?$it" }.orEmpty()
        val fragment = uri.encodedFragment?.let { "#$it" }.orEmpty()
        val expected = base + uri.host + path + query + fragment
        shell.navigate(link)
        verify(shell.currentTab.session.url == expected,
            "typed link lost path/query/fragment: $link -> ${shell.currentTab.session.url}")
        val target = shell.intentTarget(Intent(Intent.ACTION_VIEW, uri))!!
        verify(shell.nodeUrl(target) == expected,
            "external link lost path/query/fragment: $link -> ${shell.nodeUrl(target)}")
    }
    val address = "epix1rr7a3kz8jg702p3l38v8cec0y6946l0lz4kctvcq7dnqlm3j6qzs4zfd4r"
    for ((link, target) in listOf(
        "https://$address.content.epix/?k=A%2Bb%2Fc%3D" to "$address.epix/?k=A%2Bb%2Fc%3D",
        "https://TaLk.CONTENT.epix/a%20b?q=1&q=2#c%20d" to "talk.epix/a%20b?q=1&q=2#c%20d",
        "https://talk.content.epix?k=abc" to "talk.epix/?k=abc",
        "https://talk.content.epix:443/?k=abc" to "talk.epix/?k=abc",
    )) {
        shell.navigate(link)
        verify(shell.currentTab.session.url == base + target, "typed gateway link must open the wrapper")
        verify(shell.xiteRewrite(link) == base + target, "in-page gateway link must open the wrapper")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(link))
        verify(shell.intentTarget(intent)?.let(shell::nodeUrl) == base + target,
            "external gateway link must open the wrapper")
    }
    for (link in listOf("http://talk.content.epix/", "epix://talk.content.epix/", "talk.content.epix/")) {
        shell.navigate(link + "?k=test")
        verify(shell.currentTab.session.url == base + "talk.epix/?k=test", "gateway root must open the wrapper")
    }
    for (link in listOf(
        "http://talk.content.epix/", "https://talk.epix/", "https://.content.epix/",
        "https://extra.talk.content.epix/", "https://talk.content.epix.example.com/",
        "https://user@talk.content.epix/", "https://talk.content.epix:8443/",
        "https://content.content.epix/", "https://talk.content.epix/%2E%2E/Config",
    )) {
        verify(shell.intentTarget(Intent(Intent.ACTION_VIEW, Uri.parse(link))) == null,
            "invalid external gateway link was accepted: $link")
    }
    verify(shell.intentTarget(Intent(Intent.ACTION_SEND, Uri.parse("https://talk.content.epix/"))) == null,
        "only VIEW intents may navigate")
    verify(shell.nodeUrl("dashboard.epix") == base + "dashboard.epix/", "bare xite still opens its root")
    verify(shell.xiteRewrite("https://example.com/path") == null, "ordinary HTTPS URL is unchanged")
    verify(shell.intentTarget(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))) == null,
        "non-Epix external URLs are rejected")
    for (path in listOf("Backup", "Backup?tab=restore", "Backup?restore=epix-backup.zip", "Config", "Stats", "Plugins")) {
        val original = base + path
        val displayed = shell.friendlyUrl(original)
        verify(displayed == original, "node page must retain its local origin: $original -> $displayed")
        shell.navigate(displayed)
        verify(shell.currentTab.session.url == original,
            "resubmitting a node page must not resolve a xite or search: $original -> ${shell.currentTab.session.url}")
    }
    verify(shell.friendlyUrl(base + "dashboard.epix/") == "dashboard.epix", "xite roots remain abbreviated")
    verify(shell.friendlyUrl(base + "talk.epix/posts/42?sort=new#reply") == "talk.epix/posts/42?sort=new#reply",
        "xite routes remain abbreviated without losing query or fragment")
    shell.navigate("two words")
    verify(shell.currentTab.session.url == "https://duckduckgo.com/?q=two+words", "search still works")
    println("$failures Android URL regression failure(s)")
    check(failures == 0)
}
'''

methods = ["navigate", "searchUrl", "friendlyUrl", "gatewayXite", "xiteRewrite", "nodeUrl", "intentTarget"]
kotlin = stub + "\n".join(method(name) for name in methods)
kotlin += "\n    companion object {\n"
kotlin += "\n".join(constant(name) for name in ["UI_PORT", "XITE_ADDRESS", "BARE_XITE_NAME", "SEARCH_BASE"])
kotlin += "\n    }\n" + checks
with tempfile.TemporaryDirectory(prefix="epix-android-regressions-") as directory:
    root = pathlib.Path(directory)
    (root / "UrlRegressions.kt").write_text(kotlin)
    subprocess.run([os.environ["KOTLINC"], str(root / "UrlRegressions.kt"),
                    "-classpath", str(android_jar), "-no-reflect", "-include-runtime",
                    "-d", str(root / "tests.jar")], check=True)
    d8_command = ([str(pathlib.Path(os.environ["JAVA_HOME"]) / "bin/java"),
                   "-cp", os.environ["D8_JAR"], "com.android.tools.r8.D8"]
                  if "D8_JAR" in os.environ else [str(sdk / "build-tools/36.0.0/d8")])
    d8 = subprocess.run(d8_command + ["--lib", str(android_jar), "--min-api", "26", "--output", str(root),
                                    str(root / "tests.jar")], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if d8.returncode:
        print(d8.stdout[-8000:])
        d8.check_returncode()
    elif "Warning:" in d8.stdout:
        print("D8 emitted Kotlin metadata compatibility warnings; runtime tests follow.")
    remote = "/data/local/tmp/epix-url-regressions.dex"
    subprocess.run([adb, "-e", "push", str(root / "classes.dex"), remote], check=True)
    result = subprocess.run([adb, "-e", "shell", "CLASSPATH=" + remote,
                             "app_process", "/system/bin", "UrlRegressionsKt"])
    raise SystemExit(result.returncode)
