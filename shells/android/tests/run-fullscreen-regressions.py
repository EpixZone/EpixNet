#!/usr/bin/env python3
"""Exercise fullscreen ownership, navigation and renderer recovery with native UI doubles."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "app/src/main/java/zone/epix/app/MainActivity.kt").read_text()


def method(name, indent=4, within=source):
    spaces = " " * indent
    found = re.findall(r"^" + spaces + r"(?:private |override )?fun " + name
                       + r"\(.*?^" + spaces + r"}", within, re.M | re.S)
    if len(found) != 1:
        raise SystemExit(f"Expected one production method: {name}")
    return found[0].replace("private fun", "fun", 1).replace("override fun", "fun", 1)


kotlin = r'''
package zone.epix.app

class View {
    var visibility = VISIBLE
    var alpha = 1f
    @JvmField var text = ""
    var contentDescription = ""
    private val posted = mutableListOf<() -> Unit>()
    fun setText(value: String) { text = value }
    fun hasFocus() = false
    fun post(action: () -> Unit) { posted.add(action) }
    fun runPosted() { val work = posted.toList(); posted.clear(); work.forEach { it() } }
    companion object { const val GONE = 8; const val VISIBLE = 0 }
}
class CompositorController {
    val clearColors = mutableListOf<Int>()
    fun setClearColor(color: Int) { clearColors.add(color) }
}
class GeckoSession {
    val compositorController = CompositorController()
    var isOpen = true
    class Entry(val uri: String)
    class SessionState(val currentIndex: Int, vararg entries: Entry) : List<Entry> by entries.toList()
    var restored: SessionState? = null
    fun restoreState(state: SessionState) { check(isOpen); restored = state }
    var opens = 0
    var exits = 0
    var backs = 0
    val loads = mutableListOf<String>()
    fun open(runtime: Any) { check(!isOpen); isOpen = true; opens++ }
    fun exitFullScreen() { check(isOpen); exits++ }
    fun goBack() { backs++ }
    fun loadUri(url: String) { check(isOpen); loads.add(url) }
}
object VerifiedAddonManager {
    var activeSession: GeckoSession? = null
    fun selectSession(session: GeckoSession) { activeSession = session }
}
class GeckoView(private var attached: GeckoSession?) {
    val session get() = attached
    var attachments = 0
    fun releaseSession() { attached = null }
    fun setSession(value: GeckoSession) {
        if (value === attached) return
        attached = value
        attachments++
    }
}
// INSERT_PRODUCTION_TAB
class BootResult(val error: String?)
object EvxJobService { fun visibilityChanged(activity: Activity, active: Boolean) {} }
object NearbyMeshService { fun resumeIfWanted(activity: Activity) {} }
class TabSwitcherDouble { var resizes = 0; fun resize() { resizes++ } }
class Dialog(var isShowing: Boolean)
class Window { val decorView = View(); var fits = true; val controller = WindowInsetsControllerCompat() }
class WindowInsetsControllerCompat {
    var systemBarsBehavior = BEHAVIOR_DEFAULT
    var hidden = false
    var hides = 0
    var shows = 0
    fun hide(types: Int) { check(types == 3); hidden = true; hides++ }
    fun show(types: Int) { check(types == 3); hidden = false; shows++ }
    companion object { const val BEHAVIOR_DEFAULT = 1; const val BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE = 2 }
}
object WindowCompat {
    fun setDecorFitsSystemWindows(window: Window, value: Boolean) { window.fits = value }
    fun getInsetsController(window: Window, view: View) = window.controller
}
object WindowInsetsCompat { object Type { fun systemBars() = 3 } }
object ViewCompat { var insetRequests = 0; fun requestApplyInsets(view: View) { insetRequests++ } }
class BackCallback { var isEnabled = false }
class Configuration
open class Activity {
    open fun onResume() {}
    var isTaskRoot = false
    var backgroundMoves = 0
    fun moveTaskToBack(nonRoot: Boolean): Boolean {
        check(!nonRoot)
        backgroundMoves++
        return true
    }
    var configurationChanges = 0
    var focusChanges = 0
    open fun onConfigurationChanged(newConfig: Configuration) { configurationChanges++ }
    open fun onWindowFocusChanged(hasFocus: Boolean) { focusChanges++ }
    open fun dispatchTouchEvent(ev: android.view.MotionEvent) = false
}
class FixbuttonScrollDouble {
    val hidden = mutableListOf<Boolean>()
    var selected: GeckoSession? = null
    fun setChromeHidden(value: Boolean) { hidden.add(value) }
    fun selectSession(session: GeckoSession) { selected = session }
}
class Shell : Activity() {
    val fixbuttonScroll = FixbuttonScrollDouble()
    val runtime = Any()
    var splashAnimationsActive = true
    val localUiReady = true
    val bootResult: BootResult? = null
    fun errorPage(error: String?) = "error"
    fun animateSplashMark() {}
    fun wakeNodeForForeground() {}
    var disposed = false
    var reloadOffers = 0
    fun offerTabReload(tab: Tab) { reloadOffers++ }
    fun cancelSessionRequests(session: GeckoSession) {}
    val ownedSessions = mutableSetOf<GeckoSession>()
    val tabs = mutableListOf<Tab>()
    var currentTabIndex = 0
    val currentTab get() = tabs[currentTabIndex]
    var fullScreenSession: GeckoSession? = null
    var walletDialog: Dialog? = null
    val window = Window()
    val browserChrome = View()
    val topBar = View()
    val bottomBar = View()
    val backButton = View()
    val forwardButton = View()
    val tabCountView = View()
    val tabButton = View()
    var tabSwitcher: TabSwitcherDouble? = null
    var tabSwitcherRefreshes = 0
    val addressBar = View()
    val browserBackCallback = BackCallback()
    val geckoView = GeckoView(null)
    @JvmField var chromeHidden = false
    var editingLeaves = 0
    var positionUpdates = 0
    var currentDisplay = "fixture"
    var startupSession: GeckoSession? = null
    var startupPageUrl: String? = null
    var startupPageStarted = false
    var splashOverlay: Any? = null
    private val startupPresentation = StartupPresentation()
    private fun hideSplash() { splashOverlay = null }
    var lastTouchY = 0f
    var touchAccum = 0f
    val DISABLED_ALPHA = .3f
    val COLOR_CHROME_BG = 0xff0b0e14.toInt()
    fun ownsSession(session: GeckoSession) = !disposed && session in ownedSessions
    fun leaveAddressEditing() { editingLeaves++ }
    fun refreshOfflineBanner() {}
    fun refreshTabSwitcher() { tabSwitcherRefreshes++ }
    fun applyBrowserControlsPosition() { positionUpdates++ }
    fun friendlyUrl(url: String) = url
    fun nodeUrl(url: String) = "local/$url"
    fun disposeSession(session: GeckoSession) { leaveFullScreen(session); ownedSessions.remove(session); session.isOpen = false }
    fun dp(value: Int) = value
    fun add(): GeckoSession { val session=GeckoSession(); ownedSessions.add(session); tabs.add(Tab(session)); return session }
'''
tab_class = re.search(r"^    private class Tab\(.*?^    }", source, re.M | re.S)
kotlin = kotlin.replace("// INSERT_PRODUCTION_TAB", tab_class[0].replace("private class", "class", 1))
kotlin += re.search(r"^    private fun restorableUrl\(.*\n        .*", source, re.M)[0] + "\n"
names = ("onTabContentLost", "restoreTab", "loadStartupPage", "onResume",
         "handleFullScreen", "leaveFullScreen", "applyFullScreenPresentation", "setChromeHidden",
         "refreshBackNavigation", "handleBrowserBack", "goBackInCurrentTab", "showTab", "closeTab",
         "refreshTabControls",
         "onConfigurationChanged", "onWindowFocusChanged", "dispatchTouchEvent")
for name in names:
    body = method(name)
    if name in ("onResume", "onConfigurationChanged", "onWindowFocusChanged", "dispatchTouchEvent"):
        body = body.replace("fun " + name, "override fun " + name, 1)
    kotlin += body + "\n"
new_tab = method("newTab")
kotlin += "\n".join(method(name, 12, new_tab)
                    for name in ("onFullScreen", "onPageStart", "onCrash", "onKill"))
kotlin += "\n    inner class Callbacks(val tab: Tab) {\n"
kotlin += "\n".join(method(name, 12, new_tab) for name in ("onSessionStateChange", "onFirstContentfulPaint"))
kotlin += "\n    }\n}\n"
kotlin += r'''
fun main() {
    var checks=0
    fun verify(value: Boolean, message: String) { checks++; check(value) { message } }
    val shell=Shell()
    shell.setChromeHidden(true);shell.setChromeHidden(false)
    check(shell.fixbuttonScroll.hidden == listOf(true, false))
    verify(!shell.chromeHidden,"chrome can resize before a session is attached")
    val first=shell.add();val second=shell.add();shell.showTab(0)
    verify(shell.tabCountView.text=="2" && shell.tabButton.contentDescription=="Tabs, 2 open","tab count and accessible opener stay synchronized")
    shell.onFullScreen(first,true)
    verify(first.compositorController.clearColors.last()==shell.COLOR_CHROME_BG,"fullscreen resize clears to browser chrome color")
    verify(second.compositorController.clearColors.isEmpty(),"resize only changes the attached compositor")
    val fills=first.compositorController.clearColors.size
    shell.setChromeHidden(true)
    verify(first.compositorController.clearColors.size==fills,"unchanged chrome visibility does not reset the compositor")
    verify(shell.fullScreenSession===first,"visible tab owns fullscreen")
    verify(shell.chromeHidden && shell.topBar.visibility==View.GONE && shell.bottomBar.visibility==View.GONE,"both browser rows hide")
    verify(shell.window.controller.hidden && !shell.window.fits,"system bars hide and viewport uses their space")
    verify(shell.window.controller.systemBarsBehavior==WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE,"system bars remain available by swipe")
    verify(shell.browserBackCallback.isEnabled,"Back is enabled without page history")
    shell.dispatchTouchEvent(android.view.MotionEvent(0,0f));shell.dispatchTouchEvent(android.view.MotionEvent(2,200f))
    verify(shell.chromeHidden,"scroll gestures cannot reveal app controls in fullscreen")
    shell.goBackInCurrentTab()
    verify(first.compositorController.clearColors.size==fills+1 && first.compositorController.clearColors.last()==shell.COLOR_CHROME_BG,"revealing controls keeps the resize fill dark")
    verify(first.exits==1 && first.backs==0,"Back exits fullscreen before navigating")
    verify(shell.fullScreenSession==null && !shell.chromeHidden && !shell.window.controller.hidden && shell.window.fits,"Back restores browser chrome, bars and insets")
    verify(!shell.browserBackCallback.isEnabled,"no-history Back returns to Android after fullscreen")
    shell.onFullScreen(first,false)
    verify(first.exits==1,"late DOM exit does not send another exit")
    shell.currentTab.canGoBack=true;shell.refreshBackNavigation();shell.goBackInCurrentTab()
    verify(first.backs==1 && shell.editingLeaves>0,"normal history Back still works")
    shell.onFullScreen(second,true)
    verify(second.exits==1 && shell.fullScreenSession==null && !shell.chromeHidden,"background request is rejected without taking the display")
    shell.onFullScreen(first,true);shell.onFullScreen(second,false)
    verify(shell.fullScreenSession===first,"background exit cannot dismiss selected fullscreen")
    val hides=shell.window.controller.hides
    shell.onConfigurationChanged(Configuration());shell.onWindowFocusChanged(false);shell.onWindowFocusChanged(true)
    verify(shell.window.controller.hides==hides+2 && shell.chromeHidden,"rotation and focus return reapply fullscreen")
    verify(shell.configurationChanges==1 && shell.focusChanges==2 && shell.positionUpdates==1,"native lifecycle and toolbar placement still run")
    shell.showTab(1)
    verify(shell.fullScreenSession==null && first.exits==2 && !shell.chromeHidden,"tab switch exits old fullscreen and restores controls")
    shell.onFullScreen(first,false)
    verify(shell.currentTab.session===second && !shell.chromeHidden,"late callback from old tab cannot hide new chrome")
    shell.onFullScreen(second,true);shell.onPageStart(second,"next")
    verify(shell.fullScreenSession==null && second.exits==2 && !shell.chromeHidden,"navigation clears fullscreen")
    shell.onFullScreen(second,true);shell.closeTab(1)
    verify(!second.isOpen && shell.fullScreenSession==null && !shell.chromeHidden,"closing the owning tab restores display before disposal")
    verify(shell.tabCountView.text=="1" && shell.tabButton.contentDescription=="Tabs, 1 open","closing a tab refreshes both count labels")
    shell.currentTab.title="Old page title"
    val refreshes=shell.tabSwitcherRefreshes
    shell.onFullScreen(first,true);shell.closeTab(0)
    verify(first.isOpen && first.loads.last()=="local/dashboard.epix" && shell.fullScreenSession==null,"closing last tab exits fullscreen before dashboard reuse")
    verify(shell.currentTab.title.isEmpty() && shell.currentTab.url=="local/dashboard.epix" && shell.tabSwitcherRefreshes==refreshes+1,"dashboard reuse clears the stale tab label and refreshes the sheet")
    shell.walletDialog=Dialog(true);val exits=first.exits;shell.onFullScreen(first,true)
    verify(first.exits==exits+1 && !shell.chromeHidden,"wallet prompt keeps its native exit path")
    shell.walletDialog=null;shell.onFullScreen(first,true);shell.leaveFullScreen()
    verify(shell.fullScreenSession==null && !shell.chromeHidden,"opening wallet can exit the current fullscreen owner")
    shell.disposed=true;val before=first.exits;shell.onFullScreen(first,true)
    verify(first.exits==before && shell.fullScreenSession==null,"destroyed activity ignores late fullscreen callbacks")
    val crashed=Shell();val owner=crashed.add();val background=crashed.add();crashed.showTab(0)
    crashed.onFullScreen(owner,true);background.isOpen=false;crashed.onCrash(background)
    verify(crashed.fullScreenSession===owner && crashed.chromeHidden,"background crash cannot dismiss selected fullscreen")
    owner.isOpen=false;crashed.onCrash(owner)
    verify(crashed.fullScreenSession==null && !crashed.chromeHidden && !crashed.window.controller.hidden && owner.exits==0,"owner crash restores the display without calling the closed session")
    val killed=Shell();val killedOwner=killed.add();killed.showTab(0);killed.onFullScreen(killedOwner,true)
    killedOwner.isOpen=false;killed.onKill(killedOwner)
    verify(killed.fullScreenSession==null && !killed.chromeHidden && killedOwner.exits==0,"owner kill releases fullscreen without a DOM exit event")

    // Gecko closes the session before delivering onKill. A swipe can leave
    // both native rows hidden even when the page never entered fullscreen.
    val wake = Shell()
    val visible = wake.add()
    val other = wake.add()
    val url = "http://127.0.0.1:42222/chronotone.epix/track?item=3#player"
    val otherUrl = "https://example.org/notes"
    wake.tabs[0].url = url
    wake.tabs[1].url = otherUrl
    wake.showTab(0)
    wake.dispatchTouchEvent(android.view.MotionEvent(0, 200f))
    wake.dispatchTouchEvent(android.view.MotionEvent(2, 0f))
    verify(wake.chromeHidden && wake.fullScreenSession == null, "scroll hides controls independently of fullscreen")
    wake.splashAnimationsActive = false
    visible.isOpen = false
    wake.onKill(visible)
    verify(!visible.isOpen && wake.geckoView.session == null, "a sleeping tab releases the dead surface and waits for resume")
    wake.onResume()
    wake.onResume()
    verify(visible.isOpen && visible.opens == 1, "a killed visible tab reopens without restarting the app")
    verify(wake.geckoView.session === visible && wake.geckoView.attachments == 2,
        "recovery reattaches the selected tab's display")
    verify(visible.loads == listOf(url) && !wake.chromeHidden, "recovery restores the exact URL and browser controls")

    val callbacks = wake.Callbacks(wake.tabs[1])
    callbacks.onSessionStateChange(other, GeckoSession.SessionState(0, GeckoSession.Entry(url)))
    other.isOpen = false
    wake.onKill(other)
    verify(!other.isOpen && other.loads.isEmpty() && wake.currentTab.session === visible &&
        wake.geckoView.session === visible && wake.geckoView.attachments == 2,
        "a killed background tab waits without disturbing the selected tab")
    wake.showTab(1)
    verify(other.isOpen && other.opens == 1 && other.loads == listOf(otherUrl) && wake.geckoView.session === other,
        "selecting a killed background tab reopens and restores it")
    wake.showTab(0)
    wake.showTab(1)
    verify(visible.opens == 1 && other.opens == 1 && visible.loads == listOf(url) && other.loads == listOf(otherUrl),
        "switching healthy tabs does not reopen or reload them")
    wake.currentTab.hasNonBlankLocation = true
    callbacks.onFirstContentfulPaint(other)
    val snapshot = GeckoSession.SessionState(1, GeckoSession.Entry(url), GeckoSession.Entry(otherUrl))
    callbacks.onSessionStateChange(other, snapshot)
    other.isOpen = false
    wake.onCrash(other)
    verify(other.isOpen && other.restored === snapshot && other.loads == listOf(otherUrl),
        "a foreground crash restores matching history without a second load")
    other.isOpen = false
    other.restored = null
    wake.onCrash(other)
    verify(wake.reloadOffers == 1 && other.restored == null && other.loads == listOf(otherUrl),
        "a repeated crash before first paint waits for a manual reload")
    val pending = wake.add().apply { isOpen = false }
    wake.showTab(2)
    verify(!pending.isOpen && pending.opens == 0 && pending.loads.isEmpty(),
        "an initially closed window.open tab is still Gecko's to open")
    wake.showTab(0)
    wake.disposed = true
    visible.isOpen = false
    wake.onKill(visible)
    verify(!visible.isOpen && visible.opens == 1 && visible.loads == listOf(url),
        "a late kill cannot reopen a disposed activity's tab")

    val starting = Shell()
    val startup = starting.add()
    starting.showTab(0)
    starting.splashOverlay = Any()
    starting.loadStartupPage(startup, url)
    starting.onPageStart(startup, url)
    startup.isOpen = false
    starting.onKill(startup)
    verify(startup.loads == listOf(url, url) && !starting.startupPageStarted && starting.startupSession === startup,
        "a lost initial page waits for the new navigation before completing startup")
    val startupCallbacks = starting.Callbacks(starting.currentTab)
    startupCallbacks.onFirstContentfulPaint(startup)
    verify(starting.splashOverlay != null && starting.currentTab.restoring,
        "a blank paint after renderer loss keeps the splash and recovery guard")
    starting.onPageStart(startup, url)
    starting.currentTab.hasNonBlankLocation = true
    startupCallbacks.onFirstContentfulPaint(startup)
    verify(starting.splashOverlay == null && !starting.currentTab.restoring && starting.startupSession === startup,
        "the restored page's first paint hides the splash while startup waits for page stop")

    val root=Shell();root.isTaskRoot=true;val rootPage=root.add();root.showTab(0)
    verify(root.browserBackCallback.isEnabled && root.backButton.alpha==root.DISABLED_ALPHA,"root system Back is handled while the toolbar still reflects page history")
    root.handleBrowserBack()
    verify(root.backgroundMoves==1 && rootPage.isOpen && rootPage.backs==0,"root Back backgrounds the task without closing or navigating its session")
    root.currentTab.canGoBack=true;root.refreshBackNavigation();root.handleBrowserBack()
    verify(rootPage.backs==1 && root.backgroundMoves==1,"page history takes priority over backgrounding")
    root.onFullScreen(rootPage,true);root.handleBrowserBack()
    verify(rootPage.exits==1 && rootPage.backs==1 && root.backgroundMoves==1,"fullscreen Back exits fullscreen before history or backgrounding")
    root.currentTab.canGoBack=false;root.isTaskRoot=false;root.refreshBackNavigation()
    verify(!root.browserBackCallback.isEnabled,"non-root activity leaves no-history Back to Android")
    root.handleBrowserBack()
    verify(root.backgroundMoves==1,"non-root activity cannot background another task")
    root.isTaskRoot=true;root.disposed=true;root.handleBrowserBack()
    verify(root.backgroundMoves==1,"destroyed activity ignores a late root Back")
    val empty=Shell();empty.isTaskRoot=true;empty.handleBrowserBack()
    verify(empty.backgroundMoves==0,"an uninitialized browser ignores Back safely")
    println("$checks Android fullscreen regression checks passed")
}
'''
motion = """package android.view
class MotionEvent(val actionMasked: Int, val rawY: Float) {
 companion object { const val ACTION_DOWN=0; const val ACTION_MOVE=2 }
}
"""
popup = re.search(r"private fun openPopupSession\(.*?\): GeckoSession \{\s*leaveFullScreen\(\)", source, re.S)
if popup is None or "leaveFullScreen(session)" not in method("disposeSession"):
    raise SystemExit("Wallet and session disposal must release fullscreen ownership")
with tempfile.TemporaryDirectory(prefix="epix-fullscreen-") as directory:
    path=Path(directory);(path/'Fullscreen.kt').write_text(kotlin);(path/'MotionEvent.kt').write_text(motion)
    subprocess.run([os.environ['KOTLINC'],str(path/'Fullscreen.kt'),str(path/'MotionEvent.kt'),
                    str(root/'app/src/main/java/zone/epix/app/PendingOperations.kt'),
                    str(root/'app/src/main/java/zone/epix/app/StartupPresentation.kt'),
                    '-no-reflect','-include-runtime','-d',str(path/'tests.jar')],check=True)
    subprocess.run([str(Path(os.environ['JAVA_HOME'])/'bin/java'),'-jar',str(path/'tests.jar')],check=True)
