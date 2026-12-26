import Network
import Security
import UIKit
import UserNotifications
import WebKit
// The node API (EpixNode, NodeConfig, TorStatus, NodeState) comes from the
// UniFFI-generated Generated/epix_ffi.swift, compiled into this target with
// its bridging header - no separate module (see ios/build-rust.sh).

/// The iOS shell: a browser over the embedded Epix node.
///
/// The Rust core is linked in as a staticlib and called through the generated
/// UniFFI Swift bindings. We boot the node, then drive a WKWebView.
///
/// The surface looks like a browser: an address bar (type `talk.epix`, an
/// `epix1…` address, or any URL) and, Brave-style, the Epix button next to it.
/// The button wears the Tor state as a badge (the desktop extension's colors:
/// gray off, amber connecting, purple ready, green when all traffic routes
/// through Tor) and opens the Epix panel - current xite, Tor status, our onion
/// address - when tapped.
///
/// Each xite has its own HTTPS origin through an in-process loopback proxy.
/// The per-install CA is trusted only for `.epix` within these browser views.
@main
class AppDelegate: UIResponder, UIApplicationDelegate, UITextFieldDelegate,
    WKScriptMessageHandler
{
    /// One open tab: its web view and the KVO subscription that keeps the
    /// address bar current while it is the visible tab.
    final class BrowserTab {
        let webView: WKWebView
        var urlObservation: NSKeyValueObservation?
        init(webView: WKWebView) { self.webView = webView }
    }

    var window: UIWindow?
    let node = EpixNode()
    private lazy var lifecycle = NodeLifecycle(node: node)
    private lazy var nearbyMesh = NearbyMesh(node: node)
    /// Open tabs, in creation order. Never empty once the chrome is built.
    var tabs: [BrowserTab] = []
    var currentTabIndex = 0
    var currentTab: BrowserTab? {
        tabs.indices.contains(currentTabIndex) ? tabs[currentTabIndex] : nil
    }
    /// The visible tab's web view (the pre-tabs code paths all read this).
    var webView: WKWebView? { currentTab?.webView }
    /// The visible tab's web view fills this; switching tabs swaps the child.
    var webContainer: UIView?
    var backButton: UIButton?
    var forwardButton: UIButton?
    var tabsButton: UIButton?
    private var statusButton: UIButton?
    /// Scroll-away chrome: the address-bar top and toolbar bottom constraints
    /// slide off screen while the user scrolls down, back while scrolling up.
    var topBarConstraint: NSLayoutConstraint?
    var toolbarBottomConstraint: NSLayoutConstraint?
    var chromeHidden = false
    var panLastY: CGFloat = 0
    var panAccum: CGFloat = 0
    var addressBar: UITextField?
    var torBadge: UIView?
    var torTimer: Timer?
    var currentDisplay = ""
    /// Full-screen loading splash (spinning white Epix mark) shown over the
    /// chrome while the node boots and the first page paints; removed on the
    /// first navigation finish. Uses the same mark and stages as desktop.
    var splashView: UIView?
    var splashStatus: UILabel?
    var splashDetail: UILabel?
    var splashProgress: UIProgressView?
    var startupTimer: Timer?
    var startupCompleted = 0
    /// The view the splash covers, kept so a boot retry can put it back.
    var splashHost: UIView?
    /// Set once the node page (or the shell's own error page) is requested,
    /// so an earlier navigation settling cannot drop the splash too early.
    var nodePageRequested = false
    /// The launch target, for the error page's "Try again".
    var bootTarget = "dashboard.epix"
    /// Network reachability, to wake the node when a connection returns.
    var pathMonitor: NWPathMonitor?
    /// Route clearnet browsing through the node's Tor SOCKS listener. Default
    /// on (opt-out), like the desktop extension. Persisted across launches.
    var torClearnet = true
    /// The running node's base URL. Starts at the default port; corrected
    /// from `uiUrl()` after boot (the simulator shares the Mac's loopback, so
    /// the app may fall back to an ephemeral port there).
    var nodeBase = "http://127.0.0.1:42222"
    var browserProxy: BrowserProxy?
    /// The wallet sheet (the forked Keplr web app served by the node).
    var walletVC: UIViewController?
    var walletWebView: WKWebView?
    lazy var walletUIDelegate: WalletUIDelegate = {
        let delegate = WalletUIDelegate()
        delegate.allowsCamera = { [weak self] web, frame in
            guard let self, web === self.walletWebView else { return false }
            return self.isWalletFrame(frame)
        }
        return delegate
    }()
    /// Page requests waiting for the wallet, each with its own reply. Pages ask
    /// for several things at once (eth_chainId, eth_accounts, provider state
    /// from every frame); a single slot rejected the overlap with "Another
    /// wallet request is pending", which broke xID registration.
    var dappRequests: [UUID: (Any?, String?) -> Void] = [:]
    static let maxDappRequests = 32


    // The preboot listener remains owned while any web view may still use it.
    private static let unavailableTorProxy = Result { try RefusingTorProxy() }
    private var prebootSocksPort: UInt16?
    private var nativeSocksPort: UInt16?
    static let prefTorClearnet = "torClearnet"
    static let prefClearnetAllow = "clearnetAllow"

    // The dashboard's dark chrome + the desktop extension's icon colors.
    static let chromeBg = UIColor(red: 0x0B / 255.0, green: 0x0E / 255.0, blue: 0x14 / 255.0, alpha: 1)
    static let fieldBg = UIColor(red: 0x1E / 255.0, green: 0x29 / 255.0, blue: 0x3B / 255.0, alpha: 1)
    static let fieldText = UIColor(red: 0xCB / 255.0, green: 0xD5 / 255.0, blue: 0xE1 / 255.0, alpha: 1)
    static let torOff = UIColor(red: 0x64 / 255.0, green: 0x74 / 255.0, blue: 0x8B / 255.0, alpha: 1)
    static let torBoot = UIColor(red: 0xF5 / 255.0, green: 0xC4 / 255.0, blue: 0x50 / 255.0, alpha: 1)
    static let torReady = UIColor(red: 0xA7 / 255.0, green: 0x8B / 255.0, blue: 0xFA / 255.0, alpha: 1)
    static let torRouted = UIColor(red: 0x4A / 255.0, green: 0xDE / 255.0, blue: 0x80 / 255.0, alpha: 1)

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        if UserDefaults.standard.object(forKey: Self.prefTorClearnet) != nil {
            torClearnet = UserDefaults.standard.bool(forKey: Self.prefTorClearnet)
        }

        lifecycle.register()
        bootTarget = (launchOptions?[.url] as? URL).flatMap(targetFrom) ?? "dashboard.epix"
        if application.applicationState != .background {
            startBrowser()
        }
        return true
    }

    func applicationWillEnterForeground(_ application: UIApplication) {
        lifecycle.cancelBackground()
        if window == nil { startBrowser() }
    }

    private func startBrowser() {
        let window = UIWindow(frame: UIScreen.main.bounds)
        let controller = UIViewController()
        do {
            prebootSocksPort = try Self.unavailableTorProxy.get().port
        } catch {
            let message = UILabel(frame: UIScreen.main.bounds)
            message.text = "The private browser connection could not start. Close EpixNet and try again."
            message.numberOfLines = 0
            message.textAlignment = .center
            controller.view = message
            window.rootViewController = controller
            window.makeKeyAndVisible()
            self.window = window
            return
        }
        controller.view = buildBrowserChrome()
        window.rootViewController = controller
        window.makeKeyAndVisible()
        self.window = window
        presentSplash(over: controller.view)

        currentDisplay = bootTarget
        bootNode(target: bootTarget)
        watchConnectivity()

        // Reflect the Tor state in the button's badge, at the extension's cadence.
        torTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            self?.pollTor()
        }
        pollTor()

        #if DEBUG
            // Test hook for the simulator (simctl cannot tap):
            //   xcrun simctl launch --terminate-running-process \
            //     booted zone.epix.EpixNet  # with SIMCTL_CHILD_EPIX_OPEN_WALLET=1
            // opens the wallet sheet as soon as the node serves.
            if ProcessInfo.processInfo.environment["EPIX_OPEN_WALLET"] == "1" {
                Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] t in
                    guard let self, self.node.state() == .serving else { return }
                    t.invalidate()
                    self.showWallet()
                }
            }
            // Same idea for navigation: SIMCTL_CHILD_EPIX_NAV=<input> runs the
            // input through navigate() (the address bar's path) once serving.
            if let nav = ProcessInfo.processInfo.environment["EPIX_NAV"], !nav.isEmpty {
                Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] t in
                    guard let self, self.node.state() == .serving else { return }
                    t.invalidate()
                    self.navigate(nav)
                }
            }
        #endif
    }

    /// The browser chrome: address bar + Epix button on top, the page below.
    private func buildBrowserChrome() -> UIView {
        let container = UIView(frame: UIScreen.main.bounds)
        container.backgroundColor = Self.chromeBg

        let field = UITextField()
        field.attributedPlaceholder = NSAttributedString(
            string: "Search or type a .epix name",
            attributes: [.foregroundColor: Self.torOff]
        )
        field.textColor = Self.fieldText
        field.font = .systemFont(ofSize: 14)
        field.backgroundColor = Self.fieldBg
        field.layer.cornerRadius = 18
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.keyboardType = .URL
        field.returnKeyType = .go
        field.clearButtonMode = .whileEditing
        field.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 14, height: 1))
        field.leftViewMode = .always
        field.delegate = self
        field.translatesAutoresizingMaskIntoConstraints = false
        self.addressBar = field

        // The Epix button (Brave-style): the logo with the Tor state as a
        // badge; tapping opens the Epix panel. The logo is the white Epix mark
        // on a dark disc (the disc matches the chrome, so it reads as a clean
        // white mark) - the same reskin as the desktop toolbar (PR #231), and
        // ships as epix-badge-white.png in the bundle, with the system diamond
        // as a fallback if the resource wasn't packaged.
        let button = UIButton(type: .custom)
        if let path = Bundle.main.path(forResource: "epix-badge-white", ofType: "png"),
            let logo = UIImage(contentsOfFile: path) {
            let size = CGSize(width: 36, height: 36)
            let scaled = UIGraphicsImageRenderer(size: size).image { _ in
                logo.draw(in: CGRect(origin: .zero, size: size))
            }
            button.setImage(scaled.withRenderingMode(.alwaysOriginal), for: .normal)
        } else {
            button.setImage(UIImage(systemName: "diamond.fill"), for: .normal)
            button.tintColor = Self.torReady
        }
        // Tap opens the wallet (Brave-style); its shield carries the same
        // Tor/I2P panel. Long-press keeps the plain native panel.
        button.accessibilityLabel = "Epix wallet"
        button.addTarget(self, action: #selector(showWallet), for: .touchUpInside)
        button.addGestureRecognizer(
            UILongPressGestureRecognizer(target: self, action: #selector(epixButtonLongPress(_:)))
        )
        button.translatesAutoresizingMaskIntoConstraints = false
        let badge = UIView()
        badge.backgroundColor = Self.torOff
        badge.layer.cornerRadius = 6
        badge.layer.borderWidth = 2
        badge.layer.borderColor = Self.chromeBg.cgColor
        badge.isUserInteractionEnabled = false
        badge.translatesAutoresizingMaskIntoConstraints = false
        button.addSubview(badge)
        self.torBadge = badge

        let webContainer = UIView()
        webContainer.backgroundColor = Self.chromeBg
        webContainer.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(webContainer)
        self.webContainer = webContainer

        let toolbar = buildToolbar()
        toolbar.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(toolbar)
        container.addSubview(field)
        container.addSubview(button)

        // The first tab (also applies the saved clearnet-through-Tor routing).
        makeTab()

        // Scroll-away chrome, the way phone browsers give the page the whole
        // screen: dragging up hides the address bar and toolbar, dragging
        // down brings them back. Driven by the pan gesture rather than the
        // page's scroll position, because xites scroll inside the wrapper's
        // iframe (or their own panels) where the scroll view reports nothing.
        let pan = UIPanGestureRecognizer(target: self, action: #selector(handleChromePan(_:)))
        pan.cancelsTouchesInView = false
        pan.delegate = self
        webContainer.addGestureRecognizer(pan)

        let safe = container.safeAreaLayoutGuide
        let fieldTop = field.topAnchor.constraint(equalTo: safe.topAnchor, constant: 6)
        let toolbarBottom = toolbar.bottomAnchor.constraint(equalTo: safe.bottomAnchor)
        topBarConstraint = fieldTop
        toolbarBottomConstraint = toolbarBottom
        NSLayoutConstraint.activate([
            fieldTop,
            toolbarBottom,
            field.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 8),
            field.heightAnchor.constraint(equalToConstant: 36),
            button.leadingAnchor.constraint(equalTo: field.trailingAnchor, constant: 4),
            button.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -4),
            button.centerYAnchor.constraint(equalTo: field.centerYAnchor),
            button.widthAnchor.constraint(equalToConstant: 44),
            button.heightAnchor.constraint(equalToConstant: 44),
            badge.widthAnchor.constraint(equalToConstant: 12),
            badge.heightAnchor.constraint(equalToConstant: 12),
            badge.bottomAnchor.constraint(equalTo: button.bottomAnchor, constant: -5),
            badge.trailingAnchor.constraint(equalTo: button.trailingAnchor, constant: -5),
            webContainer.topAnchor.constraint(equalTo: field.bottomAnchor, constant: 6),
            webContainer.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            webContainer.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            webContainer.bottomAnchor.constraint(equalTo: toolbar.topAnchor),
            toolbar.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            toolbar.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            toolbar.heightAnchor.constraint(equalToConstant: 44),
        ])
        return container
    }

    /// Accumulate the drag; a direction flip starts a fresh measurement.
    @objc private func handleChromePan(_ g: UIPanGestureRecognizer) {
        switch g.state {
        case .began:
            panLastY = 0
            panAccum = 0
        case .changed:
            let y = g.translation(in: g.view).y
            let dy = y - panLastY
            panLastY = y
            if (dy < 0) != (panAccum < 0) { panAccum = 0 }
            panAccum += dy
            if panAccum < -48 {
                setChromeHidden(true)
                panAccum = 0
            } else if panAccum > 48 {
                setChromeHidden(false)
                panAccum = 0
            }
        default:
            break
        }
    }

    /// Slide the chrome off screen (or back); the page gets the freed space.
    func setChromeHidden(_ hidden: Bool) {
        guard hidden != chromeHidden, let root = window?.rootViewController?.view else { return }
        // Not while typing an address.
        if hidden && addressBar?.isFirstResponder == true { return }
        chromeHidden = hidden
        topBarConstraint?.constant = hidden ? -(root.safeAreaInsets.top + 48) : 6
        toolbarBottomConstraint?.constant = hidden ? 44 + root.safeAreaInsets.bottom : 0
        UIView.animate(withDuration: 0.2) { root.layoutIfNeeded() }
    }

    /// The bottom toolbar offers navigation, node status and tab switching.
    private func buildToolbar() -> UIView {
        func glyphButton(_ symbol: String, _ label: String, _ action: Selector) -> UIButton {
            let b = UIButton(type: .system)
            b.setImage(UIImage(systemName: symbol), for: .normal)
            b.tintColor = Self.fieldText
            b.accessibilityLabel = label
            b.addTarget(self, action: action, for: .touchUpInside)
            return b
        }
        let back = glyphButton("chevron.backward", "Back", #selector(goBackTapped))
        let forward = glyphButton("chevron.forward", "Forward", #selector(goForwardTapped))
        let reload = glyphButton("arrow.clockwise", "Reload", #selector(reloadTapped))
        back.alpha = 0.35
        forward.alpha = 0.35
        backButton = back
        forwardButton = forward

        // The tab button: the open-tab count in a rounded square, like every
        // mobile browser's switcher button.
        let tabsB = UIButton(type: .system)
        tabsB.setTitle("1", for: .normal)
        tabsB.setTitleColor(Self.fieldText, for: .normal)
        tabsB.titleLabel?.font = .systemFont(ofSize: 13, weight: .semibold)
        tabsB.layer.borderColor = Self.fieldText.cgColor
        tabsB.layer.borderWidth = 2
        tabsB.layer.cornerRadius = 6
        tabsB.accessibilityLabel = "Tabs"
        tabsB.addTarget(self, action: #selector(showTabSwitcher), for: .touchUpInside)
        tabsButton = tabsB
        // A fixed-size square centered in its equal-width slot.
        let tabsHolder = UIView()
        tabsB.translatesAutoresizingMaskIntoConstraints = false
        tabsHolder.addSubview(tabsB)
        NSLayoutConstraint.activate([
            tabsB.centerXAnchor.constraint(equalTo: tabsHolder.centerXAnchor),
            tabsB.centerYAnchor.constraint(equalTo: tabsHolder.centerYAnchor),
            tabsB.widthAnchor.constraint(equalToConstant: 26),
            tabsB.heightAnchor.constraint(equalToConstant: 26),
        ])

        let status = glyphButton("hourglass", "EpixNet status", #selector(showEpixPanel))
        status.accessibilityHint = "Opens network status and background badge settings"
        statusButton = status
        let bar = UIStackView(arrangedSubviews: [back, forward, status, reload, tabsHolder])
        bar.axis = .horizontal
        bar.distribution = .fillEqually
        bar.backgroundColor = Self.chromeBg
        return bar
    }

    private func showNodeStatus(_ state: NodeState) {
        let symbol: String
        let label: String
        let tint: UIColor
        switch state {
        case .idle, .starting:
            (symbol, label, tint) = ("hourglass", "Node starting", Self.torBoot)
        case .serving:
            (symbol, label, tint) = ("network", "Node running", Self.torRouted)
        case .failed:
            (symbol, label, tint) = ("exclamationmark.triangle", "Node unavailable", .systemRed)
        }
        statusButton?.setImage(UIImage(systemName: symbol), for: .normal)
        statusButton?.tintColor = tint
        statusButton?.accessibilityValue = label
    }

    @objc private func goBackTapped() { webView?.goBack() }
    @objc private func goForwardTapped() { webView?.goForward() }
    @objc private func reloadTapped() { webView?.reload() }

    /// Reflect the visible tab in the toolbar (history state, tab count).
    func syncToolbar() {
        backButton?.alpha = (webView?.canGoBack ?? false) ? 1 : 0.35
        forwardButton?.alpha = (webView?.canGoForward ?? false) ? 1 : 0.35
        tabsButton?.setTitle(String(tabs.count), for: .normal)
    }

    /// Create a tab, wire it up, and (by default) select it. Pass the
    /// configuration WebKit hands to createWebViewWith for target=_blank
    /// popups - those must be built from it.
    @discardableResult
    func makeTab(configuration: WKWebViewConfiguration? = nil, select: Bool = true) -> BrowserTab {
        let config = configuration ?? WKWebViewConfiguration()
        // Keep <video playsinline> in WebKit's own media path. The iPhone
        // default (false) hands playback to the fullscreen AVFoundation
        // player, whose loader treats the node's "bytes not here yet"
        // 503 on a cold seek as a fatal asset error with no retry.
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        if configuration == nil,
            let path = Bundle.main.path(forResource: "mobileProvider.bundle", ofType: "js", inDirectory: "wallet-ext"),
            let provider = try? String(contentsOfFile: path, encoding: .utf8)
        {
            config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "epixDapp")
            config.userContentController.addUserScript(WKUserScript(
                source: provider, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        }
        let web = WKWebView(frame: .zero, configuration: config)
        #if DEBUG
            // Like the wallet sheet: Safari's Web Inspector can open xite pages.
            if #available(iOS 16.4, *) { web.isInspectable = true }
        #endif
        web.navigationDelegate = self
        web.uiDelegate = self
        web.allowsBackForwardNavigationGestures = true
        // Dark behind the page: WKWebView paints white before content arrives
        // (the node may still be booting on a cold start).
        web.isOpaque = false
        web.backgroundColor = Self.chromeBg
        web.scrollView.backgroundColor = Self.chromeBg
        let tab = BrowserTab(webView: web)
        // Show `talk.epix/…` in the bar, not the local node plumbing.
        tab.urlObservation = web.observe(\.url, options: [.new]) { [weak self] wv, change in
            guard let self else { return }
            if self.currentTab?.webView === wv, self.addressBar?.isFirstResponder != true,
                let url = change.newValue ?? nil
            {
                self.addressBar?.text = self.friendlyUrl(url.absoluteString)
            }
            self.syncToolbar()
        }
        tabs.append(tab)
        applyClearnetRouting()
        if select {
            showTab(tabs.count - 1)
        } else {
            syncToolbar()
        }
        return tab
    }

    /// Put tab `index` on screen and sync the chrome to it.
    func showTab(_ index: Int) {
        guard tabs.indices.contains(index), let container = webContainer else { return }
        if index != currentTabIndex { cancelDappRequest("Request cancelled: browser tab changed") }
        currentTabIndex = index
        setChromeHidden(false)
        let web = tabs[index].webView
        container.subviews.forEach { $0.removeFromSuperview() }
        web.frame = container.bounds
        web.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        container.addSubview(web)
        if addressBar?.isFirstResponder != true {
            addressBar?.text = friendlyUrl(web.url?.absoluteString ?? "")
        }
        syncToolbar()
    }

    /// Close tab `index`. The browser always keeps at least one tab.
    func closeTab(_ index: Int) {
        guard tabs.indices.contains(index) else { return }
        if index == currentTabIndex { cancelDappRequest("Request cancelled: browser tab closed") }
        if tabs.count == 1 {
            // Last tab: reuse it for a fresh dashboard rather than going blank.
            currentDisplay = "dashboard.epix"
            load(display: currentDisplay)
            return
        }
        let tab = tabs.remove(at: index)
        tab.urlObservation = nil
        tab.webView.removeFromSuperview()
        let next = currentTabIndex >= index && currentTabIndex > 0
            ? currentTabIndex - 1 : currentTabIndex
        showTab(min(next, tabs.count - 1))
    }

    /// The tab's display name for the switcher: title, else `talk.epix/…`.
    private func tabName(_ tab: BrowserTab) -> String {
        if let t = tab.webView.title, !t.isEmpty { return t }
        var rest = tab.webView.url?.absoluteString ?? ""
        if rest.hasPrefix("\(nodeBase)/") { rest = String(rest.dropFirst(nodeBase.count + 1)) }
        while rest.hasSuffix("/") { rest = String(rest.dropLast()) }
        return rest.isEmpty ? "New tab" : rest
    }

    /// The tab list: pick a tab, open a new one, or close the current one.
    @objc private func showTabSwitcher() {
        let sheet = UIAlertController(title: "Tabs", message: nil, preferredStyle: .actionSheet)
        for (i, tab) in tabs.enumerated() {
            let name = tabName(tab)
            let title = i == currentTabIndex ? "● \(name)" : name
            sheet.addAction(UIAlertAction(title: title, style: .default) { [weak self] _ in
                self?.showTab(i)
            })
        }
        sheet.addAction(UIAlertAction(title: "New tab", style: .default) { [weak self] _ in
            guard let self else { return }
            self.makeTab()
            self.currentDisplay = "dashboard.epix"
            self.load(display: self.currentDisplay)
        })
        if tabs.count > 1 {
            sheet.addAction(UIAlertAction(title: "Close this tab", style: .destructive) { [weak self] _ in
                guard let self else { return }
                self.closeTab(self.currentTabIndex)
            })
        }
        sheet.addAction(UIAlertAction(title: "Cancel", style: .cancel))
        if let pop = sheet.popoverPresentationController, let anchor = tabsButton {
            pop.sourceView = anchor
            pop.sourceRect = anchor.bounds
        }
        window?.rootViewController?.present(sheet, animated: true)
    }

    /// Go: turn what the user typed into somewhere to go.
    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        navigate(textField.text ?? "")
        textField.resignFirstResponder()
        return true
    }

    private func navigate(_ input: String) {
        let t = input.trimmingCharacters(in: .whitespaces)
        if t.isEmpty { return }
        let url: String
        if t.hasPrefix("?") {
            // A leading "?" always searches (the Firefox convention), even
            // for something that would otherwise parse as an address.
            url = searchUrl(String(t.dropFirst()))
        } else if t.hasPrefix("http://") || t.hasPrefix("https://") {
            url = t
        } else if let link = URL(string: t), let target = targetFrom(link) {
            currentDisplay = target
            url = nodeUrl(target)
        } else if t.hasPrefix("epix1") || t.hasSuffix(".epix") {
            // Only explicit xite addresses go to the resolver: epix1... or
            // something.epix. A bare word is a search, not an implied .epix.
            currentDisplay = t
            url = nodeUrl(t)
        } else if t.contains("."), !t.contains(" ") {
            // Looks like a clearnet domain: browse it over https.
            url = "https://\(t)"
        } else {
            // Everything else - bare words, phrases - searches DuckDuckGo.
            url = searchUrl(t)
        }
        if let u = URL(string: url) {
            webView?.load(URLRequest(url: u))
        }
    }

    /// A DuckDuckGo search for typed input that is not an address. Clearnet,
    /// so it follows the clearnet-through-Tor routing like any other
    /// non-.epix page.
    private func searchUrl(_ query: String) -> String {
        let trimmed = query.trimmingCharacters(in: .whitespaces)
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: allowed) ?? trimmed
        return "https://duckduckgo.com/?q=\(encoded)"
    }

    private func friendlyUrl(_ url: String) -> String {
        let prefix = "\(nodeBase)/"
        guard url.hasPrefix(prefix) else { return url }
        var rest = String(url.dropFirst(prefix.count))
        while rest.hasSuffix("/") { rest = String(rest.dropLast()) }
        if let first = rest.components(separatedBy: "/").first, !first.isEmpty {
            currentDisplay = first
        }
        return rest
    }

    /// A tapped epix:// link while running: navigate the web view.
    func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        guard let target = targetFrom(url) else { return false }
        currentDisplay = target
        load(display: target)
        return true
    }

    /// Mark the node data as browser-hosted: serverInfo reports `epix_browser`
    /// (and the clearnet-through-Tor state) from this file, and xite pages use
    /// that to know xite links can be followed instead of warning that the
    /// Epix Browser is missing (EpixTalk's link guard). The desktop native
    /// host writes the same file next to the node data.
    private func writeBrowserSettings() {
        let url = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("browser-settings.json")
        var obj =
            (try? Data(contentsOf: url))
            .flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        obj["tor_clearnet"] = torClearnet
        // iOS ships only through the App Store (and TestFlight), so Release
        // builds turn on xites lite: the dashboard leaves community xites out
        // of its featured tiles.
        #if DEBUG
        obj["xites_lite"] = false
        #else
        obj["xites_lite"] = true
        #endif
        if let data = try? JSONSerialization.data(withJSONObject: obj) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// Boot the Rust node off the main thread, then load the local URL.
    /// Also the "Try again" path of the error page, so it is safe to run more
    /// than once: the FFI start() runs again after a failed boot.
    private func bootNode(target: String) {
        bootTarget = target
        showNodeStatus(.starting)
        stopStartupPolling()
        startupCompleted = 0
        setStartupProgress(
            title: "Starting EpixNet", detail: "Getting your local workspace ready.",
            completed: 0, total: 9)
        lifecycle.queue.async {
            let dataDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].path
            try? FileManager.default.createDirectory(
                atPath: dataDir, withIntermediateDirectories: true)
            self.writeBrowserSettings()
            DispatchQueue.main.async {
                self.setStartupProgress(
                    title: "Preparing your wallet", detail: "Preparing the built-in wallet interface.",
                    completed: 1, total: 9)
            }
            self.stageWalletUi(dataDir: dataDir)
            DispatchQueue.main.async {
                self.startStartupPolling()
            }
            do {
                try self.lifecycle.start(dataDir: dataDir, target: target)
                guard let base = Self.trustedNodeBase(self.node.uiUrl()),
                    let socks = self.node.torSocksPort(), socks > 0 else {
                    throw NSError(domain: "EpixBrowser", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: "The built-in node did not report its owned local endpoints."
                    ])
                }
                DispatchQueue.main.async {
                    self.showNodeStatus(.serving)
                    self.nodeBase = base
                    self.nativeSocksPort = socks
                    self.browserProxy = self.node.browserProxy()
                    self.applyClearnetRouting()
                    // The first active callback can precede node startup.
                    self.wakeNodeForForeground()
                    self.stopStartupPolling()
                    self.setStartupProgress(
                        title: "Opening Epix Browser", detail: "Waiting for your first page to appear.",
                        completed: 8, total: 9)
                    self.nodePageRequested = true
                    self.load(display: target)
                }
            } catch {
                // The FFI keeps the node's own message; the thrown value only
                // wraps it as an enum case.
                let message = self.node.lastError() ?? "\(error)"
                DispatchQueue.main.async {
                    self.stopStartupPolling()
                    self.showNodeStatus(.failed)
                    self.splashStatus?.text = "EpixNet couldn’t start"
                    self.splashDetail?.text = message
                    self.nodePageRequested = true
                    self.showError(message)
                }
            }
        }
    }

    /// Stage the bundled wallet web app where the node serves it
    /// (`<dataDir>/wallet-ui` -> /EpixWallet/). Copied on every launch: the
    /// bundle contents change between builds without the manifest changing,
    /// and the copy is cheap next to the node boot it overlaps with.
    private func stageWalletUi(dataDir: String) {
        let fm = FileManager.default
        guard let res = Bundle.main.resourcePath else { return }
        let bundled = res + "/wallet-ext"
        guard fm.fileExists(atPath: bundled + "/manifest.json") else { return }
        let dest = dataDir + "/wallet-ui"
        try? fm.removeItem(atPath: dest)
        try? fm.copyItem(atPath: bundled, toPath: dest)
    }

    /// Same color language as the desktop extension's toolbar icon: green when
    /// Tor is on AND clearnet is routed through it, purple when Tor is ready but
    /// clearnet goes direct, amber connecting, gray off.
    private func colorFor(_ st: TorStatus) -> UIColor {
        if st.enabled { return torClearnet ? Self.torRouted : Self.torReady }
        if st.status == "Bootstrapping" { return Self.torBoot }
        return Self.torOff
    }

    /// Fetch the Tor state off the main thread (the call blocks) and tint the badge.
    private func pollTor() {
        DispatchQueue.global(qos: .utility).async {
            let st = self.node.torStatus()
            // A xite can request notification access while its page is open.
            self.offerNotificationPermission()
            DispatchQueue.main.async {
                self.torBadge?.backgroundColor = self.colorFor(st)
            }
        }
    }

    /// Called on the existing utility queue. OS permission is separate from
    /// the user's opt-in and is never requested by a headless wake.
    private func offerNotificationPermission() {
        let offered = "backgroundNotificationPermissionOffered"
        guard !UserDefaults.standard.bool(forKey: offered),
              node.mobileNotificationsEnabled() else { return }
        DispatchQueue.main.async {
            guard UIApplication.shared.applicationState == .active,
                  let host = self.window?.rootViewController, host.presentedViewController == nil,
                  !UserDefaults.standard.bool(forKey: offered) else { return }
            UserDefaults.standard.set(true, forKey: offered)
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
                guard !granted else { return }
                DispatchQueue.main.async {
                    guard UIApplication.shared.applicationState == .active,
                          host.presentedViewController == nil else { return }
                    let alert = UIAlertController(
                        title: "Notifications are off",
                        message: "Allow notifications for EpixNet in Settings to receive background alerts.",
                        preferredStyle: .alert)
                    alert.addAction(UIAlertAction(title: "OK", style: .default))
                    host.present(alert, animated: true)
                }
            }
        }
    }

    /// The Epix panel: current xite, Tor status, our onion address, and the
    /// "route clearnet through Tor" switch (the desktop extension's popup).
    @objc private func showEpixPanel() {
        DispatchQueue.global(qos: .utility).async {
            let st = self.node.torStatus()
            let onion = self.node.onionAddress()
            var lines = [String]()
            if !self.currentDisplay.isEmpty {
                lines.append("Xite: \(self.currentDisplay)")
            }
            if st.enabled {
                // Keep node readiness independent of the live browser switch.
                lines.append("Tor: ready")
            } else if st.status == "Bootstrapping" {
                lines.append("Tor: connecting…")
            } else if st.status == "Failed" {
                lines.append("Tor: failed to start")
            } else {
                lines.append("Tor: off")
            }
            if let onion = onion {
                lines.append("\nYour onion address:\n\(onion).onion")
            }
            DispatchQueue.main.async {
                self.presentEpixPanel(info: lines.joined(separator: "\n"))
            }
        }
    }

    /// Node status and settings share the same panel as the Epix long press.
    private func presentEpixPanel(info: String) {
        let vc = UIViewController()
        vc.modalPresentationStyle = .formSheet
        vc.view.backgroundColor = .systemBackground
        vc.preferredContentSize = CGSize(width: 360, height: 420)

        let title = UILabel()
        title.text = statusButton?.accessibilityValue ?? "EpixNet"
        title.font = .boldSystemFont(ofSize: 20)

        let infoLabel = UILabel()
        infoLabel.text = info
        infoLabel.numberOfLines = 0
        infoLabel.font = .systemFont(ofSize: 14)

        let badgeLabel = UILabel()
        badgeLabel.text = "Show an app icon badge during background sync and EVX jobs"
        badgeLabel.font = .systemFont(ofSize: 14)
        badgeLabel.numberOfLines = 0
        badgeLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let badge = UISwitch()
        badge.setContentCompressionResistancePriority(.required, for: .horizontal)
        badge.accessibilityLabel = badgeLabel.text
        badge.isOn = lifecycle.badgeEnabled
        badge.addTarget(self, action: #selector(badgeChanged(_:)), for: .valueChanged)
        let badgeRow = UIStackView(arrangedSubviews: [badgeLabel, badge])
        badgeRow.alignment = .center
        badgeRow.spacing = 8

        let nearby = UIButton(type: .system)
        var nearbyStyle = UIButton.Configuration.plain()
        nearbyStyle.title = "Nearby mesh"
        nearbyStyle.image = UIImage(systemName: "antenna.radiowaves.left.and.right")
        nearbyStyle.imagePadding = 8
        nearbyStyle.contentInsets = .init(top: 10, leading: 0, bottom: 10, trailing: 0)
        nearby.configuration = nearbyStyle
        nearby.contentHorizontalAlignment = .leading
        nearby.isEnabled = nativeSocksPort != nil
        nearby.addAction(UIAction { [weak self, weak vc] _ in
            if let vc { self?.nearbyMesh.present(from: vc) }
        }, for: .touchUpInside)

        let sync = UIButton(type: .system)
        sync.setTitle("Background sync", for: .normal)
        sync.contentHorizontalAlignment = .leading
        sync.isEnabled = nativeSocksPort != nil
        sync.addTarget(self, action: #selector(openSyncSettings), for: .touchUpInside)

        let done = UIButton(type: .system)
        done.setTitle("OK", for: .normal)
        done.addTarget(self, action: #selector(dismissPanel), for: .touchUpInside)
        done.contentHorizontalAlignment = .trailing

        let scroll = UIScrollView()
        let routing = torRoutingControls(in: scroll)
        let stack = UIStackView(arrangedSubviews: [title, infoLabel, routing, badgeRow, nearby, sync, done])
        stack.axis = .vertical
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        vc.view.addSubview(scroll)
        scroll.addSubview(stack)
        let safe = vc.view.safeAreaLayoutGuide
        let content = scroll.contentLayoutGuide
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: safe.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -20),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor, constant: -40),
        ])
        window?.rootViewController?.present(vc, animated: true)
    }

    private func torRoutingControls(in scroll: UIScrollView) -> UIStackView {
        let toggleLabel = UILabel()
        toggleLabel.text = "Route clearnet through Tor"
        toggleLabel.font = .systemFont(ofSize: 14)
        toggleLabel.numberOfLines = 0
        let toggle = UISwitch()
        toggle.accessibilityLabel = toggleLabel.text
        toggle.setContentCompressionResistancePriority(.required, for: .horizontal)
        toggle.isOn = torClearnet
        let toggleRow = UIStackView(arrangedSubviews: [toggleLabel, toggle])
        toggleRow.alignment = .center
        toggleRow.spacing = 8

        let warningIcon = UIImageView(image: UIImage(systemName: "exclamationmark.triangle.fill"))
        warningIcon.tintColor = .systemOrange
        warningIcon.isAccessibilityElement = false
        warningIcon.setContentHuggingPriority(.required, for: .horizontal)
        warningIcon.setContentCompressionResistancePriority(.required, for: .horizontal)
        let warningText = UILabel()
        warningText.text = "Many wallet features may be unreliable over Tor. Some providers block Tor, so balances may not load and transactions may fail to send."
        warningText.font = .preferredFont(forTextStyle: .footnote)
        warningText.adjustsFontForContentSizeCategory = true
        warningText.numberOfLines = 0
        let walletWarning = UIStackView(arrangedSubviews: [warningIcon, warningText])
        walletWarning.alignment = .top
        walletWarning.spacing = 8
        walletWarning.isHidden = !toggle.isOn

        toggle.addAction(UIAction { [weak self, weak toggle, weak scroll] _ in
            guard let self, let toggle else { return }
            self.setTorClearnet(toggle.isOn)
            walletWarning.isHidden = !toggle.isOn
            guard toggle.isOn, let scroll else { return }
            scroll.layoutIfNeeded()
            let warningFrame = walletWarning.convert(walletWarning.bounds, to: scroll)
            scroll.scrollRectToVisible(warningFrame, animated: !UIAccessibility.isReduceMotionEnabled)
            UIAccessibility.post(notification: .announcement, argument: warningText.text)
        }, for: .valueChanged)

        let controls = UIStackView(arrangedSubviews: [toggleRow, walletWarning])
        controls.axis = .vertical
        controls.spacing = 8
        return controls
    }

    @objc private func openSyncSettings() {
        // The owned loopback endpoint is installed only after a successful boot.
        guard nativeSocksPort != nil, let url = URL(string: "\(nodeBase)/Config#background-sync") else { return }
        dismissPanel()
        currentDisplay = "Config"
        webView?.load(URLRequest(url: url))
    }

    @objc private func badgeChanged(_ toggle: UISwitch) {
        guard toggle.isOn else {
            lifecycle.badgeEnabled = false
            return
        }
        toggle.isEnabled = false
        UNUserNotificationCenter.current().requestAuthorization(options: [.badge]) { [weak self, weak toggle] granted, _ in
            DispatchQueue.main.async {
                self?.lifecycle.badgeEnabled = granted
                toggle?.setOn(granted, animated: true)
                toggle?.isEnabled = true
                guard !granted, toggle?.window != nil else { return }
                let alert = UIAlertController(
                    title: "Badges are off",
                    message: "Allow badges for EpixNet in Settings, then turn this switch on again.",
                    preferredStyle: .alert)
                alert.addAction(UIAlertAction(title: "OK", style: .default))
                self?.window?.rootViewController?.presentedViewController?.present(alert, animated: true)
            }
        }
    }

    @objc private func dismissPanel() {
        window?.rootViewController?.presentedViewController?.dismiss(animated: true)
    }

    @objc private func epixButtonLongPress(_ g: UILongPressGestureRecognizer) {
        if g.state == .began {
            showEpixPanel()
        }
    }

    func applicationWillResignActive(_ application: UIApplication) {
        node.evxSetForeground(active: false)
        // Keep wallet balances/seed screens out of the app-switcher snapshot.
        if let view = walletVC?.view {
            let cover = UIView(frame: view.bounds)
            cover.backgroundColor = Self.chromeBg
            cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            cover.tag = 73491
            view.addSubview(cover)
        }
    }

    func applicationDidBecomeActive(_ application: UIApplication) {
        walletVC?.view.viewWithTag(73491)?.removeFromSuperview()
        wakeNodeForForeground()
    }

    /// Returning on the same network still needs a fresh xite update check.
    private func wakeNodeForForeground() {
        guard UIApplication.shared.applicationState == .active else { return }
        node.evxSetForeground(active: true)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self, self.node.state() == .serving else { return }
            self.offerNotificationPermission()
            self.node.networkChanged()
        }
    }

    /// Allow the off-main SQLite read and OS request to finish even if UIKit
    /// would otherwise suspend us on return. Only scheduling runs on this token.
    private func requestNextWake(_ application: UIApplication) {
        var token: UIBackgroundTaskIdentifier = .invalid
        let end = {
            guard token != .invalid else { return }
            application.endBackgroundTask(token)
            token = .invalid
        }
        token = application.beginBackgroundTask(withName: "Schedule background work", expirationHandler: end)
        lifecycle.enterBackground(completion: end)
    }

    func applicationDidEnterBackground(_ application: UIApplication) {
        requestNextWake(application)
        // The mobile wallet background lives in its document. Destroy it when
        // backgrounded so decrypted keys and unfinished approvals don't linger.
        cancelDappRequest("Wallet locked because EpixNet moved to the background")
        walletVC?.dismiss(animated: false)
        walletVC = nil
        walletWebView?.removeFromSuperview()
        walletWebView?.configuration.userContentController.removeAllScriptMessageHandlers()
        walletWebView?.stopLoading()
        walletWebView = nil
    }

    // MARK: - The Epix Wallet sheet

    /// Open the wallet: the forked Keplr web app, served by the embedded node
    /// at /EpixWallet/ and shown in a sheet over the browser (the Android
    /// shell's dialog, done the iOS way). Falls back to the plain panel while
    /// the node is still booting.
    @objc private func showWallet() {
        if walletVC != nil {
            dismissWallet()
            return
        }
        guard node.state() == .serving,
            let url = URL(string: "\(nodeBase)/EpixWallet/mobile.html")
        else {
            showEpixPanel()
            return
        }

        let web = walletWebView ?? makeWalletWebView(url: url)
        web.removeFromSuperview()

        let vc = UIViewController()
        vc.view.backgroundColor = Self.chromeBg

        // A slim header with an explicit close control (parity with the
        // Android sheet): the sheet covers the browser, and the pull-down
        // gesture alone is not discoverable.
        let title = UILabel()
        title.text = "Epix Wallet"
        title.textColor = Self.fieldText
        title.font = .systemFont(ofSize: 15, weight: .semibold)
        title.translatesAutoresizingMaskIntoConstraints = false
        let close = UIButton(type: .system)
        close.setTitle("✕", for: .normal)
        close.setTitleColor(Self.fieldText, for: .normal)
        close.titleLabel?.font = .systemFont(ofSize: 17)
        close.accessibilityLabel = "Close wallet"
        close.addTarget(self, action: #selector(dismissWallet), for: .touchUpInside)
        close.translatesAutoresizingMaskIntoConstraints = false

        vc.view.addSubview(title)
        vc.view.addSubview(close)
        vc.view.addSubview(web)
        let safe = vc.view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            title.topAnchor.constraint(equalTo: safe.topAnchor, constant: 10),
            title.leadingAnchor.constraint(equalTo: vc.view.leadingAnchor, constant: 16),
            close.centerYAnchor.constraint(equalTo: title.centerYAnchor),
            close.trailingAnchor.constraint(equalTo: vc.view.trailingAnchor, constant: -16),
            close.widthAnchor.constraint(equalToConstant: 44),
            close.heightAnchor.constraint(equalToConstant: 36),
            web.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 8),
            web.leadingAnchor.constraint(equalTo: vc.view.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: vc.view.trailingAnchor),
            web.bottomAnchor.constraint(equalTo: vc.view.bottomAnchor),
        ])

        vc.modalPresentationStyle = .pageSheet
        vc.presentationController?.delegate = self
        walletVC = vc
        window?.rootViewController?.present(vc, animated: true)
    }

    private func makeWalletWebView(url: URL) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "epixDappUI")
        // The wallet page's shim bridges native-host commands (Tor/I2P
        // status, the clearnet toggle), persistent storage (the keyring
        // vault - WKWebView's localStorage is unreliable), and close
        // requests over these.
        config.userContentController.add(self, name: "epixNmh")
        config.userContentController.add(self, name: "epixStore")
        config.userContentController.add(self, name: "epixClose")
        #if DEBUG
            // Forward console.error / window.onerror to the app log so
            // failures inside the wallet UI are visible without an attached
            // Safari inspector.
            config.userContentController.add(self, name: "epixLog")
            let logHook = """
                (function () {
                  function fmt(a) {
                    if (a instanceof Error) {
                      return (a.message || "") + " | " + (a.stack || "");
                    }
                    if (a && typeof a === "object") {
                      var m = a.message || a.reason || "";
                      try { return (m ? m + " | " : "") + JSON.stringify(a); }
                      catch (_) { return m || String(a); }
                    }
                    return String(a);
                  }
                  function post(kind, args) {
                    try {
                      window.webkit.messageHandlers.epixLog.postMessage(
                        kind + ": " + args.map(fmt).join(" ")
                      );
                    } catch (_) {}
                  }
                  var e = console.error.bind(console);
                  console.error = function () { post("console.error", [].slice.call(arguments)); e.apply(null, arguments); };
                  window.addEventListener("error", function (ev) {
                    post("error", [ev.message, ev.filename + ":" + ev.lineno, ev.error]);
                  });
                  window.addEventListener("unhandledrejection", function (ev) {
                    post("unhandledrejection", [ev.reason]);
                  });
                })();
                """
            config.userContentController.addUserScript(
                WKUserScript(source: logHook, injectionTime: .atDocumentStart, forMainFrameOnly: false)
            )
        #endif
        // iOS zooms a page in when an input with text under 16px gets focus
        // (the wallet's password field), and leaves it zoomed. Every wallet
        // screen after the unlock page then ran past the right edge. A
        // viewport limited to scale 1 stops that zoom; ignoring the limit for
        // the user's own gestures keeps pinch zoom working.
        config.ignoresViewportScaleLimits = true
        config.userContentController.addUserScript(
            WKUserScript(
                source: """
                    (function () {
                      var meta = document.querySelector('meta[name="viewport"]');
                      if (!meta) {
                        meta = document.createElement("meta");
                        meta.name = "viewport";
                        (document.head || document.documentElement).appendChild(meta);
                      }
                      meta.setAttribute("content", "width=device-width, initial-scale=1, maximum-scale=1");
                    })();
                    """,
                injectionTime: .atDocumentEnd, forMainFrameOnly: true)
        )
        // Keystone hardware-wallet pairing scans animated QR codes: let the
        // camera preview render inline, and answer the capture-permission ask
        // in walletUIDelegate below (the OS NSCameraUsageDescription prompt
        // still shows the first time).
        config.allowsInlineMediaPlayback = true
        let web = WKWebView(frame: .zero, configuration: config)
        #if DEBUG
        if #available(iOS 16.4, *) { web.isInspectable = true }
        #endif
        web.uiDelegate = walletUIDelegate
        web.translatesAutoresizingMaskIntoConstraints = false
        // Dark behind the wallet page until its inline splash paints; the
        // default white flashes while the bundles parse.
        web.isOpaque = false
        web.backgroundColor = Self.chromeBg
        web.scrollView.backgroundColor = Self.chromeBg
        walletWebView = web
        applyClearnetRouting()
        web.navigationDelegate = self
        web.load(URLRequest(url: url))
        return web

    }

    /// The wallet closing its own page (tabs.remove), usually right after the
    /// user approved or rejected a page's request. Its answer is still on the
    /// way to the page, so rejecting the request here turned every approval
    /// into "Request rejected: wallet closed". Only reject a request that is
    /// still waiting once the answer had time to arrive.
    func walletClosedItself() {
        let pending = Set(dappRequests.keys)
        walletVC?.dismiss(animated: true)
        walletVC = nil
        guard !pending.isEmpty else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self, self.walletVC == nil,
                !pending.isDisjoint(with: self.dappRequests.keys) else { return }
            self.cancelDappRequest("Request rejected: wallet closed")
        }
    }

    @objc private func dismissWallet() {
        walletWebView?.evaluateJavaScript("window.dispatchEvent(new Event('epix-wallet-closed'))")
        cancelDappRequest("Request rejected: wallet closed")
        walletVC?.dismiss(animated: true)
        walletVC = nil
    }

    /// The wallet shim's native bridge: `epixNmh` carries the desktop native
    /// host's commands as `{id, message}`; the reply goes back by resolving
    /// `window.__epixNmhReply(id, result)` in the wallet page. `epixClose` is
    /// tabs.remove - the wallet closing its own page.
    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        // Message handlers remain installed if this view navigates, and are
        // visible to subframes too. Only the wallet document may access its
        // vault and native settings, including after a sheet is replaced.
        guard acceptsWalletMessage(message) else { return }
        if message.name == "epixDappUI" {
            if walletVC == nil { showWallet() }
            return
        }
        if message.name == "epixClose" {
            // Setup ends on the register page with "Finish". Without this the
            // sheet reopened on "Account Created!" until the app restarted.
            if let web = walletWebView, web.url?.path == "/EpixWallet/mobile-register.html",
                let home = URL(string: "\(nodeBase)/EpixWallet/mobile.html")
            {
                web.load(URLRequest(url: home))
            }
            walletClosedItself()
            return
        }
        #if DEBUG
            if message.name == "epixLog" {
                NSLog("EpixWallet JS %@", message.body as? String ?? "")
                return
            }
        #endif
        if message.name == "epixStore" {
            handleStore(message)
            return
        }
        guard message.name == "epixNmh",
            let text = message.body as? String,
            let data = text.data(using: .utf8),
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
            let id = obj["id"] as? Int
        else { return }
        let msg = obj["message"] as? [String: Any] ?? [:]
        handleNmh(msg) { [weak self] result in
            guard let body = try? JSONSerialization.data(withJSONObject: result),
                let json = String(data: body, encoding: .utf8)
            else { return }
            DispatchQueue.main.async {
                guard let self, self.acceptsWalletMessage(message), let web = message.webView
                else { return }
                web.evaluateJavaScript("window.__epixNmhReply(\(id), \(json))")
            }
        }
    }

    private func acceptsWalletMessage(_ message: WKScriptMessage) -> Bool {
        guard let web = message.webView, web === walletWebView,
            walletDocumentURL(web.url) == walletDocumentURL(message.frameInfo.request.url)
        else { return false }
        return isWalletFrame(message.frameInfo)
    }

    private func walletDocumentURL(_ url: URL?) -> URL? {
        guard let url, var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        else { return nil }
        // HashRouter changes the fragment without changing the wallet document.
        components.fragment = nil
        return components.url
    }

    private func isWalletFrame(_ frame: WKFrameInfo) -> Bool {
        guard frame.isMainFrame,
            let base = URLComponents(string: nodeBase),
            let url = frame.request.url,
            let page = URLComponents(url: url, resolvingAgainstBaseURL: false),
            page.scheme == base.scheme, page.host == base.host, page.port == base.port,
            page.percentEncodedPath.hasPrefix("/EpixWallet/"),
            let path = page.percentEncodedPath.removingPercentEncoding,
            !path.contains("\\"),
            !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
        else { return false }
        let origin = frame.securityOrigin
        return origin.protocol == base.scheme && origin.host == base.host
            && origin.port == (base.port ?? 80)
    }

    /// Answer one native-host command with the same JSON shapes as the
    /// desktop `epix-nmh` (and the Android shell's delegate).
    private func handleNmh(_ msg: [String: Any], reply: @escaping ([String: Any]) -> Void) {
        let cmd = msg["cmd"] as? String ?? ""
        switch cmd {
        case "status":
            guard let url = URL(string: "\(nodeBase)/EpixNet-Internal/Status") else {
                reply(["serving": false])
                return
            }
            let port = URL(string: nodeBase)?.port ?? 42222
            let torClearnet = self.torClearnet
            let socksPort = self.nativeSocksPort
            URLSession.shared.dataTask(with: url) { data, _, _ in
                var out: [String: Any] = ["serving": false]
                if let data = data,
                    let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                {
                    // The shim's storage bridge rejects JSON null; absent
                    // keys read the same to the wallet.
                    out = obj.filter { !($0.value is NSNull) }
                }
                out["ui_port"] = port
                out["tor_socks_port"] = socksPort
                out["tor_clearnet"] = torClearnet
                reply(out)
            }.resume()
        case "getTorClearnet":
            reply(["on": torClearnet])
        case "setTorClearnet":
            let on = msg["on"] as? Bool ?? false
            DispatchQueue.main.async { self.setTorClearnet(on) }
            reply(["ok": true, "on": on])
        case "getClearnetAllow":
            let site = msg["site"] as? String ?? ""
            reply(["allow": allowedSites().contains(site)])
        case "setClearnetAllow":
            let site = msg["site"] as? String ?? ""
            var sites = allowedSites()
            if msg["allow"] as? Bool ?? false {
                if !sites.contains(site) { sites.append(site) }
            } else {
                sites.removeAll { $0 == site }
            }
            UserDefaults.standard.set(sites, forKey: Self.prefClearnetAllow)
            reply(["ok": true])
        case "listClearnetAllow":
            reply(["sites": allowedSites()])
        case "openConfig":
            // Close the wallet sheet and point the browser at the node's
            // config page (the dashboard's Config lives at the UI origin).
            DispatchQueue.main.async {
                self.dismissWallet()
                if let u = URL(string: "\(self.nodeBase)/Config") {
                    self.currentDisplay = "Config"
                    self.webView?.load(URLRequest(url: u))
                }
            }
            reply(["ok": true])
        default:
            reply(["error": "unknown command: \(cmd)"])
        }
    }

    /// Sites the user allowed to reach clearnet from a `.epix` page.
    private func allowedSites() -> [String] {
        UserDefaults.standard.stringArray(forKey: Self.prefClearnetAllow) ?? []
    }

    // MARK: - Wallet persistent storage (browser.storage.local)

    /// The wallet's storage.local, persisted for the shim: WKWebView's
    /// localStorage comes back null in this shell and the keyring vault must
    /// survive, so it is kept in a JSON file in the app's Application Support
    /// directory. Loaded once, written through on every set.
    private var walletStoreError: String?
    private lazy var walletStore: [String: String] = {
        do {
            let url = try walletStoreURL()
            guard FileManager.default.fileExists(atPath: url.path) else { return [:] }
            let data = try Data(contentsOf: url)
            guard let values = try JSONSerialization.jsonObject(with: data) as? [String: String]
            else { throw CocoaError(.fileReadCorruptFile) }
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
            return values
        } catch {
            // Refuse to overwrite an unreadable vault with an empty wallet.
            walletStoreError = "Wallet storage could not be opened. Unlock the device and retry. Your saved wallet has been kept."
            return [:]
        }
    }()

    private func walletStoreURL() throws -> URL {
        try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true
        ).appendingPathComponent("wallet-store.json")
    }

    private func persistWalletStore(_ next: [String: String]) throws {
        let url = try walletStoreURL()
        let data = try JSONSerialization.data(withJSONObject: next)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
    }

    /// One storage op from the shim (`{id, op:{cmd, key?, value?}}`). Values
    /// are opaque JSON strings; the reply goes back through
    /// window.__epixStoreReply(id, result).
    private func handleStore(_ message: WKScriptMessage) {
        guard let text = message.body as? String,
            let data = text.data(using: .utf8),
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
            let id = obj["id"] as? Int,
            let op = obj["op"] as? [String: Any]
        else { return }
        _ = walletStore // Load and validate before checking a cached read error.
        if let error = walletStoreError {
            replyStore(id: id, result: NSNull(), error: error, to: message)
            return
        }
        let cmd = op["cmd"] as? String ?? ""
        var next = walletStore
        var changed = false
        var result: Any = NSNull()
        switch cmd {
        case "get":
            if let key = op["key"] as? String {
                result = walletStore[key] ?? NSNull()
            }
        case "set":
            if let key = op["key"] as? String, let value = op["value"] as? String {
                next[key] = value
                changed = true
            }
        case "remove":
            if let key = op["key"] as? String {
                next.removeValue(forKey: key)
                changed = true
            }
        case "keys":
            result = Array(walletStore.keys)
        default:
            break
        }
        if changed {
            do {
                try persistWalletStore(next)
                walletStore = next
            } catch {
                replyStore(id: id, result: NSNull(), error: "Wallet could not be saved. Check available storage and unlock the device, then retry.", to: message)
                return
            }
        }
        replyStore(id: id, result: result, to: message)
    }

    private func replyStore(id: Int, result: Any, error: String? = nil, to message: WKScriptMessage) {
        // A JSON string, a JSON array (keys), or null - all valid JS literals
        // for __epixStoreReply's second argument.
        let json: String
        if result is NSNull {
            json = "null"
        } else if let s = result as? String,
            let d = try? JSONSerialization.data(withJSONObject: [s]),
            let arr = String(data: d, encoding: .utf8)
        {
            // Wrap+unwrap to escape the string as a JS literal.
            json = String(arr.dropFirst().dropLast())
        } else if let d = try? JSONSerialization.data(withJSONObject: result),
            let s = String(data: d, encoding: .utf8)
        {
            json = s
        } else {
            json = "null"
        }
        let errorJSON = error.flatMap { try? JSONSerialization.data(withJSONObject: [$0]) }
            .flatMap { String(data: $0, encoding: .utf8) }.map { String($0.dropFirst().dropLast()) } ?? "null"
        DispatchQueue.main.async {
            guard self.acceptsWalletMessage(message), let web = message.webView else { return }
            web.evaluateJavaScript("window.__epixStoreReply(\(id), \(json), \(errorJSON))")
        }
    }

    /// Flip the clearnet-through-Tor routing, persist it, and apply it live.
    private func setTorClearnet(_ on: Bool) {
        if torClearnet == on { return }
        torClearnet = on
        UserDefaults.standard.set(on, forKey: Self.prefTorClearnet)
        DispatchQueue.global(qos: .utility).async { self.writeBrowserSettings() }
        applyClearnetRouting()
        torBadge?.backgroundColor = on ? Self.torRouted : Self.torReady
    }

    private static func trustedNodeBase(_ url: String?) -> String? {
        guard let url, let parts = URLComponents(string: url),
            parts.scheme?.lowercased() == "http", parts.host == "127.0.0.1",
            parts.user == nil, parts.password == nil,
            let port = parts.port, (1...65535).contains(port) else { return nil }
        return "http://127.0.0.1:\(port)"
    }

    /// Separate TLS origins for xites; optionally route ordinary web traffic
    /// through Tor. Neither route falls back to a direct network connection.
    private func applyClearnetRouting() {
        guard #available(iOS 17.0, *) else { return }
        var proxies: [ProxyConfiguration] = []
        if let proxy = browserProxy {
            let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: proxy.port)!)
            var local = ProxyConfiguration(httpCONNECTProxy: endpoint)
            local.matchDomains = ["epix"]
            local.allowFailover = false
            proxies.append(local)
        }
        if torClearnet {
            // This invariant is established before any web view is created.
            guard let selected = nativeSocksPort ?? prebootSocksPort,
                let port = NWEndpoint.Port(rawValue: selected) else {
                preconditionFailure("Browser started without an owned refusal endpoint")
            }
            let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: port)
            var tor = ProxyConfiguration(socksv5Proxy: endpoint)
            tor.excludedDomains = ["epix", "127.0.0.1", "localhost"]
            tor.allowFailover = false
            proxies.append(tor)
        }
        for tab in tabs {
            tab.webView.configuration.websiteDataStore.proxyConfigurations = proxies
        }
        walletWebView?.configuration.websiteDataStore.proxyConfigurations = proxies
    }

    private func load(display: String) {
        guard let url = URL(string: nodeUrl(display)) else { return }
        webView?.load(URLRequest(url: url))
    }

    private func nodeUrl(_ name: String) -> String {
        guard let url = URL(string: "epix://\(name)"), let rewritten = xiteRewrite(url)
        else { return "\(nodeBase)/" }
        return rewritten.absoluteString
    }

    /// Show the loading splash: the white Epix mark spinning on the dark chrome
    /// background, over `host`, until the first page paints. Progress counts
    /// local startup stages; peer connections continue in the background.
    private func presentSplash(over host: UIView) {
        let overlay = UIView(frame: host.bounds)
        overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        overlay.backgroundColor = Self.chromeBg

        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        overlay.addSubview(scroll)
        let content = UIView()
        content.translatesAutoresizingMaskIntoConstraints = false
        scroll.addSubview(content)
        // Prefer centering within the viewport, but let content grow and
        // scroll in landscape or when accessibility text needs more room.
        let viewportHeight = content.heightAnchor.constraint(equalTo: scroll.frameLayoutGuide.heightAnchor)
        viewportHeight.priority = .defaultLow
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: overlay.safeAreaLayoutGuide.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: overlay.safeAreaLayoutGuide.bottomAnchor),
            scroll.leadingAnchor.constraint(equalTo: overlay.safeAreaLayoutGuide.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: overlay.safeAreaLayoutGuide.trailingAnchor),
            content.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor),
            content.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor),
            content.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor),
            content.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor),
            content.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor),
            content.heightAnchor.constraint(greaterThanOrEqualTo: scroll.frameLayoutGuide.heightAnchor),
            viewportHeight,
        ])

        let markHost = UIView()
        markHost.translatesAutoresizingMaskIntoConstraints = false
        let mark = UIImageView()
        if let path = Bundle.main.path(forResource: "epix-mark-white", ofType: "png") {
            mark.image = UIImage(contentsOfFile: path)
        }
        mark.contentMode = .scaleAspectFit
        mark.translatesAutoresizingMaskIntoConstraints = false
        markHost.addSubview(mark)
        NSLayoutConstraint.activate([
            // A rotated 96pt square needs up to 136pt of clearance.
            markHost.widthAnchor.constraint(equalToConstant: 144),
            markHost.heightAnchor.constraint(equalToConstant: 144),
            mark.centerXAnchor.constraint(equalTo: markHost.centerXAnchor),
            mark.centerYAnchor.constraint(equalTo: markHost.centerYAnchor),
            mark.widthAnchor.constraint(equalToConstant: 96),
            mark.heightAnchor.constraint(equalToConstant: 96),
        ])

        // A steady continuous spin, one turn every 1.2s, for as long as the
        // node is coming up.
        let spin = CABasicAnimation(keyPath: "transform.rotation.z")
        spin.fromValue = 0
        spin.toValue = 2 * Double.pi
        spin.duration = 1.2
        spin.repeatCount = .infinity
        mark.layer.add(spin, forKey: "spin")

        let status = UILabel()
        status.textColor = .white
        status.font = UIFontMetrics(forTextStyle: .title2).scaledFont(
            for: .systemFont(ofSize: 23, weight: .semibold))
        status.adjustsFontForContentSizeCategory = true
        status.numberOfLines = 0
        status.textAlignment = .center
        status.translatesAutoresizingMaskIntoConstraints = false

        let detail = UILabel()
        detail.textColor = UIColor(red: 0.69, green: 0.71, blue: 0.77, alpha: 1)
        detail.font = UIFontMetrics(forTextStyle: .subheadline).scaledFont(
            for: .systemFont(ofSize: 14))
        detail.adjustsFontForContentSizeCategory = true
        detail.numberOfLines = 0
        detail.textAlignment = .center
        detail.translatesAutoresizingMaskIntoConstraints = false

        let progress = UIProgressView(progressViewStyle: .default)
        progress.progressTintColor = UIColor(red: 0.55, green: 0.29, blue: 0.96, alpha: 1)
        progress.trackTintColor = UIColor(red: 0.17, green: 0.18, blue: 0.24, alpha: 1)
        progress.translatesAutoresizingMaskIntoConstraints = false
        progress.accessibilityLabel = "Startup stages"
        let stack = UIStackView(arrangedSubviews: [markHost, status, detail, progress])
        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = 14
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        let progressWidth = progress.widthAnchor.constraint(equalToConstant: 220)
        progressWidth.priority = .defaultHigh
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: content.centerYAnchor),
            stack.widthAnchor.constraint(equalTo: content.widthAnchor, constant: -48),
            stack.topAnchor.constraint(greaterThanOrEqualTo: content.topAnchor, constant: 24),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -24),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor),
            detail.widthAnchor.constraint(equalTo: stack.widthAnchor),
            progress.widthAnchor.constraint(lessThanOrEqualTo: stack.widthAnchor),
            progress.heightAnchor.constraint(equalToConstant: 3),
            progressWidth,
        ])

        host.addSubview(overlay)
        splashView = overlay
        splashHost = host
        splashStatus = status
        splashDetail = detail
        splashProgress = progress
        startupCompleted = 0
        setStartupProgress(
            title: "Starting EpixNet", detail: "Getting your local workspace ready.",
            completed: 0, total: 9)
    }

    /// Completed lifecycle stages, never an estimate of elapsed time or bytes.
    private func setStartupProgress(title: String, detail: String, completed: Int, total: Int) {
        let count = max(0, min(completed, total))
        guard count >= startupCompleted else { return }
        startupCompleted = count
        splashStatus?.text = title
        splashDetail?.text = detail
        splashProgress?.setProgress(Float(count) / Float(max(1, total)), animated: false)
        splashProgress?.accessibilityValue = "\(count) of \(total) stages completed"
    }

    private func startStartupPolling() {
        stopStartupPolling()
        guard splashView != nil, !nodePageRequested else { return }
        startupTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            self?.pollStartupProgress()
        }
    }

    private func stopStartupPolling() {
        startupTimer?.invalidate()
        startupTimer = nil
    }

    /// The FFI retains failed stages; only a live attempt may advance this UI.
    /// Neither lifecycle nor stage reads wait for the boot operation to finish.
    private func pollStartupProgress() {
        guard splashView != nil, !nodePageRequested else { return }
        let state = node.state()
        guard state == .starting || state == .serving, let stage = node.startupStage() else { return }
        let title: String
        let detail: String
        let completed: Int
        switch stage {
        case .preparingData:
            title = "Starting EpixNet"
            detail = "Getting your local workspace ready."
            completed = 2
        case .loadingSettings:
            title = "Loading your settings"
            detail = "Loading your saved preferences and identities."
            completed = 3
        case .restoringXites:
            title = "Restoring your xites"
            detail = "Checking the xites saved on this device."
            completed = 4
        case .rebuildingDatabases:
            title = "Preparing local databases"
            detail = "Preparing your saved content for browsing."
            completed = 5
        case .startingServices:
            title = "Starting network services"
            detail = "Peers connect in the background."
            completed = 6
        case .prepared:
            title = "Connecting your browser"
            detail = "Checking that the local browser connection is ready."
            completed = 7
        }
        setStartupProgress(title: title, detail: detail, completed: completed, total: 9)
    }

    /// Tell the node when the network comes back, so it retries what was
    /// parked on it (the name registry check, a homepage waiting to resolve)
    /// instead of waiting out its backoff timers.
    private func watchConnectivity() {
        let monitor = NWPathMonitor()
        var wasOnline = true
        monitor.pathUpdateHandler = { [weak self] path in
            let online = path.status == .satisfied
            if online && !wasOnline {
                DispatchQueue.global(qos: .utility).async { self?.node.networkChanged() }
            }
            wasOnline = online
        }
        monitor.start(queue: DispatchQueue.global(qos: .utility))
        pathMonitor = monitor
    }

    /// Bring the splash back and boot again (the error page's "Try again").
    private func retryBoot() {
        nodePageRequested = false
        if splashView == nil, let host = splashHost {
            presentSplash(over: host)
        }
        bootNode(target: bootTarget)
    }

    /// Fade the loading splash out and remove it. Idempotent.
    func hideSplash() {
        stopStartupPolling()
        guard let overlay = splashView else { return }
        splashView = nil
        splashStatus = nil
        splashDetail = nil
        splashProgress = nil
        UIView.animate(
            withDuration: 0.25,
            animations: { overlay.alpha = 0 },
            completion: { _ in overlay.removeFromSuperview() }
        )
    }

    /// The error page's "Try again" and "Reset settings" links; intercepted
    /// in decidePolicyFor.
    static let retryUrl = "epixshell://retry"
    static let resetUrl = "epixshell://reset-config"

    /// The error page's "Reset connection settings and try again". The settings
    /// page that would fix a bad settings file is served by the node, which is
    /// exactly what did not start, so the shell does this part: set the file
    /// aside (kept, never deleted) and boot with defaults.
    private func resetConfigAndRetry() {
        let dataDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let config = dataDir.appendingPathComponent("private/config.json")
        if FileManager.default.fileExists(atPath: config.path) {
            let stamp = Int(Date().timeIntervalSince1970)
            let aside = dataDir.appendingPathComponent("private/config.json.broken-\(stamp)")
            if (try? FileManager.default.moveItem(at: config, to: aside)) == nil {
                try? FileManager.default.removeItem(at: config)
            }
        }
        retryBoot()
    }

    /// An inline page for when the node could not start or stays unreachable -
    /// never a blank view or a bare error string. Carries the node's own
    /// message when there is one and a "Try again" that boots the node again
    /// without leaving the app.
    private func showError(_ message: String?) {
        var detail = ""
        if let message, !message.trimmingCharacters(in: .whitespaces).isEmpty {
            let escaped = message
                .replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
            detail = "<p style=\"font-family:monospace;font-size:13px;color:#94a3b8;text-align:left;"
                + "overflow-wrap:anywhere;background:#1e293b;padding:12px;border-radius:8px\">"
                + escaped + "</p>"
        }
        let html = """
            <html><head><meta name="viewport" content="width=device-width, initial-scale=1"></head>
            <body style="background:#0b0e14;color:#cbd5e1;font-family:-apple-system,sans-serif;margin:0;
                         display:flex;align-items:center;justify-content:center;min-height:100vh">
            <div style="text-align:center;padding:24px;max-width:26em">
              <h2 style="color:#e2e8f0">EpixNet could not start</h2>
              <p>The built-in node did not start. This is usually temporary.</p>
              \(detail)
              <p><a href="\(Self.retryUrl)" style="display:inline-block;padding:12px 24px;background:#8a4bdb;
                 color:#fff;border-radius:10px;text-decoration:none;font-weight:600">Try again</a></p>
              <p style="font-size:14px"><a href="\(Self.resetUrl)" style="color:#a78bfa;text-decoration:none;
                 display:inline-block;padding:10px 0">Reset connection settings and try again</a><br>
                 <span style="font-size:13px;color:#64748b">Starts with default settings. Your current
                 settings file is kept next to it, not deleted. You can change settings again from
                 the dashboard menu once EpixNet is running.</span></p>
              <p style="font-size:13px;color:#64748b">If this keeps happening, close the app fully and
                 reopen it, or report a bug at github.com/EpixZone/EpixNet.</p>
            </div></body></html>
            """
        webView?.loadHTMLString(html, baseURL: nil)
    }

    /// Keep the encoded path, query and fragment from external deep links.
    private func targetFrom(_ url: URL) -> String? {
        guard url.scheme?.lowercased() == "epix", let rewritten = xiteRewrite(url)
        else { return nil }
        return String(rewritten.absoluteString.dropFirst("https://".count))
    }
}

/// Drops the loading splash once the first page settles - whether it painted
/// (didFinish) or errored out (the node's own error page still shows). The
/// splash is idempotent, so extra navigations are harmless. Also intercepts
/// navigations only EpixNet can resolve and reroutes them to the local node.
extension AppDelegate: WKNavigationDelegate {
    /// Normalize links to the xite's distinct HTTPS origin. The local proxy
    /// serves these hosts; arbitrary websites retain ordinary system trust.
    func xiteRewrite(_ url: URL) -> URL? {
        let scheme = url.scheme?.lowercased() ?? ""
        var host: String?
        if scheme == "epix" {
            host = url.host ?? url.absoluteString
                .replacingOccurrences(of: "epix://", with: "")
                .components(separatedBy: "/").first
        } else if scheme == "http" || scheme == "https" {
            if let h = url.host?.lowercased(),
                h.hasSuffix(".epix")
                    || h.range(of: "^epix1[a-z0-9]{20,}$", options: .regularExpression) != nil
            {
                host = h
            }
        }
        guard var host = host?.lowercased(), !host.isEmpty,
            url.user == nil, url.password == nil, url.port == nil,
            host.range(of: "^[a-z0-9]+[a-z0-9.-]*$", options: .regularExpression) != nil
        else { return nil }
        if !host.hasSuffix(".epix") { host += ".epix" }
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        var path = comps?.percentEncodedPath ?? "/"
        if path.isEmpty { path = "/" }
        let query = (comps?.percentEncodedQuery).map { "?\($0)" } ?? ""
        let fragment = (comps?.percentEncodedFragment).map { "#\($0)" } ?? ""
        return URL(string: "https://\(host)\(path)\(query)\(fragment)")
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if webView === walletWebView, let url = navigationAction.request.url {
            let base = URLComponents(string: nodeBase)
            let page = URLComponents(url: url, resolvingAgainstBaseURL: false)
            let allowed = page?.scheme == base?.scheme && page?.host == base?.host
                && page?.port == base?.port
                && ["/EpixWallet/mobile.html", "/EpixWallet/mobile-register.html"].contains(page?.path ?? "")
            if !allowed {
                decisionHandler(.cancel)
                if ["https", "http", "epix"].contains(url.scheme ?? "") {
                    makeTab().webView.load(URLRequest(url: xiteRewrite(url) ?? url))
                }
                return
            }
            if let old = webView.url, walletDocumentURL(old) != walletDocumentURL(url) {
                cancelDappRequest("Wallet page changed; finish setup and connect again")
            }
            decisionHandler(.allow)
            return
        }
        if webView === currentTab?.webView,
            navigationAction.targetFrame?.isMainFrame == true,
            let old = webView.url, let next = navigationAction.request.url,
            walletDocumentURL(old) != walletDocumentURL(next) {
            cancelDappRequest("Request cancelled: browser page changed")
        }
        // The error page's "Try again": boot the node again in-process.
        if navigationAction.request.url?.absoluteString == Self.retryUrl {
            decisionHandler(.cancel)
            retryBoot()
            return
        }
        if navigationAction.request.url?.absoluteString == Self.resetUrl {
            decisionHandler(.cancel)
            resetConfigAndRetry()
            return
        }
        if let url = navigationAction.request.url, let rewritten = xiteRewrite(url), rewritten != url {
            decisionHandler(.cancel)
            // Load top-level even when the click came from the wrapper's
            // content iframe: another xite is a page change.
            webView.load(URLRequest(url: rewritten))
            return
        }
        decisionHandler(.allow)
    }

    func webView(
        _ webView: WKWebView,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            space.host.lowercased().hasSuffix(".epix")
        else { completionHandler(.performDefaultHandling, nil); return }
        guard tabs.contains(where: { $0.webView === webView }),
            let der = browserProxy?.caDer,
            let ca = SecCertificateCreateWithData(nil, Data(der) as CFData),
            let trust = space.serverTrust
        else {
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        // Evaluate a separate trust object. Mutating WebKit's challenge trust
        // changes the credential it passes back to the networking process.
        var localTrust: SecTrust?
        guard let chain = SecTrustCopyCertificateChain(trust),
            SecTrustCreateWithCertificates(chain, SecPolicyCreateSSL(true, space.host as CFString), &localTrust) == errSecSuccess,
            let localTrust
        else { completionHandler(.cancelAuthenticationChallenge, nil); return }
        SecTrustSetAnchorCertificates(localTrust, [ca] as CFArray)
        SecTrustSetAnchorCertificatesOnly(localTrust, true)
        // This is a private CA; do not send its certificate/hosts to network
        // revocation responders or fetch any other certificates.
        SecTrustSetNetworkFetchAllowed(localTrust, false)
        var trustError: CFError?
        if SecTrustEvaluateWithError(localTrust, &trustError) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            #if DEBUG
            NSLog("Local xite TLS validation failed: %@", String(describing: trustError))
            #endif
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    /// The splash comes down only once a page we asked for has settled: the
    /// node's page, or the shell's own error page. Anything earlier (the
    /// initial blank view) must not drop it onto an empty screen.
    private func pageSettled() {
        if nodePageRequested { hideSplash() }
        syncToolbar()
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        pageSettled()
    }

    func webView(
        _ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error
    ) {
        pageSettled()
    }

    func webView(
        _ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!,
        withError error: Error
    ) {
        if (error as NSError).code == NSURLErrorCancelled { return }
        // A request to the node that never connected renders as nothing in
        // WKWebView. Show the shell's page with a retry instead of a blank
        // view (Android has the same fallback after its port wait).
        let failed = (error as NSError).userInfo[NSURLErrorFailingURLStringErrorKey] as? String ?? ""
        if failed.hasPrefix(nodeBase) {
            nodePageRequested = true
            showError(node.lastError() ?? "The node is not answering on \(nodeBase).")
            return
        }
        if webView !== walletWebView {
            func escape(_ text: String) -> String {
                text.replacingOccurrences(of: "&", with: "&amp;")
                    .replacingOccurrences(of: "<", with: "&lt;")
                    .replacingOccurrences(of: ">", with: "&gt;")
                    .replacingOccurrences(of: "\"", with: "&quot;")
            }
            let target = URL(string: failed)
            let retry = ["https", "http"].contains(target?.scheme ?? "")
                ? "<p><a href=\"\(escape(failed))\">Try again</a></p>" : ""
            let html = """
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <body style="background:#0b0e14;color:#cbd5e1;font:17px -apple-system;padding:36px">
                <h2>Page could not load</h2><p>\(escape(error.localizedDescription))</p>
                \(retry)<p>You can also enter another address above.</p></body>
                """
            webView.loadHTMLString(html, baseURL: nil)
            nodePageRequested = true
        }
        pageSettled()
    }
}

/// The chrome pan must observe alongside the web view's own scrolling, not
/// steal from it.
extension AppDelegate: UIGestureRecognizerDelegate {
    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer
    ) -> Bool {
        true
    }
}

/// Browser-tab popups: target=_blank / window.open become new tabs, and a
/// script closing its own window closes that tab. (The wallet sheet has its
/// own WalletUIDelegate; this delegate serves only the browser tabs.)
extension AppDelegate: WKUIDelegate {
    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        makeTab(configuration: configuration).webView
    }

    func webViewDidClose(_ webView: WKWebView) {
        if let i = tabs.firstIndex(where: { $0.webView === webView }) {
            closeTab(i)
        }
    }
}

/// UI delegate for the wallet sheet: answers the camera capture ask from the
/// Keystone QR scanner. Grants camera only, and only to our own wallet pages
/// on the node's loopback origin; everything else is denied. The OS-level
/// camera prompt (NSCameraUsageDescription) still shows once per install.
final class WalletUIDelegate: NSObject, WKUIDelegate {
    var allowsCamera: ((WKWebView, WKFrameInfo) -> Bool)?
    @available(iOS 15.0, *)
    func webView(
        _ webView: WKWebView,
        requestMediaCapturePermissionFor origin: WKSecurityOrigin,
        initiatedByFrame frame: WKFrameInfo,
        type: WKMediaCaptureType,
        decisionHandler: @escaping (WKPermissionDecision) -> Void
    ) {
        decisionHandler(type == .camera && allowsCamera?(webView, frame) == true ? .prompt : .deny)
    }
}

extension AppDelegate: WKScriptMessageHandlerWithReply, UIAdaptivePresentationControllerDelegate {
    /// WebKit's security origin identifies the caller. Paths and values in
    /// JavaScript messages never establish wallet identity. Restrict iframes
    /// to the visible tab's origin so embedded third parties cannot ask.
    // A xite page runs at `<label>.content.epix` inside the wrapper at
    // `<label>.epix` (docs/wrapper-sandbox.md), so a request may come from the
    // tab's own host or from that tab's content host. The reported origin is the
    // requesting document's own origin, as the desktop and Android wallets see it.
    func dappOrigin(_ message: WKScriptMessage) -> String? {
        guard let web = message.webView, web === currentTab?.webView,
            let top = web.url, let frameURL = message.frameInfo.request.url,
            top.scheme == "https", frameURL.scheme == "https",
            let topHost = top.host?.lowercased(),
            let host = frameURL.host?.lowercased(),
            host == topHost || host == dappContentHost(topHost),
            !["localhost", "127.0.0.1", "::1"].contains(host),
            (frameURL.port ?? 443) == (top.port ?? 443),
            message.frameInfo.securityOrigin.protocol == "https",
            message.frameInfo.securityOrigin.host.lowercased() == host,
            (message.frameInfo.securityOrigin.port == 0 ? 443 : message.frameInfo.securityOrigin.port) == (frameURL.port ?? 443)
        else { return nil }
        return "https://\(host)" + (frameURL.port.map { $0 == 443 ? "" : ":\($0)" } ?? "")
    }

    /// `talk.epix` -> `talk.content.epix`, or nil for a host that is not a
    /// single-label `.epix` xite host (the node's `content_host_for`).
    func dappContentHost(_ xiteHost: String) -> String? {
        guard xiteHost.hasSuffix(".epix") else { return nil }
        let label = String(xiteHost.dropLast(".epix".count))
        guard !label.isEmpty, !label.contains(".") else { return nil }
        return "\(label).content.epix"
    }

    func cancelDappRequest(_ reason: String) {
        let requests = dappRequests
        dappRequests = [:]
        if !requests.isEmpty {
            walletWebView?.evaluateJavaScript("window.dispatchEvent(new Event('epix-wallet-closed'))")
        }
        for reply in requests.values { reply(nil, reason) }
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage,
        replyHandler: @escaping (Any?, String?) -> Void
    ) {
        guard message.name == "epixDapp", node.state() == .serving,
            let origin = dappOrigin(message),
            var payload = message.body as? [String: Any],
            payload["port"] as? String == "background",
            var body = payload["msg"] as? [String: Any],
            let bytes = try? JSONSerialization.data(withJSONObject: payload), bytes.count <= 262144
        else { replyHandler(nil, "Wallet request from this document is not allowed"); return }
        guard dappRequests.count < Self.maxDappRequests else {
            replyHandler(nil, "Too many wallet requests are pending"); return
        }
        guard let url = URL(string: "\(nodeBase)/EpixWallet/mobile.html") else {
            replyHandler(nil, "Wallet is unavailable"); return
        }
        // Ignore page-supplied origin, extension identity and router metadata.
        body["origin"] = origin
        body["routerMeta"] = [:]
        payload["msg"] = body
        let wallet = walletWebView ?? makeWalletWebView(url: url)
        let id = UUID()
        dappRequests[id] = replyHandler
        let script = """
            for (let i = 0; i < 100 && !window.__epixMobileBackgroundReady; i++) {
                await new Promise(resolve => setTimeout(resolve, 100));
            }
            if (!window.__epixMobileBackgroundReady || !window.__epixDappReceive) {
                throw new Error('Open Epix Wallet and finish setup before connecting');
            }
            return await window.__epixDappReceive(payload, {url: origin + '/'});
            """
        wallet.callAsyncJavaScript(script, arguments: ["payload": payload, "origin": origin],
                                  in: nil, in: .page) { [weak self] result in
            guard let self, self.dappRequests.removeValue(forKey: id) != nil else { return }
            guard self.dappOrigin(message) == origin else {
                replyHandler(nil, "The requesting tab changed"); return
            }
            switch result {
            case .success(let response): replyHandler(response, nil)
            case .failure: replyHandler(nil, "Wallet request failed. Open Epix Wallet, finish setup or unlock, then try again.")
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 180) { [weak self] in
            guard let self, let reply = self.dappRequests.removeValue(forKey: id) else { return }
            reply(nil, "Wallet request expired")
        }
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        if presentationController.presentedViewController === walletVC { dismissWallet() }
    }
}

