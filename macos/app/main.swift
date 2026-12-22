import AppKit
import SwiftUI

private let isRussianUI: Bool = {
    Locale.preferredLanguages.first?.hasPrefix("ru") == true
}()

private func L(_ en: String, _ ru: String) -> String {
    isRussianUI ? ru : en
}

struct KSStatus: Decodable {
    let state: String
    let active: Bool
    let pf_enabled: Bool
    let anchor_wired: Bool
    let anchor_rules: Bool
    let boot_enabled: Bool?
    let dns_bridge_enabled: Bool?
    let tun: String
    let vpn_ips: Int
    let cached_vpn_ips: Int
    let direct_ips: Int
    let needs_root: Bool
}

enum KSStateKind {
    case on
    case off
    case partial
    case needsSetup
    case loading
}

struct DirectDomainEntry: Identifiable, Equatable {
    var id: String { domain }
    let domain: String
    var enabled: Bool
    var note: String? = nil

    /// Extracts parent domain if note follows `"from <domain>"`.
    var parentDomain: String? {
        guard let n = note?.trimmingCharacters(in: .whitespacesAndNewlines),
              n.lowercased().hasPrefix("from ") else { return nil }
        let p = String(n.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return p.isEmpty ? nil : p
    }
}

struct DirectSuggestion: Identifiable, Equatable, Codable {
    var id: String { rootDomain }
    let rootDomain: String
    let sampleHost: String
    let count: Int
    let relatedDomain: String?
    let browserName: String?
    let lastTime: String?
    let lastSeen: TimeInterval
}

struct ShareableConfigItem: Identifiable, Equatable {
    var id: String { url.path }
    let title: String
    let filename: String
    let icon: String
    let url: URL
}

struct CommandResult {
    let exitCode: Int32
    let stdout: String
    let stderr: String
}

final class KillSwitchStore: ObservableObject {
    static let privilegedHelperPath = "/usr/local/libexec/vpn-ks"
    static let privilegedDnsPath = "/usr/local/libexec/vpn-ks-dns"
    static let dnsDaemonPlistPath = "/Library/LaunchDaemons/com.killswitch.vpn.dns.plist"
    static let menubarPrefKey = "showMenubarIcon"

    @Published var stateKind: KSStateKind = .loading
    @Published var status: KSStatus?
    @Published var bootEnabled: Bool = false
    @Published var dnsBridgeEnabled: Bool = false
    @Published var helperNeedsUpdate: Bool = false
    @Published var directDomains: [DirectDomainEntry] = []
    @Published var suggestions: [DirectSuggestion] = []
    @Published var directNotice: String?
    @Published var isBusy: Bool = false
    @Published var busyLabel: String = ""
    @Published var lastUpdated: String = "—"
    @Published var errorMessage: String?
    @Published var copiedSetupCmd: Bool = false
    @Published var showMenubarIcon: Bool {
        didSet {
            UserDefaults.standard.set(showMenubarIcon, forKey: Self.menubarPrefKey)
            onStateChange?()
        }
    }

    var onStateChange: (() -> Void)?
    private var anchorWatchSource: DispatchSourceFileSystemObject?
    private var anchorWatchFD: Int32 = -1
    private var debounceWork: DispatchWorkItem?
    private var wsSession: URLSession?
    private var wsTask: URLSessionWebSocketTask?
    private var wsReconnectWork: DispatchWorkItem?
    private var wsDirectSyncWork: DispatchWorkItem?
    private var wsRetryDelay: TimeInterval = 3.0
    private var learnedDirectHosts: Set<String> = []
    private var liveSuggestionSource: [String: String] = [:]
    private var isDirectSyncRunning: Bool = false

    init() {
        if UserDefaults.standard.object(forKey: Self.menubarPrefKey) == nil {
            UserDefaults.standard.set(true, forKey: Self.menubarPrefKey)
        }
        self.showMenubarIcon = UserDefaults.standard.bool(forKey: Self.menubarPrefKey)
    }

    var bundledInstallerPath: String {
        if let res = Bundle.main.resourcePath {
            let p = "\(res)/install_privileged.sh"
            if FileManager.default.isExecutableFile(atPath: p) {
                return p
            }
        }
        return "/Applications/VPN Kill Switch.app/Contents/Resources/install_privileged.sh"
    }

    var bundledCliPath: String {
        if let res = Bundle.main.resourcePath {
            let p = "\(res)/vpn-ks"
            if FileManager.default.fileExists(atPath: p) {
                return p
            }
        }
        return "/Applications/VPN Kill Switch.app/Contents/Resources/vpn-ks"
    }

    var bundledDnsPath: String {
        if let res = Bundle.main.resourcePath {
            let p = "\(res)/vpn-ks-dns"
            if FileManager.default.fileExists(atPath: p) {
                return p
            }
        }
        return "/Applications/VPN Kill Switch.app/Contents/Resources/vpn-ks-dns"
    }

    var terminalSetupCommand: String {
        "sudo '\(bundledInstallerPath)' '\(NSUserName())' '\(bundledCliPath)' '\(bundledDnsPath)'"
    }

    func startObserving() {
        refresh()
        startAnchorDirWatcher()
    }

    func stopObserving() {
        debounceWork?.cancel()
        anchorWatchSource?.cancel()
        anchorWatchSource = nil
        stopMihomoWatcher()
    }

    func checkHelperUpToDate() {
        let helper = Self.privilegedHelperPath
        let bundled = bundledCliPath
        guard FileManager.default.isExecutableFile(atPath: helper),
              FileManager.default.fileExists(atPath: bundled) else {
            helperNeedsUpdate = false
            return
        }
        let cliOutdated = !FileManager.default.contentsEqual(atPath: bundled, andPath: helper)
        let dnsOutdated = FileManager.default.fileExists(atPath: bundledDnsPath) && (
            !FileManager.default.isExecutableFile(atPath: Self.privilegedDnsPath)
            || !FileManager.default.contentsEqual(atPath: bundledDnsPath, andPath: Self.privilegedDnsPath)
        )
        helperNeedsUpdate = cliOutdated || dnsOutdated
    }

    private var learnedDirectFileURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/vpn-ks/learned_direct_subdomains.txt")
    }

    private func loadLearnedDirectHosts() {
        guard let txt = try? String(contentsOf: learnedDirectFileURL, encoding: .utf8) else {
            learnedDirectHosts = []
            return
        }
        learnedDirectHosts = Set(
            txt.components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        )
    }

    private func discoverMihomoController() -> (hostPort: String, secret: String)? {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let clashMiCfg = home.appendingPathComponent("Library/Group Containers/group.com.nebula.clashmi/service_core_setting.json")
        if let data = try? Data(contentsOf: clashMiCfg),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ctrl = obj["external-controller"] as? String, !ctrl.isEmpty {
            let sec = (obj["secret"] as? String) ?? ""
            return (ctrl, sec)
        }
        // Fallback: Clash Verge Rev runtime config
        let vergeCfg = home.appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
        if let txt = try? String(contentsOf: vergeCfg, encoding: .utf8) {
            var ctrl = ""
            var sec = ""
            for line in txt.components(separatedBy: .newlines) {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("external-controller:") {
                    ctrl = String(t.dropFirst("external-controller:".count))
                        .trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
                } else if t.hasPrefix("secret:") {
                    sec = String(t.dropFirst("secret:".count))
                        .trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
                }
            }
            if !ctrl.isEmpty {
                return (ctrl, sec)
            }
        }
        return nil
    }

    /// Hot-reloads the local `my-direct` rule-provider in Mihomo (zero TUN drop, zero connection resets).
    private func hotReloadMihomoDirectProvider() -> Bool {
        guard let ctrl = discoverMihomoController(),
              let url = URL(string: "http://\(ctrl.hostPort)/providers/rules/my-direct") else {
            return false
        }
        var req = URLRequest(url: url, timeoutInterval: 2.0)
        req.httpMethod = "PUT"
        if !ctrl.secret.isEmpty {
            req.setValue("Bearer \(ctrl.secret)", forHTTPHeaderField: "Authorization")
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        URLSession(configuration: cfg).dataTask(with: req) { _, resp, err in
            if err == nil, let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                ok = true
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 2.5)

        // Flush Mihomo DNS cache so newly added/removed Direct Domains immediately re-evaluate nameserver-policy
        // (does NOT drop active TCP/UDP connections or fake-ip mappings)
        if ok, let flushURL = URL(string: "http://\(ctrl.hostPort)/cache/dns/flush") {
            var freq = URLRequest(url: flushURL, timeoutInterval: 1.5)
            freq.httpMethod = "POST"
            if !ctrl.secret.isEmpty {
                freq.setValue("Bearer \(ctrl.secret)", forHTTPHeaderField: "Authorization")
            }
            let fsem = DispatchSemaphore(value: 0)
            URLSession(configuration: cfg).dataTask(with: freq) { _, _, _ in fsem.signal() }.resume()
            _ = fsem.wait(timeout: .now() + 1.5)
        }
        return ok
    }

    private func syncMihomoWatcherLifecycle() {
        let shouldWatch = (stateKind == .on) && (activeDirectDomainsCount > 0) && !helperNeedsUpdate
        if shouldWatch {
            if wsTask == nil {
                startMihomoWatcher()
            }
        } else {
            stopMihomoWatcher()
        }
    }

    private func startMihomoWatcher() {
        stopMihomoWatcher()
        loadLearnedDirectHosts()
        guard let ctrl = discoverMihomoController() else {
            scheduleWatcherReconnect()
            return
        }
        var comps = URLComponents()
        comps.scheme = "ws"
        let parts = ctrl.hostPort.split(separator: ":")
        comps.host = parts.first.map(String.init) ?? "127.0.0.1"
        comps.port = parts.count > 1 ? Int(parts[1]) : 9090
        comps.path = "/logs"
        var q: [URLQueryItem] = [URLQueryItem(name: "level", value: "warning")]
        if !ctrl.secret.isEmpty {
            q.append(URLQueryItem(name: "token", value: ctrl.secret))
        }
        comps.queryItems = q
        guard let url = comps.url else { return }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        let session = URLSession(configuration: cfg)
        let task = session.webSocketTask(with: url)
        self.wsSession = session
        self.wsTask = task
        task.resume()
        wsRetryDelay = 3.0
        receiveNextWSMessage(task)
    }

    private func stopMihomoWatcher() {
        wsReconnectWork?.cancel()
        wsReconnectWork = nil
        wsDirectSyncWork?.cancel()
        wsDirectSyncWork = nil
        wsTask?.cancel(with: .normalClosure, reason: nil)
        wsTask = nil
        wsSession?.invalidateAndCancel()
        wsSession = nil
    }

    private func scheduleWatcherReconnect() {
        guard (stateKind == .on) && (activeDirectDomainsCount > 0) && !helperNeedsUpdate else { return }
        wsReconnectWork?.cancel()
        let delay = wsRetryDelay
        wsRetryDelay = min(wsRetryDelay * 2.0, 30.0)
        let item = DispatchWorkItem { [weak self] in
            self?.startMihomoWatcher()
        }
        wsReconnectWork = item
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func receiveNextWSMessage(_ task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self, self.wsTask === task else { return }
                switch result {
                case .success(let msg):
                    let text: String
                    switch msg {
                    case .string(let s): text = s
                    case .data(let d): text = String(data: d, encoding: .utf8) ?? ""
                    @unknown default: text = ""
                    }
                    self.handleMihomoLogPayload(text)
                    self.receiveNextWSMessage(task)
                case .failure:
                    self.wsTask = nil
                    self.wsSession?.invalidateAndCancel()
                    self.wsSession = nil
                    self.scheduleWatcherReconnect()
                }
            }
        }
    }

    private static let browserKeywords = [
        "chrome", "safari", "webkit", "firefox", "arc", "brave",
        "edge", "vivaldi", "opera", "yandex", "orion", "zen",
    ]

    /// Global shared CDNs & big tech domains that must NEVER be suggested for DIRECT bypass (privacy guard).
    static let neverSuggestRoots: Set<String> = [
        "cloudflare.com", "cloudflare.net", "googleapis.com", "gstatic.com", "google.com",
        "googletagmanager.com", "google-analytics.com", "doubleclick.net", "googlesyndication.com",
        "cloudfront.net", "amazonaws.com", "akamaized.net", "akamaihd.net", "akamai.net",
        "fastly.net", "jsdelivr.net", "unpkg.com", "cdnjs.com",
        "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
        "microsoft.com", "live.com", "office.com", "azureedge.net",
        "github.com", "githubusercontent.com", "tailscale.com",
        "facebook.com", "fbcdn.net", "sentry.io", "datadoghq.com",
        "tns-counter.ru", "yadro.ru", "adfox.ru", "adriver.ru",
        "amplitude.com", "mixpanel.com", "hotjar.com",
    ]

    private static let dismissedPrefKey = "dismissedDirectSuggestions"
    private static let cachedSuggestionsPrefKey = "cachedDirectSuggestions"
    private static let clearedAtPrefKey = "suggestionsClearedAt"
    private static let suggestionTTLSeconds: TimeInterval = 86_400 // 24 hours

    private var dismissedSuggestions: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: Self.dismissedPrefKey) ?? []) }
        set { UserDefaults.standard.set(Array(newValue).sorted(), forKey: Self.dismissedPrefKey) }
    }

    private func loadCachedSuggestions() -> [DirectSuggestion] {
        guard let data = UserDefaults.standard.data(forKey: Self.cachedSuggestionsPrefKey),
              let items = try? JSONDecoder().decode([DirectSuggestion].self, from: data) else {
            return []
        }
        return items
    }

    private func saveCachedSuggestions(_ items: [DirectSuggestion]) {
        if let data = try? JSONEncoder().encode(Array(items.prefix(16))) {
            UserDefaults.standard.set(data, forKey: Self.cachedSuggestionsPrefKey)
        }
    }

    func dismissSuggestion(_ root: String) {
        var cur = dismissedSuggestions
        cur.insert(root)
        dismissedSuggestions = cur
        suggestions.removeAll { $0.rootDomain == root }
        let remaining = loadCachedSuggestions().filter { $0.rootDomain != root }
        saveCachedSuggestions(remaining)
    }

    /// Clears the current suggestions list & 24h cache using a timestamp watermark so old log spam stays hidden
    /// while any new timeouts from a freshly opened site immediately appear.
    func clearAllSuggestions() {
        UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: Self.clearedAtPrefKey)
        saveCachedSuggestions([])
        liveSuggestionSource.removeAll()
        suggestions = []
    }

    static func friendlyBrowserName(from procChunk: String) -> String? {
        let lower = procChunk.lowercased()
        let map: [(String, String)] = [
            ("chrome", "Chrome"),
            ("safari", "Safari"),
            ("webkit", "Safari"),
            ("firefox", "Firefox"),
            ("arc", "Arc"),
            ("brave", "Brave"),
            ("edge", "Edge"),
            ("vivaldi", "Vivaldi"),
            ("opera", "Opera"),
            ("yandex", "Yandex"),
            ("orion", "Orion"),
            ("zen", "Zen"),
        ]
        for (k, label) in map {
            if lower.contains(k) { return label }
        }
        return nil
    }

    private static let logDateFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return df
    }()

    static func parseLogTimestamp(_ line: String) -> (seconds: Int, hhmm: String, epoch: TimeInterval?)? {
        // Format: "+0300 2026-12-18 16:43:37 warning ..."
        var epoch: TimeInterval? = nil
        if let dm = line.range(of: #"\b\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\b"#, options: .regularExpression) {
            epoch = logDateFormatter.date(from: String(line[dm]))?.timeIntervalSince1970
        }
        guard let m = line.range(of: #"\b(\d{2}):(\d{2}):(\d{2})\b"#, options: .regularExpression) else {
            return nil
        }
        let t = String(line[m])
        let parts = t.split(separator: ":").compactMap { Int($0) }
        guard parts.count == 3 else { return nil }
        return (parts[0] * 3600 + parts[1] * 60 + parts[2], String(format: "%02d:%02d", parts[0], parts[1]), epoch)
    }

    static func extractDialIP(from line: String) -> String? {
        guard let r = line.range(of: #"dial (?:tcp|udp)\s+(\d{1,3}(?:\.\d{1,3}){3}):\d+"#, options: .regularExpression) else {
            return nil
        }
        let sub = String(line[r])
        guard let ipRange = sub.range(of: #"\d{1,3}(?:\.\d{1,3}){3}"#, options: .regularExpression) else {
            return nil
        }
        return String(sub[ipRange])
    }

    static func ipv4Prefix24(_ ip: String) -> String? {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return nil }
        return "\(parts[0]).\(parts[1]).\(parts[2])"
    }

    private struct ParsedTimeoutEvent {
        let host: String
        let root: String
        let ip: String?
        let browser: String
        let seconds: Int?
        let hhmm: String?
        let epoch: TimeInterval?
    }

    func scanVpnTimeoutSuggestions() {
        let now = Date().timeIntervalSince1970
        let existing = Set(directDomains.map { $0.domain })
        let activeRoots = Set(directDomains.filter { $0.enabled }.map { $0.domain })
        let attributionRoots = activeRoots.isEmpty ? existing : activeRoots
        let dismissed = dismissedSuggestions

        // Start from persisted 24h suggestion cache so noisy background logs or log rotation don't erase recent items
        let clearedAt = UserDefaults.standard.double(forKey: Self.clearedAtPrefKey)
        var merged: [String: DirectSuggestion] = [:]
        for item in loadCachedSuggestions() {
            if item.lastSeen <= clearedAt { continue }
            if now - item.lastSeen > Self.suggestionTTLSeconds { continue }
            if Self.neverSuggestRoots.contains(item.rootDomain) { continue }
            if existing.contains(item.rootDomain) || existing.contains(item.sampleHost) { continue }
            if dismissed.contains(item.rootDomain) { continue }
            merged[item.rootDomain] = item
        }

        let home = FileManager.default.homeDirectoryForCurrentUser
        let logURL = home.appendingPathComponent("Library/Group Containers/group.com.nebula.clashmi/service_core.log")
        var text = ""
        if let fh = try? FileHandle(forReadingFrom: logURL) {
            defer { try? fh.close() }
            let fileSize = (try? fh.seekToEnd()) ?? 0
            // Scan up to 2 MB tail so background daemon log spam doesn't push out recent browser timeouts
            let maxTail: UInt64 = 2_097_152
            let startOffset = fileSize > maxTail ? fileSize - maxTail : 0
            try? fh.seek(toOffset: startOffset)
            let data = (try? fh.readToEnd()) ?? Data()
            text = String(data: data, encoding: .utf8) ?? ""
        }

        let lines = text.components(separatedBy: .newlines)

        // Build local IP /24 -> direct root map from learned_direct_subdomains.txt + log DIRECT events
        var exactIPToRoot: [String: String] = [:]
        var prefix24ToRoots: [String: Set<String>] = [:]
        var directEvents: [(seconds: Int, root: String, browser: String?)] = []

        if let learnedTxt = try? String(contentsOf: learnedDirectFileURL, encoding: .utf8) {
            for rawLine in learnedTxt.components(separatedBy: .newlines) {
                let parts = rawLine.trimmingCharacters(in: .whitespaces).split(separator: " ").map(String.init)
                guard parts.count >= 2 else { continue }
                let host = parts[0].lowercased()
                let ip = parts[1]
                if let owner = attributionRoots.first(where: { host == $0 || host.hasSuffix("." + $0) }) {
                    exactIPToRoot[ip] = owner
                    if let p24 = Self.ipv4Prefix24(ip) { prefix24ToRoots[p24, default: []].insert(owner) }
                }
            }
        }

        var timeoutEvents: [ParsedTimeoutEvent] = []
        for line in lines {
            let ts = Self.parseLogTimestamp(line)
            if line.contains("dial DIRECT") || line.contains("using DIRECT") {
                if let arrow = line.range(of: "-->") {
                    let tok = line[arrow.upperBound...].trimmingCharacters(in: .whitespaces).split(separator: " ").first.map(String.init) ?? ""
                    let h = tok.split(separator: ":").first.map(String.init)?.lowercased() ?? ""
                    if let owner = attributionRoots.first(where: { h == $0 || h.hasSuffix("." + $0) }) {
                        if let ip = Self.extractDialIP(from: line) {
                            exactIPToRoot[ip] = owner
                            if let p24 = Self.ipv4Prefix24(ip) { prefix24ToRoots[p24, default: []].insert(owner) }
                        }
                        if let sec = ts?.seconds {
                            let b = Self.friendlyBrowserName(from: String(line[..<arrow.lowerBound]))
                            directEvents.append((sec, owner, b))
                        }
                    }
                }
                continue
            }

            guard let (parsedHost, browser) = Self.extractTimedOutBrowserHostAndApp(from: line) else { continue }
            let root = Self.rootDomainIfSubdomain(parsedHost) ?? parsedHost
            if Self.neverSuggestRoots.contains(root) { continue }
            if existing.contains(root) || existing.contains(parsedHost) { continue }
            if dismissed.contains(root) { continue }
            timeoutEvents.append(ParsedTimeoutEvent(
                host: parsedHost,
                root: root,
                ip: Self.extractDialIP(from: line),
                browser: browser,
                seconds: ts?.seconds,
                hhmm: ts?.hhmm,
                epoch: ts?.epoch
            ))
        }

        var counts: [String: Int] = [:]
        var samples: [String: String] = [:]
        var related: [String: String] = [:]
        var browsers: [String: String] = [:]
        var lastTimes: [String: String] = [:]
        var lastEpochs: [String: TimeInterval] = [:]

        for ev in timeoutEvents {
            let evEpoch = ev.epoch ?? now
            if evEpoch <= clearedAt { continue }
            if now - evEpoch > Self.suggestionTTLSeconds { continue }
            counts[ev.root, default: 0] += 1
            if samples[ev.root] == nil || ev.host != ev.root {
                samples[ev.root] = ev.host
            }
            browsers[ev.root] = ev.browser
            if let hhmm = ev.hhmm { lastTimes[ev.root] = hhmm }
            lastEpochs[ev.root] = max(lastEpochs[ev.root] ?? 0, evEpoch)

            // Signal 1: Exact IP or /24 subnet match with a known Direct Domain (highest confidence)
            if let ip = ev.ip {
                if let match = exactIPToRoot[ip] {
                    related[ev.root] = match
                } else if related[ev.root] == nil, let p24 = Self.ipv4Prefix24(ip), let candidates = prefix24ToRoots[p24], !candidates.isEmpty {
                    if candidates.count == 1 {
                        related[ev.root] = candidates.first
                    } else if let sec = ev.seconds {
                        // Multiple Direct Domains share this /24 (e.g. example.com + example-online.com): pick closest in time
                        let best = directEvents
                            .filter { candidates.contains($0.root) && ($0.browser == nil || $0.browser == ev.browser) }
                            .min(by: { abs($0.seconds - sec) < abs($1.seconds - sec) })
                        related[ev.root] = best?.root ?? candidates.sorted().first
                    } else {
                        related[ev.root] = candidates.sorted().first
                    }
                }
            }
            // Signal 2: Live Mihomo /connections snapshot captured when timeout occurred
            if related[ev.root] == nil, let live = liveSuggestionSource[ev.root], attributionRoots.contains(live) {
                related[ev.root] = live
            }
            // Signal 3: Tight same-browser timestamp proximity (±2s) with a DIRECT warning event
            // (Only fires when two brand-new domains fail together on first open; never triggers on working background tabs)
            if related[ev.root] == nil, let sec = ev.seconds {
                var bestDist = 3
                var bestRoot: String? = nil
                for de in directEvents {
                    if let db = de.browser, db != ev.browser { continue }
                    let dist = abs(de.seconds - sec)
                    if dist < bestDist {
                        bestDist = dist
                        bestRoot = de.root
                    }
                }
                if let br = bestRoot {
                    related[ev.root] = br
                }
            }
            // Signal 4: Shared brand token (e.g. "cdn-example.com" contains "example" from "example.com")
            if related[ev.root] == nil {
                let sugTokens = Set(ev.root.components(separatedBy: CharacterSet(charactersIn: ".-")))
                for owner in attributionRoots.sorted() {
                    let brand = owner.split(separator: ".").first.map(String.init) ?? ""
                    if brand.count >= 4 && sugTokens.contains(brand) {
                        related[ev.root] = owner
                        break
                    }
                }
            }
        }

        for (root, cnt) in counts {
            let scannedSample = samples[root] ?? root
            let scannedEpoch = lastEpochs[root] ?? now
            if let prev = merged[root] {
                let bestSample = (scannedSample != root) ? scannedSample : prev.sampleHost
                let useNewTime = scannedEpoch >= prev.lastSeen
                merged[root] = DirectSuggestion(
                    rootDomain: root,
                    sampleHost: bestSample,
                    count: max(prev.count, cnt),
                    relatedDomain: related[root],
                    browserName: useNewTime ? (browsers[root] ?? prev.browserName) : (prev.browserName ?? browsers[root]),
                    lastTime: useNewTime ? (lastTimes[root] ?? prev.lastTime) : (prev.lastTime ?? lastTimes[root]),
                    lastSeen: max(prev.lastSeen, scannedEpoch)
                )
            } else {
                merged[root] = DirectSuggestion(
                    rootDomain: root,
                    sampleHost: scannedSample,
                    count: cnt,
                    relatedDomain: related[root],
                    browserName: browsers[root],
                    lastTime: lastTimes[root],
                    lastSeen: scannedEpoch
                )
            }
        }

        let sortedAll = merged.values
            .sorted { ($0.count, $0.lastSeen, $0.rootDomain) > ($1.count, $1.lastSeen, $1.rootDomain) }
        saveCachedSuggestions(sortedAll)
        suggestions = Array(sortedAll.prefix(8))
    }

    static func extractTimedOutBrowserHostAndApp(from line: String) -> (host: String, browser: String)? {
        guard line.contains("(match Match/)"),
              !line.contains("dial DIRECT"),
              !line.contains("dns resolve failed") else {
            return nil
        }
        let isTimeout = line.contains("context deadline exceeded")
            || line.contains("i/o timeout")
            || line.contains("connection refused")
            || line.contains("EOF")
        guard isTimeout else { return nil }

        guard let openParen = line.range(of: "172.19.0.1:") ?? line.range(of: "198.18.0.1:") else {
            return nil
        }
        let afterIP = line[openParen.upperBound...]
        guard let pStart = afterIP.firstIndex(of: "("),
              let arrow = afterIP.range(of: "-->") else {
            return nil
        }
        let procChunk = String(afterIP[pStart..<arrow.lowerBound])
        guard let browser = Self.friendlyBrowserName(from: procChunk) else {
            return nil
        }

        let afterArrow = afterIP[arrow.upperBound...].trimmingCharacters(in: .whitespaces)
        guard let token = afterArrow.split(separator: " ").first else { return nil }
        let rawHost = token.split(separator: ":").first.map(String.init) ?? ""
        guard let norm = Self.normalizeDomain(rawHost) else { return nil }
        return (norm, browser)
    }

    private func handleMihomoLogPayload(_ raw: String) {
        var line = raw
        if let data = raw.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let p = obj["payload"] as? String {
            line = p
        }

        // Capture live browser VPN timeouts and refresh suggestions with source attribution
        if let (timedOutHost, browser) = Self.extractTimedOutBrowserHostAndApp(from: line) {
            let root = Self.rootDomainIfSubdomain(timedOutHost) ?? timedOutHost
            let existing = Set(directDomains.map { $0.domain })
            if !Self.neverSuggestRoots.contains(root)
                && !existing.contains(root)
                && !existing.contains(timedOutHost)
                && !dismissedSuggestions.contains(root) {
                captureLiveSuggestionSource(forRoot: root, browser: browser, dialIP: Self.extractDialIP(from: line))
                scanVpnTimeoutSuggestions()
            }
        }

        guard line.contains("dial DIRECT") || line.contains("using DIRECT") else { return }
        guard let arrow = line.range(of: "-->") else { return }
        let afterArrow = line[arrow.upperBound...].trimmingCharacters(in: .whitespaces)
        guard let token = afterArrow.split(separator: " ").first else { return }
        let hostPart = token.split(separator: ":").first.map(String.init)?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) ?? ""
        guard !hostPart.isEmpty, hostPart.contains(".") else { return }

        // Strictly accept ONLY subdomains matching an enabled Direct Domain
        let activeRoots = directDomains.filter { $0.enabled }.map { $0.domain }
        let matched = activeRoots.contains { root in
            hostPart == root || hostPart.hasSuffix("." + root)
        }
        guard matched else { return }

        // Also extract exact dial IP (handles Geo-DNS / round-robin mismatch between Mihomo & DoH)
        var observedIP: String? = nil
        if let regex = try? NSRegularExpression(pattern: #"dial (?:tcp|udp)\s+(\d{1,3}(?:\.\d{1,3}){3}):\d+"#),
           let m = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
           let r = Range(m.range(at: 1), in: line) {
            let ip = String(line[r])
            if !ip.hasPrefix("127.") && !ip.hasPrefix("10.") && !ip.hasPrefix("192.168.") && !ip.hasPrefix("172.19.") && !ip.hasPrefix("198.18.") {
                observedIP = ip
            }
        }

        let entryKey = observedIP.map { "\(hostPart) \($0)" } ?? hostPart
        if learnedDirectHosts.contains(entryKey) { return }

        learnedDirectHosts.insert(entryKey)
        persistLearnedDirectHost(entryKey)
        scheduleDebouncedDirectSync()
    }

    private func captureLiveSuggestionSource(forRoot root: String, browser: String, dialIP: String?) {
        guard liveSuggestionSource[root] == nil, let ctrl = discoverMihomoController() else { return }
        let activeRoots = directDomains.filter { $0.enabled }.map { $0.domain }
        guard !activeRoots.isEmpty else { return }
        guard let url = URL(string: "http://\(ctrl.hostPort)/connections") else { return }
        var req = URLRequest(url: url, timeoutInterval: 1.0)
        if !ctrl.secret.isEmpty {
            req.setValue("Bearer \(ctrl.secret)", forHTTPHeaderField: "Authorization")
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        URLSession(configuration: cfg).dataTask(with: req) { [weak self] data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let conns = obj["connections"] as? [[String: Any]] else { return }
            let dialP24 = dialIP.flatMap { Self.ipv4Prefix24($0) }
            var ipMatch: String? = nil
            var p24Match: String? = nil

            for c in conns {
                guard let chains = c["chains"] as? [String], chains.contains("DIRECT"),
                      let meta = c["metadata"] as? [String: Any] else { continue }
                let host = (meta["host"] as? String)?.lowercased() ?? ""
                guard let owner = activeRoots.first(where: { host == $0 || host.hasSuffix("." + $0) }) else { continue }
                // In fake-ip mode Mihomo stores the real resolved IP in remoteDestination (destinationIP may be empty)
                let remoteDst = (meta["remoteDestination"] as? String) ?? ""
                let dstIP = !remoteDst.isEmpty ? remoteDst : ((meta["destinationIP"] as? String) ?? "")
                if let dip = dialIP, !dstIP.isEmpty, dstIP == dip {
                    ipMatch = owner
                    break
                }
                if let dp24 = dialP24, let cp24 = Self.ipv4Prefix24(dstIP), cp24 == dp24 {
                    p24Match = owner
                }
            }
            // Only attribute from live /connections on objective IP or /24 subnet match
            // (never guess by browser alone — background SPA tabs poll every few seconds!)
            guard let matched = ipMatch ?? p24Match else { return }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.liveSuggestionSource[root] = matched
                self.scanVpnTimeoutSuggestions()
            }
        }.resume()
    }

    private func persistLearnedDirectHost(_ host: String) {
        let url = learnedDirectFileURL
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let out = learnedDirectHosts.sorted().joined(separator: "\n") + "\n"
            try out.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            // Non-fatal; next full sync will also harvest from Clash Mi log
        }
    }

    private func scheduleDebouncedDirectSync() {
        wsDirectSyncWork?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self = self, !self.isBusy, !self.isDirectSyncRunning else { return }
            self.isDirectSyncRunning = true
            self.runHelper(["direct-sync"]) { [weak self] _ in
                guard let self = self else { return }
                self.isDirectSyncRunning = false
                self.refresh(silent: true)
            }
        }
        wsDirectSyncWork = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: item)
    }

    /// Zero-CPU kernel kqueue watcher on /etc/pf.anchors so CLI changes (sudo vpn-ks on/off)
    /// update the Dock & menu bar icon immediately without any background polling timer.
    private func startAnchorDirWatcher() {
        anchorWatchSource?.cancel()
        anchorWatchSource = nil
        let fd = open("/etc/pf.anchors", O_EVTONLY)
        guard fd >= 0 else { return }
        anchorWatchFD = fd
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .attrib],
            queue: DispatchQueue.main
        )
        src.setEventHandler { [weak self] in
            guard let self = self, !self.isBusy else { return }
            self.debounceWork?.cancel()
            let item = DispatchWorkItem { [weak self] in
                guard let self = self, !self.isBusy else { return }
                self.refresh(silent: true)
            }
            self.debounceWork = item
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: item)
        }
        src.setCancelHandler { [weak self] in
            if let fd = self?.anchorWatchFD, fd >= 0 {
                close(fd)
                self?.anchorWatchFD = -1
            }
        }
        src.resume()
        anchorWatchSource = src
    }

    private func runHelper(_ args: [String], completion: @escaping (CommandResult) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let helper = Self.privilegedHelperPath
            guard FileManager.default.isExecutableFile(atPath: helper) else {
                DispatchQueue.main.async {
                    completion(CommandResult(exitCode: 127, stdout: "", stderr: "helper_missing"))
                }
                return
            }

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            proc.arguments = ["-n", helper] + args

            var env = ProcessInfo.processInfo.environment
            for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"] {
                env.removeValue(forKey: k)
            }
            proc.environment = env

            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = errPipe

            do {
                try proc.run()
                proc.waitUntilExit()
                let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let outStr = String(data: outData, encoding: .utf8) ?? ""
                let errStr = String(data: errData, encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    completion(CommandResult(exitCode: proc.terminationStatus, stdout: outStr, stderr: errStr))
                }
            } catch {
                DispatchQueue.main.async {
                    completion(CommandResult(exitCode: 1, stdout: "", stderr: error.localizedDescription))
                }
            }
        }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var directDomainsFileURL: URL {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let hubRulesDir = home.appendingPathComponent("vpn-hub/rules")
        let hubFile = hubRulesDir.appendingPathComponent("direct-domains.txt")
        if FileManager.default.fileExists(atPath: hubFile.path) || FileManager.default.fileExists(atPath: hubRulesDir.path) {
            return hubFile
        }
        return home.appendingPathComponent("Library/Application Support/vpn-ks/direct-domains.txt")
    }

    var directDomainsDisplayPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let full = directDomainsFileURL.path
        return full.hasPrefix(home) ? "~" + full.dropFirst(home.count) : full
    }

    var vpnHubBuildScriptPath: String? {
        let p = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("vpn-hub/scripts/build_config.py").path
        return FileManager.default.fileExists(atPath: p) ? p : nil
    }

    var vpnHubDirURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("vpn-hub")
    }

    /// Discovers exportable config/backup files currently present on disk (pure helper, unit-tested).
    static func discoverShareableFiles(hubDir: URL, directDomainsURL: URL) -> [ShareableConfigItem] {
        let fm = FileManager.default
        let candidates: [(URL, String, String)] = [
            (
                hubDir.appendingPathComponent("clashmi-ios.backup.zip"),
                L("iPhone Full Backup (Clash Mi .zip)", "Полный бэкап iPhone (Clash Mi .zip)"),
                "iphone"
            ),
            (
                hubDir.appendingPathComponent("master-ios.yaml"),
                L("iPhone Profile (.yaml)", "Профиль iPhone (.yaml)"),
                "doc.text"
            ),
            (
                hubDir.appendingPathComponent("master-clashmi.yaml"),
                L("macOS Profile (Clash Mi .yaml)", "Профиль macOS (Clash Mi .yaml)"),
                "laptopcomputer"
            ),
            (
                hubDir.appendingPathComponent("master.yaml"),
                L("Desktop / Verge Profile (.yaml)", "Профиль Verge / VPS (.yaml)"),
                "desktopcomputer"
            ),
            (
                directDomainsURL,
                L("Direct Domains (.txt)", "Список Direct-доменов (.txt)"),
                "globe"
            ),
        ]
        var seen: Set<String> = []
        var items: [ShareableConfigItem] = []
        for (url, title, icon) in candidates {
            let stdPath = url.standardizedFileURL.path
            guard !seen.contains(stdPath), fm.fileExists(atPath: stdPath) else { continue }
            seen.insert(stdPath)
            items.append(ShareableConfigItem(
                title: title,
                filename: url.lastPathComponent,
                icon: icon,
                url: url
            ))
        }
        return items
    }

    var availableShareItems: [ShareableConfigItem] {
        Self.discoverShareableFiles(hubDir: vpnHubDirURL, directDomainsURL: directDomainsFileURL)
    }

    var shareFolderURL: URL {
        let fm = FileManager.default
        if fm.fileExists(atPath: vpnHubDirURL.path) {
            return vpnHubDirURL
        }
        return directDomainsFileURL.deletingLastPathComponent()
    }

    /// Opens macOS native Share Sheet (AirDrop, Mail, Messages, etc.) anchored near the cursor.
    func shareFile(_ url: URL) {
        guard FileManager.default.fileExists(atPath: url.path) else {
            errorMessage = L("File not found: \(url.lastPathComponent)", "Файл не найден: \(url.lastPathComponent)")
            return
        }
        let mouseScreen = NSEvent.mouseLocation
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.06) {
            guard let win = NSApp.keyWindow ?? NSApp.windows.first(where: { $0.isVisible }),
                  let view = win.contentView else {
                NSWorkspace.shared.activateFileViewerSelecting([url])
                return
            }
            let winPt = win.convertPoint(fromScreen: mouseScreen)
            let viewPt = view.convert(winPt, from: nil)
            let clampedX = min(max(viewPt.x, 12), max(12, view.bounds.width - 12))
            let clampedY = min(max(viewPt.y, 12), max(12, view.bounds.height - 12))
            let anchor = NSRect(x: clampedX - 1, y: clampedY - 1, width: 2, height: 2)
            let picker = NSSharingServicePicker(items: [url])
            picker.show(relativeTo: anchor, of: view, preferredEdge: .minY)
        }
    }

    func revealShareFolderInFinder() {
        let folder = shareFolderURL
        if let first = availableShareItems.first {
            NSWorkspace.shared.activateFileViewerSelecting([first.url])
        } else {
            NSWorkspace.shared.open(folder)
        }
    }

    static let pausedPrefix = "# [off] "

    var activeDirectDomainsCount: Int {
        directDomains.filter { $0.enabled }.count
    }

    var directDomainsBadgeText: String {
        let active = activeDirectDomainsCount
        let total = directDomains.count
        return active == total ? "\(active)" : "\(active)/\(total)"
    }

    static func splitDomainAndNote(_ raw: String) -> (domain: String, note: String?) {
        let parts = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let domain = parts.first.map(String.init)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? ""
        let noteRaw = parts.count > 1
            ? String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            : ""
        return (domain, noteRaw.isEmpty ? nil : noteRaw)
    }

    func loadDirectDomains() {
        let url = directDomainsFileURL
        guard let content = try? String(contentsOf: url, encoding: .utf8) else {
            directDomains = []
            return
        }
        var seen = Set<String>()
        var result: [DirectDomainEntry] = []
        for rawLine in content.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix(Self.pausedPrefix) {
                let body = String(trimmed.dropFirst(Self.pausedPrefix.count))
                let (dom, note) = Self.splitDomainAndNote(body)
                if !dom.isEmpty && !seen.contains(dom) {
                    seen.insert(dom)
                    result.append(DirectDomainEntry(domain: dom, enabled: false, note: note))
                }
                continue
            }
            if trimmed.hasPrefix("#") { continue }
            let (dom, note) = Self.splitDomainAndNote(trimmed)
            if !dom.isEmpty && !seen.contains(dom) {
                seen.insert(dom)
                result.append(DirectDomainEntry(domain: dom, enabled: true, note: note))
            }
        }
        directDomains = result
    }

    static func normalizeDomain(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.isEmpty { return nil }
        if let range = s.range(of: "://") {
            s = String(s[range.upperBound...])
        }
        if let slash = s.firstIndex(of: "/") {
            s = String(s[..<slash])
        }
        if let query = s.firstIndex(of: "?") {
            s = String(s[..<query])
        }
        if let colon = s.firstIndex(of: ":") {
            s = String(s[..<colon])
        }
        while s.hasPrefix("*.") { s = String(s.dropFirst(2)) }
        while s.hasPrefix("+.") { s = String(s.dropFirst(2)) }
        while s.hasPrefix(".") { s = String(s.dropFirst()) }
        if s.hasPrefix("www.") && s.count > 4 {
            s = String(s.dropFirst(4))
        }
        while s.hasSuffix(".") { s = String(s.dropLast()) }
        guard s.contains("."), s.count >= 4, s.count <= 253 else { return nil }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        guard s.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        if s.contains("..") || s.hasPrefix("-") || s.hasSuffix("-") { return nil }
        let labels = s.split(separator: ".")
        guard labels.count >= 2, let tld = labels.last, tld.count >= 2 else { return nil }
        return s
    }

    private static let multiPartSuffixes: Set<String> = [
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
        "com.ua", "org.ua", "net.ua", "gov.ua", "in.ua",
        "gov.ru", "spb.ru", "msk.ru", "com.ru", "org.ru", "net.ru", "pp.ru",
        "com.kz", "org.kz", "gov.kz", "edu.kz",
        "com.tr", "com.au", "com.br", "co.jp", "co.kr", "com.cn", "com.hk", "com.tw",
        "eu.org", "github.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    ]

    /// Returns the parent registrable root domain if `domain` is a subdomain (e.g. `hd.kinopoisk.ru` -> `kinopoisk.ru`),
    /// or `nil` if `domain` is already a root domain.
    static func rootDomainIfSubdomain(_ domain: String) -> String? {
        let parts = domain.split(separator: ".").map(String.init)
        guard parts.count >= 3 else { return nil }
        let lastTwo = "\(parts[parts.count - 2]).\(parts[parts.count - 1])"
        let rootCount = multiPartSuffixes.contains(lastTwo) ? 3 : 2
        guard parts.count > rootCount else { return nil }
        return parts.suffix(rootCount).joined(separator: ".")
    }

    private func writeDirectDomainsFile(_ entries: [DirectDomainEntry]) throws {
        let url = directDomainsFileURL
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)

        var headerComments: [String] = []
        if let existing = try? String(contentsOf: url, encoding: .utf8) {
            for line in existing.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("#") && !trimmed.hasPrefix(Self.pausedPrefix) {
                    headerComments.append(line)
                }
            }
        }
        if headerComments.isEmpty {
            headerComments = [
                "# Domains routed directly (DIRECT, bypassing VPN), one per line.",
                "# Managed by VPN Kill Switch.",
            ]
        }
        var outLines = headerComments
        if !outLines.isEmpty {
            outLines.append("")
        }
        for entry in entries {
            let base = entry.enabled ? entry.domain : "\(Self.pausedPrefix)\(entry.domain)"
            if let note = entry.note?.trimmingCharacters(in: .whitespacesAndNewlines), !note.isEmpty {
                outLines.append("\(base)  # \(note)")
            } else {
                outLines.append(base)
            }
        }
        let text = outLines.joined(separator: "\n") + "\n"
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    func addDirectDomain(_ rawInput: String, note explicitNote: String? = nil) -> String? {
        guard !isBusy else { return nil }
        var domainInput = rawInput
        var resolvedNote = explicitNote?.trimmingCharacters(in: .whitespacesAndNewlines)
        if resolvedNote == nil, let hashRange = rawInput.range(of: " #") {
            domainInput = String(rawInput[..<hashRange.lowerBound])
            let comment = String(rawInput[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !comment.isEmpty { resolvedNote = comment }
        }
        if let n = resolvedNote, n.isEmpty { resolvedNote = nil }

        guard let domain = Self.normalizeDomain(domainInput) else {
            return L("Enter a valid domain (e.g. example.com)", "Введите корректный домен (например, sberbank.ru)")
        }
        if let idx = directDomains.firstIndex(where: { $0.domain == domain }) {
            if directDomains[idx].enabled {
                return L("Already in list: \(domain)", "Домен уже есть в списке: \(domain)")
            }
            var updated = directDomains
            updated[idx].enabled = true
            if updated[idx].note == nil, let n = resolvedNote {
                updated[idx].note = n
            }
            applyDirectDomainsUpdate(updated)
            return nil
        }
        var updated = directDomains
        updated.append(DirectDomainEntry(domain: domain, enabled: true, note: resolvedNote))
        applyDirectDomainsUpdate(updated)
        return nil
    }

    func setDirectDomainEnabled(_ domain: String, enabled: Bool, includeChildren: Bool = false) {
        guard !isBusy else { return }
        guard let idx = directDomains.firstIndex(where: { $0.domain == domain }) else { return }
        var updated = directDomains
        var changed = false
        if updated[idx].enabled != enabled {
            updated[idx].enabled = enabled
            changed = true
        }
        if includeChildren {
            let domainSet = Set(updated.map { $0.domain })
            for i in updated.indices where updated[i].domain != domain {
                if Self.resolvedRootParent(for: updated[i], in: updated, domainSet: domainSet) == domain {
                    if updated[i].enabled != enabled {
                        updated[i].enabled = enabled
                        changed = true
                    }
                }
            }
        }
        guard changed else { return }
        applyDirectDomainsUpdate(updated)
    }

    static func resolvedRootParent(for entry: DirectDomainEntry, in all: [DirectDomainEntry], domainSet: Set<String>) -> String? {
        var cur = entry
        var visited: Set<String> = [entry.domain]
        var root: String? = nil
        while let p = cur.parentDomain, domainSet.contains(p), !visited.contains(p) {
            visited.insert(p)
            root = p
            guard let next = all.first(where: { $0.domain == p }) else { break }
            cur = next
        }
        return root
    }

    func removeDirectDomain(_ domain: String) {
        guard !isBusy else { return }
        let updated = directDomains.filter { $0.domain != domain }
        applyDirectDomainsUpdate(updated)
    }

    /// Reassigns `# from <parent>` grouping note only (instant, no routing/pf change needed).
    func setDirectDomainParent(_ domain: String, parent: String?) {
        guard !isBusy else { return }
        guard let idx = directDomains.firstIndex(where: { $0.domain == domain }) else { return }
        var updated = directDomains
        if let p = parent, !p.isEmpty, p != domain {
            updated[idx].note = "from \(p)"
        } else {
            updated[idx].note = nil
        }
        do {
            try writeDirectDomainsFile(updated)
            directDomains = updated
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func applyDirectDomainsUpdate(_ updated: [DirectDomainEntry]) {
        let prevEnabled = Set(directDomains.filter { $0.enabled }.map { $0.domain })
        let nextEnabled = Set(updated.filter { $0.enabled }.map { $0.domain })
        let isRemovingOrDisabling = !prevEnabled.subtracting(nextEnabled).isEmpty

        do {
            try writeDirectDomainsFile(updated)
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        directDomains = updated
        directNotice = nil
        isBusy = true
        busyLabel = L("Updating rules & pf…", "Обновляю правила и pf…")
        errorMessage = nil
        onStateChange?()

        let buildScript = vpnHubBuildScriptPath
        let syncCmd = helperNeedsUpdate ? "sync" : "direct-sync"

        DispatchQueue.global(qos: .userInitiated).async {
            var rebuiltHub = false
            var buildErr: String? = nil

            if let script = buildScript {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
                proc.arguments = ["python3", script, "--providers-only"]
                var env = ProcessInfo.processInfo.environment
                env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
                for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"] {
                    env.removeValue(forKey: k)
                }
                proc.environment = env
                let errPipe = Pipe()
                proc.standardOutput = Pipe()
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    if proc.terminationStatus == 0 {
                        rebuiltHub = true
                    } else {
                        let es = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                        buildErr = es.trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                } catch {
                    buildErr = error.localizedDescription
                }
            }

            // Zero-leak ordering:
            // - When removing/disabling: hot-reload Mihomo FIRST (route back through VPN), then prune pf <vpn_direct>.
            // - When adding/enabling: sync pf <vpn_direct> FIRST, then hot-reload Mihomo so SYN #1 never races pf.
            var hotReloaded = false
            if isRemovingOrDisabling && buildErr == nil {
                hotReloaded = self.hotReloadMihomoDirectProvider()
            }

            DispatchQueue.main.async {
                self.runHelper([syncCmd]) { [weak self] res in
                    guard let self = self else { return }
                    let finishUI = { (reloaded: Bool) in
                        self.isBusy = false
                        self.busyLabel = ""
                        if let be = buildErr, !be.isEmpty {
                            self.errorMessage = "build_config.py: \(be)"
                        } else if res.exitCode != 0 {
                            let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                            self.errorMessage = msg.isEmpty
                                ? L("pf sync failed (exit \(res.exitCode))", "Ошибка синхронизации pf (код \(res.exitCode))")
                                : msg
                        } else if reloaded {
                            self.directNotice = L(
                                "Applied live to Clash & pf (no reconnect needed).",
                                "Применено на лету в Clash и pf (без переподключения)."
                            )
                        } else if rebuiltHub {
                            self.directNotice = L(
                                "Saved & synced to pf. Reconnect Clash Mi once to activate instant reload.",
                                "Сохранено и синхронизировано с pf. Переподключите Clash Mi один раз для горячего обновления."
                            )
                        } else {
                            self.directNotice = L(
                                "Saved & synced to pf (<vpn_direct>).",
                                "Сохранено и синхронизировано с pf (<vpn_direct>)."
                            )
                        }
                        self.refresh(silent: true)
                    }

                    if !isRemovingOrDisabling && buildErr == nil && res.exitCode == 0 {
                        DispatchQueue.global(qos: .userInitiated).async {
                            let reloaded = self.hotReloadMihomoDirectProvider()
                            DispatchQueue.main.async { finishUI(reloaded) }
                        }
                    } else {
                        finishUI(hotReloaded)
                    }
                }
            }
        }
    }

    func refresh(silent: Bool = false) {
        loadDirectDomains()
        scanVpnTimeoutSuggestions()
        checkHelperUpToDate()
        if !silent {
            errorMessage = nil
        }
        runHelper(["status", "--json"]) { [weak self] res in
            guard let self = self else { return }
            if res.exitCode != 0 {
                self.stateKind = .needsSetup
                self.status = nil
                self.lastUpdated = Self.timeFormatter.string(from: Date())
                self.syncMihomoWatcherLifecycle()
                self.onStateChange?()
                return
            }
            guard let data = res.stdout.data(using: .utf8),
                  let parsed = try? JSONDecoder().decode(KSStatus.self, from: data) else {
                self.errorMessage = L("Failed to parse vpn-ks status", "Не удалось прочитать статус vpn-ks")
                self.onStateChange?()
                return
            }
            self.status = parsed
            self.bootEnabled = parsed.boot_enabled ?? false
            self.dnsBridgeEnabled = parsed.dns_bridge_enabled ?? false
            switch parsed.state {
            case "on":
                self.stateKind = .on
            case "off":
                self.stateKind = .off
            case "partial":
                self.stateKind = .partial
            default:
                self.stateKind = .needsSetup
            }
            self.lastUpdated = Self.timeFormatter.string(from: Date())
            self.syncMihomoWatcherLifecycle()
            self.onStateChange?()
        }
    }

    func toggleKillSwitch() {
        guard !isBusy else { return }
        let turnOn = (stateKind != .on)
        isBusy = true
        busyLabel = turnOn
            ? L("Enabling Kill Switch…", "Включаю Kill Switch…")
            : L("Disabling Kill Switch…", "Выключаю Kill Switch…")
        errorMessage = nil
        onStateChange?()

        runHelper([turnOn ? "on" : "off"]) { [weak self] res in
            guard let self = self else { return }
            self.isBusy = false
            self.busyLabel = ""
            if res.exitCode != 0 {
                if res.stderr.contains("password is required") || res.stderr.contains("helper_missing") {
                    self.stateKind = .needsSetup
                } else {
                    let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    self.errorMessage = msg.isEmpty
                        ? L("Command failed (exit \(res.exitCode))", "Ошибка выполнения команды (код \(res.exitCode))")
                        : msg
                }
            }
            self.refresh(silent: true)
        }
    }

    func syncServers() {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = L("Syncing VPN server IPs…", "Синхронизация IP серверов…")
        errorMessage = nil
        onStateChange?()

        runHelper(["sync"]) { [weak self] res in
            guard let self = self else { return }
            self.isBusy = false
            self.busyLabel = ""
            if res.exitCode != 0 {
                if res.stderr.contains("password is required") || res.stderr.contains("helper_missing") {
                    self.stateKind = .needsSetup
                } else {
                    let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    self.errorMessage = msg.isEmpty
                        ? L("Sync failed (exit \(res.exitCode))", "Ошибка синхронизации (код \(res.exitCode))")
                        : msg
                }
            }
            self.refresh(silent: true)
        }
    }

    func setDnsBridgeEnabled(_ enable: Bool) {
        guard !isBusy else { return }
        let cmd = enable ? "dns-enable" : "dns-disable"
        if helperNeedsUpdate {
            runPrivilegedSetup(thenRun: [cmd])
            return
        }
        isBusy = true
        busyLabel = enable
            ? L("Enabling Direct DNS Bridge…", "Включаю DNS-мост…")
            : L("Disabling Direct DNS Bridge…", "Выключаю DNS-мост…")
        errorMessage = nil
        directNotice = nil
        onStateChange?()

        runHelper([cmd]) { [weak self] res in
            guard let self = self else { return }
            self.isBusy = false
            self.busyLabel = ""
            if res.exitCode != 0 {
                if res.stderr.contains("password is required") || res.stderr.contains("helper_missing") {
                    self.runPrivilegedSetup(thenRun: [cmd])
                    return
                }
                let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                self.errorMessage = msg.isEmpty
                    ? L("DNS bridge toggle failed (exit \(res.exitCode))", "Ошибка переключения DNS-моста (код \(res.exitCode))")
                    : msg
            } else {
                self.dnsBridgeEnabled = enable
                self.directNotice = enable
                    ? L("Direct DNS Bridge enabled — reconnect Clash Mi to apply.", "DNS-мост включён — переподключите Clash Mi.")
                    : L("Direct DNS Bridge disabled — reconnect Clash Mi to apply.", "DNS-мост выключен — переподключите Clash Mi.")
            }
            self.refresh(silent: true)
        }
    }

    func setBootEnabled(_ enable: Bool) {
        guard !isBusy else { return }
        let cmd = enable ? "boot-enable" : "boot-disable"
        // If helper predates boot-enable support, upgrade helper cleanly in 1 click then apply toggle
        if status?.boot_enabled == nil {
            runPrivilegedSetup(thenRun: [cmd])
            return
        }
        isBusy = true
        busyLabel = enable
            ? L("Enabling startup Kill Switch…", "Включаю автозапуск Kill Switch…")
            : L("Disabling startup Kill Switch…", "Выключаю автозапуск Kill Switch…")
        errorMessage = nil
        onStateChange?()

        runHelper([cmd]) { [weak self] res in
            guard let self = self else { return }
            self.isBusy = false
            self.busyLabel = ""
            if res.exitCode != 0 {
                if res.stderr.contains("password is required") || res.stderr.contains("helper_missing") {
                    self.runPrivilegedSetup(thenRun: [cmd])
                    return
                }
                let msg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                self.errorMessage = msg.isEmpty
                    ? L("Startup toggle failed (exit \(res.exitCode))", "Ошибка настройки автозапуска (код \(res.exitCode))")
                    : msg
            }
            self.refresh(silent: true)
        }
    }

    func runPrivilegedSetup(thenRun followUpArgs: [String]? = nil) {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = L("Requesting macOS privileges…", "Запрашиваю права macOS…")
        errorMessage = nil
        onStateChange?()

        let user = NSUserName()
        let installer = bundledInstallerPath
        let cli = bundledCliPath
        let dns = bundledDnsPath

        DispatchQueue.global(qos: .userInitiated).async {
            func shQuote(_ s: String) -> String {
                "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
            }
            let shellCmd = "\(shQuote(installer)) \(shQuote(user)) \(shQuote(cli)) \(shQuote(dns))"
            let escapedForAS = shellCmd
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let appleScript = "do shell script \"\(escapedForAS)\" with administrator privileges"

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", appleScript]
            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = errPipe

            do {
                try proc.run()
                proc.waitUntilExit()
                let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.busyLabel = ""
                    if proc.terminationStatus != 0 {
                        if !errStr.contains("-128") && !errStr.lowercased().contains("canceled") {
                            let msg = errStr.trimmingCharacters(in: .whitespacesAndNewlines)
                            self.errorMessage = msg.isEmpty
                                ? L("Setup failed (exit \(proc.terminationStatus))", "Не удалось выполнить настройку (код \(proc.terminationStatus))")
                                : msg
                        }
                        self.refresh(silent: true)
                        return
                    }
                    if let next = followUpArgs {
                        self.isBusy = true
                        self.busyLabel = L("Applying setting…", "Применяю настройку…")
                        self.runHelper(next) { [weak self] r2 in
                            guard let self = self else { return }
                            self.isBusy = false
                            self.busyLabel = ""
                            if r2.exitCode != 0 {
                                let msg = r2.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                                self.errorMessage = msg.isEmpty ? L("Failed (exit \(r2.exitCode))", "Ошибка (код \(r2.exitCode))") : msg
                            }
                            self.refresh(silent: true)
                        }
                    } else {
                        self.refresh(silent: true)
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.isBusy = false
                    self.busyLabel = ""
                    self.errorMessage = error.localizedDescription
                    self.refresh(silent: true)
                }
            }
        }
    }

    func copySetupCommand() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(terminalSetupCommand, forType: .string)
        copiedSetupCmd = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            self?.copiedSetupCmd = false
        }
    }

    var displayTun: String {
        guard let t = status?.tun, !t.isEmpty else { return L("Disconnected", "Не подключён") }
        return t
    }

    var tunConnected: Bool {
        guard let t = status?.tun else { return false }
        return !t.isEmpty
    }

    var displayIPCount: String {
        guard let s = status else { return "—" }
        if s.active {
            return "\(s.vpn_ips) IP" + (s.direct_ips > 0 ? " (DIRECT: \(s.direct_ips))" : "")
        }
        if s.cached_vpn_ips > 0 {
            return L("\(s.cached_vpn_ips) IP cached", "\(s.cached_vpn_ips) IP в кэше")
        }
        return "0 IP"
    }
}

struct ContentView: View {
    @ObservedObject var store: KillSwitchStore
    @State private var showDirectDomains: Bool = false

    var body: some View {
        VStack(spacing: 14) {
            heroHeader

            if store.stateKind == .needsSetup {
                setupCard
            } else {
                if store.helperNeedsUpdate {
                    helperUpdateBanner
                }
                primaryActionButton
                detailsCard
                secondaryActionsRow
            }

            if let err = store.errorMessage {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button {
                        store.errorMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                    }
                    .buttonStyle(.plain)
                }
                .padding(10)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
            }

            Divider()

            VStack(spacing: 10) {
                if store.stateKind != .needsSetup {
                    HStack {
                        Text(L("Enable on Mac Startup", "Включать при загрузке Mac"))
                            .font(.subheadline)
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { store.bootEnabled },
                            set: { newVal in store.setBootEnabled(newVal) }
                        ))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .disabled(store.isBusy)
                    }
                }

                HStack {
                    Text(L("Show Menu Bar Icon", "Иконка в строке меню (menubar)"))
                        .font(.subheadline)
                    Spacer()
                    Toggle("", isOn: $store.showMenubarIcon)
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.small)
                }
            }
        }
        .padding(18)
        .frame(width: 344)
        .sheet(isPresented: $showDirectDomains) {
            DirectDomainsSheet(store: store)
        }
    }

    private var heroHeader: some View {
        VStack(spacing: 8) {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(0.16))
                    .frame(width: 60, height: 60)
                if store.isBusy {
                    ProgressView()
                        .controlSize(.regular)
                } else {
                    Image(systemName: statusSymbol)
                        .font(.system(size: 28, weight: .semibold))
                        .foregroundStyle(statusColor)
                }
            }

            Text(store.isBusy ? store.busyLabel : statusTitle)
                .font(.headline)

            Text(statusSubtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 2)
    }

    private var helperUpdateBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.up.circle.fill")
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text(L("Helper update available", "Доступно обновление хелпера"))
                    .font(.caption)
                    .fontWeight(.semibold)
                Text(L("1-click update, no terminal needed", "Обновление в 1 клик без терминала"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(L("Update", "Обновить")) {
                store.runPrivilegedSetup(thenRun: ["sync"])
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(store.isBusy)
        }
        .padding(10)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.orange.opacity(0.35), lineWidth: 1)
        )
    }

    private var primaryActionButton: some View {
        Button {
            store.toggleKillSwitch()
        } label: {
            HStack(spacing: 8) {
                Image(systemName: store.stateKind == .on ? "lock.open.fill" : "lock.fill")
                Text(store.stateKind == .on
                     ? L("Disable Kill Switch", "Выключить Kill Switch")
                     : L("Enable Kill Switch", "Включить Kill Switch"))
                    .fontWeight(.semibold)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
        }
        .buttonStyle(.borderedProminent)
        .tint(store.stateKind == .on ? .red : .green)
        .controlSize(.large)
        .disabled(store.isBusy || store.stateKind == .loading)
    }

    private var detailsCard: some View {
        VStack(spacing: 8) {
            infoRow(
                label: L("VPN Tunnel", "VPN-туннель"),
                value: store.displayTun,
                dotColor: store.tunConnected ? .green : .gray
            )
            Divider()
            infoRow(
                label: L("VPN Servers", "Серверы VPN"),
                value: store.displayIPCount,
                dotColor: nil
            )
            Divider()
            infoRow(
                label: L("pf Firewall", "Фаервол pf"),
                value: pfBadgeText,
                dotColor: store.stateKind == .on ? .green : (store.stateKind == .partial ? .orange : .gray)
            )
            Divider()
            HStack {
                Text(L("Updated", "Обновлено"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                HStack(spacing: 6) {
                    Text(store.lastUpdated)
                        .font(.caption.monospacedDigit())
                        .fontWeight(.medium)
                    Button {
                        store.refresh()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(L("Refresh status now", "Обновить статус сейчас"))
                    .disabled(store.isBusy)
                }
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
        )
    }

    private func infoRow(label: String, value: String, dotColor: Color?) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            HStack(spacing: 6) {
                if let dot = dotColor {
                    Circle()
                        .fill(dot)
                        .frame(width: 7, height: 7)
                }
                Text(value)
                    .font(.caption.monospacedDigit())
                    .fontWeight(.medium)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
    }

    private var secondaryActionsRow: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                Button {
                    store.syncServers()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                        Text(L("Sync Server IPs", "Обновить IP (Sync)"))
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.regular)
                .disabled(store.isBusy)

                let shareItems = store.availableShareItems
                if !shareItems.isEmpty {
                    ShareConfigMenu(store: store, items: shareItems, compact: false)
                }
            }

            Button {
                store.directNotice = nil
                store.loadDirectDomains()
                store.scanVpnTimeoutSuggestions()
                showDirectDomains = true
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "globe")
                    Text(L("Direct Domains", "Исключения доменов"))
                    Spacer()
                    if !store.suggestions.isEmpty {
                        Circle()
                            .fill(Color.orange)
                            .frame(width: 6, height: 6)
                            .help(L("Timed-out domains detected", "Найдены подвисающие домены"))
                    }
                    Text(store.directDomainsBadgeText)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Image(systemName: "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
        }
    }

    private var setupCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L(
                "One-time setup installs a root-owned helper and strict sudoers rule so you can toggle pf in 1 click without a password.",
                "Нужна разовая системная настройка, чтобы приложение могло управлять фаерволом pf в 1 клик без пароля."
            ))
            .font(.caption)
            .foregroundStyle(.secondary)

            Button {
                store.runPrivilegedSetup()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "key.fill")
                    Text(L("One-Click Setup (Admin Password)", "Настроить в 1 клик (пароль macOS)"))
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 3)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(store.isBusy)

            HStack(spacing: 8) {
                Button {
                    store.copySetupCommand()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: store.copiedSetupCmd ? "checkmark" : "doc.on.doc")
                        Text(store.copiedSetupCmd
                             ? L("Copied", "Скопировано")
                             : L("Copy Terminal Command", "Команда для терминала"))
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button(L("Recheck", "Проверить")) {
                    store.refresh()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(12)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color.orange.opacity(0.35), lineWidth: 1)
        )
    }

    private var statusColor: Color {
        switch store.stateKind {
        case .on: return .green
        case .off: return .secondary
        case .partial, .needsSetup: return .orange
        case .loading: return .accentColor
        }
    }

    private var statusSymbol: String {
        switch store.stateKind {
        case .on: return "lock.shield.fill"
        case .off: return "shield.slash"
        case .partial, .needsSetup: return "exclamationmark.shield.fill"
        case .loading: return "shield"
        }
    }

    private var statusTitle: String {
        switch store.stateKind {
        case .on: return L("Kill Switch Active", "Kill Switch включён")
        case .off: return L("Kill Switch Off", "Kill Switch выключен")
        case .partial: return L("Partially Active", "Включён частично")
        case .needsSetup: return L("One-Time Setup Required", "Нужна разовая настройка")
        case .loading: return L("Checking Status…", "Проверка статуса…")
        }
    }

    private var statusSubtitle: String {
        switch store.stateKind {
        case .on: return L("All non-VPN & non-LAN traffic is blocked by pf", "Весь трафик вне VPN и LAN заблокирован ядром pf")
        case .off: return L("Normal mode (only client-level protection active)", "Обычный режим (активна только защита VPN-клиента)")
        case .partial: return L("pf rules partially loaded — click Enable to repair", "Правила pf загружены не полностью — нажмите «Включить»")
        case .needsSetup: return L("Install the root-owned helper once to enable 1-click control", "Установите защищённый sudoers-хелпер один раз")
        case .loading: return L("Inspecting kernel pf state…", "Читаю состояние фаервола pf…")
        }
    }

    private var pfBadgeText: String {
        switch store.stateKind {
        case .on: return "LOCKED"
        case .off: return "OFF"
        case .partial: return "PARTIAL"
        case .needsSetup: return "SETUP"
        case .loading: return "…"
        }
    }
}

struct ShareConfigMenu: View {
    @ObservedObject var store: KillSwitchStore
    let items: [ShareableConfigItem]
    let compact: Bool

    var body: some View {
        Menu {
            ForEach(items) { item in
                Button {
                    store.shareFile(item.url)
                } label: {
                    Label(item.title, systemImage: item.icon)
                }
            }
            Divider()
            Button {
                store.revealShareFolderInFinder()
            } label: {
                Label(L("Show in Finder", "Показать в Finder"), systemImage: "folder")
            }
        } label: {
            if compact {
                Image(systemName: "square.and.arrow.up")
            } else {
                HStack(spacing: 5) {
                    Image(systemName: "square.and.arrow.up")
                    Text(L("Share", "Поделиться"))
                }
            }
        }
        .menuStyle(.borderedButton)
        .fixedSize()
        .disabled(store.isBusy)
        .help(L(
            "Share VPN configs or iPhone backup via AirDrop, Mail, etc.",
            "Отправить конфиг или бэкап iPhone через AirDrop и др."
        ))
    }
}

struct DirectDomainsSheet: View {
    @ObservedObject var store: KillSwitchStore
    @Environment(\.dismiss) private var dismiss
    @State private var inputText: String = ""
    @State private var validationError: String? = nil
    @State private var expandedParents: Set<String> = []

    private struct DomainGroup: Identifiable {
        var id: String { entry.domain }
        let entry: DirectDomainEntry
        let children: [DirectDomainEntry]
    }

    private var groupedDomains: [DomainGroup] {
        let all = store.directDomains
        let domainSet = Set(all.map { $0.domain })
        var childrenMap: [String: [DirectDomainEntry]] = [:]
        var topLevel: [DirectDomainEntry] = []
        for entry in all {
            if let root = KillSwitchStore.resolvedRootParent(for: entry, in: all, domainSet: domainSet) {
                childrenMap[root, default: []].append(entry)
            } else {
                topLevel.append(entry)
            }
        }
        return topLevel.map { DomainGroup(entry: $0, children: childrenMap[$0.domain] ?? []) }
    }

    private var inputParts: (domainPart: String, note: String?) {
        if let hashRange = inputText.range(of: " #") {
            let d = String(inputText[..<hashRange.lowerBound])
            let n = String(inputText[hashRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
            return (d, n.isEmpty ? nil : n)
        }
        return (inputText, nil)
    }

    private var parsedInput: String? {
        KillSwitchStore.normalizeDomain(inputParts.domainPart)
    }

    private var suggestedRoot: String? {
        guard let d = parsedInput else { return nil }
        return KillSwitchStore.rootDomainIfSubdomain(d)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L("Direct Domains (Bypass VPN)", "Исключения доменов (DIRECT)"))
                        .font(.headline)
                    Text(store.directDomainsDisplayPath)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                let shareItems = store.availableShareItems
                if !shareItems.isEmpty {
                    ShareConfigMenu(store: store, items: shareItems, compact: true)
                }
                Button(L("Done", "Готово")) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
            }

            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L("Pre-dial DNS Bridge (Fast CDN)", "DNS-мост для Direct (быстрый CDN)"))
                        .font(.caption)
                        .fontWeight(.semibold)
                    Text(L(
                        "Syncs rotating CDN IPs to pf before connect (127.0.0.1:10535)",
                        "Добавляет IP динамических CDN в pf до подключения (127.0.0.1:10535)"
                    ))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { store.dnsBridgeEnabled },
                    set: { val in store.setDnsBridgeEnabled(val) }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
            )

            HStack(spacing: 8) {
                TextField(L("example.com", "sberbank.ru"), text: $inputText)
                    .textFieldStyle(.roundedBorder)
                    .disabled(store.isBusy)
                    .onSubmit {
                        submitDefault()
                    }
                Button(L("Add", "Добавить")) {
                    submitDefault()
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy || inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let sub = parsedInput, let root = suggestedRoot {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L(
                        "Subdomain detected — choose scope:",
                        "Обнаружен поддомен — выберите охват:"
                    ))
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                    HStack(spacing: 6) {
                        Button {
                            submitSpecific(root, note: inputParts.note)
                        } label: {
                            Text(L("\(root) (+ all subdomains)", "\(root) (+ все поддомены)"))
                                .font(.caption)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(store.isBusy)

                        Button {
                            submitSpecific(sub, note: inputParts.note)
                        } label: {
                            Text(L("Only \(sub)", "Только \(sub)"))
                                .font(.caption)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.isBusy)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            if let verr = validationError {
                Text(verr)
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            if store.isBusy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(store.busyLabel)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else if let notice = store.directNotice {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.caption)
                    Text(notice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
            }

            if store.directDomains.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "globe")
                        .font(.title2)
                        .foregroundStyle(.tertiary)
                    Text(L("No direct domains yet", "Пока нет исключений"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text(L(
                        "Domains added here bypass VPN and are synced to pf <vpn_direct> automatically.",
                        "Добавленные домены идут напрямую (DIRECT) и автоматически попадают в pf."
                    ))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(16)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            } else {
                ScrollView {
                    let groups = groupedDomains
                    LazyVStack(spacing: 0) {
                        ForEach(groups) { group in
                            let entry = group.entry
                            let children = group.children
                            let isExpanded = expandedParents.contains(entry.domain)

                            HStack(spacing: 8) {
                                Toggle("", isOn: Binding(
                                    get: { entry.enabled },
                                    set: { val in
                                        store.setDirectDomainEnabled(
                                            entry.domain,
                                            enabled: val,
                                            includeChildren: !children.isEmpty
                                        )
                                    }
                                ))
                                .labelsHidden()
                                .toggleStyle(.switch)
                                .controlSize(.mini)
                                .disabled(store.isBusy)

                                Text(entry.domain)
                                    .font(.system(.subheadline, design: .monospaced))
                                    .foregroundStyle(entry.enabled ? .primary : .tertiary)
                                    .strikethrough(!entry.enabled)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .layoutPriority(1)

                                if !children.isEmpty {
                                    let activeChildren = children.filter { $0.enabled }.count
                                    let badgeText = activeChildren == children.count
                                        ? "+\(children.count)"
                                        : "+\(activeChildren)/\(children.count)"
                                    Button {
                                        withAnimation(.easeInOut(duration: 0.16)) {
                                            if isExpanded {
                                                expandedParents.remove(entry.domain)
                                            } else {
                                                expandedParents.insert(entry.domain)
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 3) {
                                            Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                                .font(.system(size: 8, weight: .semibold))
                                            Text(badgeText)
                                                .font(.caption2)
                                                .fontWeight(.medium)
                                        }
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.secondary.opacity(0.14), in: Capsule())
                                    }
                                    .buttonStyle(.plain)
                                    .help(L(
                                        isExpanded ? "Hide related domains" : "Show \(children.count) related domain(s)",
                                        isExpanded ? "Скрыть доп. домены" : "Показать доп. домены (\(children.count))"
                                    ))
                                } else if let note = entry.note, !note.isEmpty {
                                    Text(note)
                                        .font(.caption2)
                                        .foregroundStyle(entry.enabled ? .secondary : .tertiary)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.12), in: Capsule())
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                        .help(note)
                                }

                                Spacer()
                                Button {
                                    store.removeDirectDomain(entry.domain)
                                } label: {
                                    Image(systemName: "trash")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help(L("Remove \(entry.domain)", "Удалить \(entry.domain)"))
                                .disabled(store.isBusy)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            .contextMenu {
                                if children.isEmpty {
                                    let otherParents = groups.map { $0.entry.domain }.filter { $0 != entry.domain }
                                    if !otherParents.isEmpty {
                                        Menu(L("Move under…", "Переместить в группу…")) {
                                            ForEach(otherParents, id: \.self) { p in
                                                Button(p) {
                                                    expandedParents.insert(p)
                                                    store.setDirectDomainParent(entry.domain, parent: p)
                                                }
                                            }
                                        }
                                    }
                                    if entry.note != nil {
                                        Button(L("Clear note", "Убрать пометку")) {
                                            store.setDirectDomainParent(entry.domain, parent: nil)
                                        }
                                    }
                                }
                            }

                            if isExpanded && !children.isEmpty {
                                VStack(spacing: 0) {
                                    ForEach(children) { child in
                                        Divider().padding(.leading, 28)
                                        HStack(spacing: 7) {
                                            Image(systemName: "arrow.turn.down.right")
                                                .font(.system(size: 9))
                                                .foregroundStyle(.tertiary)
                                            Toggle("", isOn: Binding(
                                                get: { child.enabled },
                                                set: { val in store.setDirectDomainEnabled(child.domain, enabled: val) }
                                            ))
                                            .labelsHidden()
                                            .toggleStyle(.switch)
                                            .controlSize(.mini)
                                            .disabled(store.isBusy)

                                            Text(child.domain)
                                                .font(.system(.caption, design: .monospaced))
                                                .foregroundStyle(child.enabled ? .secondary : .tertiary)
                                                .strikethrough(!child.enabled)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                            Spacer()
                                            Button {
                                                store.removeDirectDomain(child.domain)
                                            } label: {
                                                Image(systemName: "trash")
                                                    .font(.caption2)
                                                    .foregroundStyle(.tertiary)
                                            }
                                            .buttonStyle(.plain)
                                            .help(L("Remove \(child.domain)", "Удалить \(child.domain)"))
                                            .disabled(store.isBusy)
                                        }
                                        .padding(.leading, 22)
                                        .padding(.trailing, 10)
                                        .padding(.vertical, 5)
                                        .contextMenu {
                                            Button(L("Move to top level", "Вынести отдельно")) {
                                                store.setDirectDomainParent(child.domain, parent: nil)
                                            }
                                            let otherParents = groups.map { $0.entry.domain }.filter { $0 != entry.domain && $0 != child.domain }
                                            if !otherParents.isEmpty {
                                                Menu(L("Move under…", "Переместить в группу…")) {
                                                    ForEach(otherParents, id: \.self) { p in
                                                        Button(p) {
                                                            expandedParents.insert(p)
                                                            store.setDirectDomainParent(child.domain, parent: p)
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                .background(Color.secondary.opacity(0.05))
                            }

                            if group.id != groups.last?.id {
                                Divider().padding(.leading, 10)
                            }
                        }
                    }
                }
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
                )
            }

            if !store.suggestions.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Image(systemName: "sparkles")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        Text(L("Timed out over VPN (add to Direct?)", "Подвисали через VPN (добавить в Direct?)"))
                            .font(.caption)
                            .fontWeight(.semibold)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            store.clearAllSuggestions()
                        } label: {
                            Text(L("Clear", "Очистить"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(L(
                            "Clear list & collect fresh timeouts starting now",
                            "Очистить список и собирать новые таймауты с чистого листа"
                        ))
                        Button {
                            store.scanVpnTimeoutSuggestions()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(L("Rescan Clash log", "Пересканировать лог Clash"))
                    }

                    let parentChoices = groupedDomains.map { $0.entry.domain }
                    ScrollView {
                        LazyVStack(spacing: 4) {
                            ForEach(store.suggestions) { item in
                                HStack(spacing: 6) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 5) {
                                            Text(item.rootDomain)
                                                .font(.system(.caption, design: .monospaced))
                                                .fontWeight(.semibold)
                                                .lineLimit(1)
                                                .layoutPriority(1)
                                            if let rel = item.relatedDomain {
                                                Text("≈ \(rel)")
                                                    .font(.caption2)
                                                    .foregroundStyle(.orange)
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1)
                                                    .background(Color.orange.opacity(0.14), in: Capsule())
                                                    .lineLimit(1)
                                                    .truncationMode(.tail)
                                                    .help(L("Likely loaded while visiting \(rel)", "Вероятно, подгружается со страницы \(rel)"))
                                            }
                                        }
                                        Text(suggestionSubtitle(item))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                    Spacer()
                                    Button(L("Add", "Добавить")) {
                                        let note = item.relatedDomain.map { "from \($0)" }
                                        if let rel = item.relatedDomain {
                                            expandedParents.insert(rel)
                                        }
                                        submitSpecific(item.rootDomain, note: note)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                    .disabled(store.isBusy)

                                    if !parentChoices.isEmpty {
                                        Menu {
                                            Button(L("Add standalone (no group)", "Добавить отдельно (без группы)")) {
                                                submitSpecific(item.rootDomain, note: nil)
                                            }
                                            Divider()
                                            ForEach(parentChoices, id: \.self) { parent in
                                                Button(L("Under \(parent)", "В группу \(parent)")) {
                                                    expandedParents.insert(parent)
                                                    submitSpecific(item.rootDomain, note: "from \(parent)")
                                                }
                                            }
                                        } label: {
                                            Image(systemName: "chevron.down")
                                                .font(.system(size: 9, weight: .semibold))
                                        }
                                        .menuStyle(.borderlessButton)
                                        .menuIndicator(.hidden)
                                        .fixedSize()
                                        .disabled(store.isBusy)
                                        .help(L("Choose parent group…", "Выбрать группу…"))
                                    }

                                    Button {
                                        store.dismissSuggestion(item.rootDomain)
                                    } label: {
                                        Image(systemName: "xmark")
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                    .buttonStyle(.plain)
                                    .help(L("Dismiss forever", "Скрыть навсегда"))
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                            }
                        }
                    }
                    .frame(maxHeight: 118)
                }
            }
        }
        .padding(16)
        .frame(width: 410, height: store.suggestions.isEmpty ? 410 : 525)
    }

    private func suggestionSubtitle(_ item: DirectSuggestion) -> String {
        var parts: [String] = []
        if item.sampleHost != item.rootDomain {
            parts.append(item.sampleHost)
        }
        if let b = item.browserName {
            parts.append(b)
        }
        if let t = item.lastTime {
            parts.append(t)
        }
        parts.append("\(item.count)×")
        return parts.joined(separator: " • ")
    }

    private func submitDefault() {
        // When a subdomain is pasted (e.g. hd.kinopoisk.ru), Enter/Add defaults to root domain (+ all subdomains).
        let target = suggestedRoot ?? inputParts.domainPart
        submitSpecific(target, note: inputParts.note)
    }

    private func submitSpecific(_ value: String, note: String? = nil) {
        validationError = store.addDirectDomain(value, note: note)
        if validationError == nil {
            inputText = ""
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    let store = KillSwitchStore()
    var window: NSWindow?
    var statusItem: NSStatusItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        setupMainMenu()

        let hosting = NSHostingController(rootView: ContentView(store: store))
        if #available(macOS 13.0, *) {
            hosting.sizingOptions = [.preferredContentSize]
        }
        let win = NSWindow(contentViewController: hosting)
        win.title = "VPN Kill Switch"
        win.styleMask = [.titled, .closable, .miniaturizable]
        win.isReleasedWhenClosed = false
        win.delegate = self
        win.center()
        win.setFrameAutosaveName("VPNKillSwitchMainWindow")
        self.window = win

        store.onStateChange = { [weak self] in
            self?.syncChrome()
        }

        syncChrome()
        store.startObserving()
        showWindow()
    }

    func applicationWillTerminate(_ notification: Notification) {
        store.stopObserving()
    }

    func menuWillOpen(_ menu: NSMenu) {
        if !store.isBusy {
            store.refresh(silent: true)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWindow()
        return true
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        store.refresh(silent: true)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: L("Hide Window", "Скрыть окно"), action: #selector(hideWindowAction), keyEquivalent: "w")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: L("Quit VPN Kill Switch", "Закрыть VPN Kill Switch"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        // Standard Edit menu so Cmd+C / Cmd+V / Cmd+X / Cmd+A / Cmd+Z work natively in TextFields
        let editItem = NSMenuItem()
        mainMenu.addItem(editItem)
        let editMenu = NSMenu(title: L("Edit", "Правка"))
        editMenu.addItem(withTitle: L("Undo", "Отменить"), action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = NSMenuItem(title: L("Redo", "Повторить"), action: Selector(("redo:")), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: L("Cut", "Вырезать"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: L("Copy", "Копировать"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: L("Paste", "Вставить"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: L("Select All", "Выбрать всё"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu

        NSApp.mainMenu = mainMenu
    }

    @objc private func hideWindowAction() {
        window?.orderOut(nil)
    }

    @objc private func showWindow() {
        guard let win = window else { return }
        NSApp.activate(ignoringOtherApps: true)
        win.makeKeyAndOrderFront(nil)
    }

    @objc private func menuToggleAction() {
        store.toggleKillSwitch()
    }

    @objc private func menuSyncAction() {
        store.syncServers()
    }

    @objc private func menuQuitAction() {
        NSApp.terminate(nil)
    }

    private func syncChrome() {
        switch store.stateKind {
        case .on:
            NSApp.applicationIconImage = makeAppIconImage(state: .on)
        case .off:
            NSApp.applicationIconImage = makeAppIconImage(state: .off)
        default:
            NSApp.applicationIconImage = makeAppIconImage(state: .setup)
        }

        if store.showMenubarIcon {
            if statusItem == nil {
                statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            }
            updateStatusItem()
        } else if let item = statusItem {
            NSStatusBar.system.removeStatusItem(item)
            statusItem = nil
        }
    }

    private func updateStatusItem() {
        guard let item = statusItem else { return }
        if let btn = item.button {
            let symName: String
            switch store.stateKind {
            case .on: symName = "lock.shield.fill"
            case .off: symName = "shield.slash"
            case .partial, .needsSetup: symName = "exclamationmark.shield"
            case .loading: symName = "shield"
            }
            if let img = NSImage(systemSymbolName: symName, accessibilityDescription: "VPN Kill Switch") {
                img.isTemplate = true
                btn.image = img
            }
            btn.toolTip = store.stateKind == .on
                ? L("VPN Kill Switch: LOCKED", "VPN Kill Switch: ВКЛЮЧЁН")
                : L("VPN Kill Switch: OFF", "VPN Kill Switch: ВЫКЛЮЧЕН")
        }

        let menu = NSMenu()
        let titleText: String
        switch store.stateKind {
        case .on: titleText = L("🟢 Kill Switch: LOCKED (\(store.displayIPCount))", "🟢 Kill Switch: ВКЛЮЧЁН (\(store.displayIPCount))")
        case .off: titleText = L("⚪️ Kill Switch: OFF", "⚪️ Kill Switch: ВЫКЛЮЧЕН")
        case .partial: titleText = L("🟡 Kill Switch: PARTIAL", "🟡 Kill Switch: ЧАСТИЧНО")
        case .needsSetup: titleText = L("⚠️ One-time setup required", "⚠️ Нужна разовая настройка")
        case .loading: titleText = L("Checking status…", "Проверка статуса…")
        }
        let statusEntry = NSMenuItem(title: titleText, action: nil, keyEquivalent: "")
        statusEntry.isEnabled = false
        menu.addItem(statusEntry)

        let tunEntry = NSMenuItem(title: "VPN: \(store.displayTun)", action: nil, keyEquivalent: "")
        tunEntry.isEnabled = false
        menu.addItem(tunEntry)

        menu.addItem(NSMenuItem.separator())

        if store.stateKind != .needsSetup {
            let toggleTitle = store.isBusy
                ? store.busyLabel
                : (store.stateKind == .on
                   ? L("Disable Kill Switch", "Выключить Kill Switch")
                   : L("Enable Kill Switch", "Включить Kill Switch"))
            let toggleItem = NSMenuItem(title: toggleTitle, action: #selector(menuToggleAction), keyEquivalent: "")
            toggleItem.target = self
            toggleItem.isEnabled = !store.isBusy
            menu.addItem(toggleItem)

            let syncItem = NSMenuItem(title: L("Sync Server IPs", "Обновить IP серверов (Sync)"), action: #selector(menuSyncAction), keyEquivalent: "")
            syncItem.target = self
            syncItem.isEnabled = !store.isBusy
            menu.addItem(syncItem)

            menu.addItem(NSMenuItem.separator())
        }

        let openItem = NSMenuItem(title: L("Open Window", "Открыть окно"), action: #selector(showWindow), keyEquivalent: "")
        openItem.target = self
        menu.addItem(openItem)

        let quitItem = NSMenuItem(title: L("Quit UI (pf unchanged)", "Закрыть UI (pf не меняется)"), action: #selector(menuQuitAction), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        menu.delegate = self
        item.menu = menu
    }
}

#if TESTING
AppLogicTests.runAll()
#else
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
#endif
