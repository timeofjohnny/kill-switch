import Foundation

enum AppLogicTests {
    private static var passed = 0
    private static var failed = 0

    private static func expect(_ cond: Bool, _ msg: String, line: Int = #line) {
        if cond {
            passed += 1
        } else {
            failed += 1
            fputs("  [FAIL] line \(line): \(msg)\n", stderr)
        }
    }

    static func runAll() {
        testNormalizeDomain()
        testRootDomainIfSubdomain()
        testSplitDomainAndNote()
        testParentGroupingAndCycleSafety()
        testLogParsingAndSuggestionFiltering()
        testPrivacyNeverSuggestGuard()
        testDiscoverShareableFiles()

        print("Swift app logic tests: \(passed) passed, \(failed) failed.")
        if failed > 0 { exit(1) }
    }

    private static func testNormalizeDomain() {
        expect(KillSwitchStore.normalizeDomain("https://hd.example.com/film/123?ref=1") == "hd.example.com", "URL normalize")
        expect(KillSwitchStore.normalizeDomain("*.cdn.example.org") == "cdn.example.org", "wildcard strip")
        expect(KillSwitchStore.normalizeDomain("+.example.org") == "example.org", "mihomo +. strip")
        expect(KillSwitchStore.normalizeDomain("www.example.com") == "example.com", "www strip")
        expect(KillSwitchStore.normalizeDomain("  EXAMPLE.COM.  ") == "example.com", "case/dot trim")
        expect(KillSwitchStore.normalizeDomain("not-a-domain") == nil, "reject no dot")
        expect(KillSwitchStore.normalizeDomain("a..b.com") == nil, "reject double dot")
        expect(KillSwitchStore.normalizeDomain("bad host.com") == nil, "reject whitespace")
    }

    private static func testRootDomainIfSubdomain() {
        expect(KillSwitchStore.rootDomainIfSubdomain("hd.example.com") == "example.com", "standard subdomain")
        expect(KillSwitchStore.rootDomainIfSubdomain("a.b.example.com") == "example.com", "deep subdomain")
        expect(KillSwitchStore.rootDomainIfSubdomain("example.com") == nil, "root returns nil")
        // Public Suffix List multi-part zones
        expect(KillSwitchStore.rootDomainIfSubdomain("lkip2.nalog.gov.ru") == "nalog.gov.ru", "gov.ru 3-level root")
        expect(KillSwitchStore.rootDomainIfSubdomain("nalog.gov.ru") == nil, "nalog.gov.ru is already root")
        expect(KillSwitchStore.rootDomainIfSubdomain("app.portal.co.uk") == "portal.co.uk", "co.uk 3-level root")
        expect(KillSwitchStore.rootDomainIfSubdomain("portal.co.uk") == nil, "portal.co.uk is already root")
    }

    private static func testSplitDomainAndNote() {
        let a = KillSwitchStore.splitDomainAndNote("cdn.example.net  # from example.com")
        expect(a.domain == "cdn.example.net" && a.note == "from example.com", "split inline note")

        let b = KillSwitchStore.splitDomainAndNote("example.com")
        expect(b.domain == "example.com" && b.note == nil, "split without note")

        let c = KillSwitchStore.splitDomainAndNote("example.com #   ")
        expect(c.domain == "example.com" && c.note == nil, "empty comment -> nil note")
    }

    private static func testParentGroupingAndCycleSafety() {
        let entries = [
            DirectDomainEntry(domain: "shop.example", enabled: true, note: nil),
            DirectDomainEntry(domain: "cdn.shop.net", enabled: true, note: "from shop.example"),
            DirectDomainEntry(domain: "img.shop.net", enabled: true, note: "from cdn.shop.net"),
            DirectDomainEntry(domain: "orphan.net", enabled: true, note: "from deleted.example"),
            DirectDomainEntry(domain: "cycle-a.test", enabled: true, note: "from cycle-b.test"),
            DirectDomainEntry(domain: "cycle-b.test", enabled: true, note: "from cycle-a.test"),
        ]
        let set = Set(entries.map { $0.domain })

        expect(entries[1].parentDomain == "shop.example", "parentDomain parses 'from '")
        expect(KillSwitchStore.resolvedRootParent(for: entries[0], in: entries, domainSet: set) == nil, "root has nil parent")
        expect(KillSwitchStore.resolvedRootParent(for: entries[1], in: entries, domainSet: set) == "shop.example", "direct child")
        expect(KillSwitchStore.resolvedRootParent(for: entries[2], in: entries, domainSet: set) == "shop.example", "transitive chain resolves to root")
        expect(KillSwitchStore.resolvedRootParent(for: entries[3], in: entries, domainSet: set) == nil, "deleted parent promotes to top level")
        // Cycle must terminate cleanly without hanging
        _ = KillSwitchStore.resolvedRootParent(for: entries[4], in: entries, domainSet: set)
        expect(true, "cycle terminated safely")
    }

    private static func testLogParsingAndSuggestionFiltering() {
        let chromeTimeout = "+0300 2026-12-18 16:43:37 warning  tunnel.go:665 [TCP] dial MainVPN (match Match/) 172.19.0.1:56227(Google Chrome Helper (Aperitif)) --> sub.media-cdn.example:443 error: dial tcp 93.184.216.34:443: context deadline exceeded"
        let parsed = KillSwitchStore.extractTimedOutBrowserHostAndApp(from: chromeTimeout)
        expect(parsed?.host == "sub.media-cdn.example" && parsed?.browser == "Chrome", "Chrome VPN timeout extracted")
        expect(KillSwitchStore.extractDialIP(from: chromeTimeout) == "93.184.216.34", "dial IP extracted")
        expect(KillSwitchStore.ipv4Prefix24("93.184.216.34") == "93.184.216", "/24 prefix extracted")
        let ts = KillSwitchStore.parseLogTimestamp(chromeTimeout)
        expect(ts?.hhmm == "16:43" && ts?.epoch != nil, "log timestamp + epoch parsed")

        // Non-browser background daemon MUST be ignored
        let daemonTimeout = "+0300 2026-12-18 16:43:37 warning  tunnel.go:665 [TCP] dial MainVPN (match Match/) 172.19.0.1:56228(my-bot-daemon) --> api.exchange.example:443 error: dial tcp 93.184.216.35:443: context deadline exceeded"
        expect(KillSwitchStore.extractTimedOutBrowserHostAndApp(from: daemonTimeout) == nil, "non-browser daemon ignored")

        // DIRECT warning MUST be ignored for VPN timeout suggestions
        let directLine = "+0300 2026-12-18 16:43:37 warning  tunnel.go:665 [TCP] dial DIRECT (match DomainSuffix/example.com) 172.19.0.1:56229(Google Chrome Helper) --> api.example.com:443 error: dial tcp 93.184.216.34:443: i/o timeout"
        expect(KillSwitchStore.extractTimedOutBrowserHostAndApp(from: directLine) == nil, "DIRECT line ignored")

        // DNS resolve failed MUST be ignored
        let dnsErr = "+0300 2026-12-18 16:43:37 warning  tunnel.go:665 [TCP] dial MainVPN (match Match/) 172.19.0.1:56230(Google Chrome Helper) --> broken.example:443 error: dns resolve failed: context deadline exceeded"
        expect(KillSwitchStore.extractTimedOutBrowserHostAndApp(from: dnsErr) == nil, "dns resolve failed ignored")
    }

    private static func testPrivacyNeverSuggestGuard() {
        for blocked in ["cloudflare.com", "google-analytics.com", "apple.com", "github.com", "tns-counter.ru", "yadro.ru", "sentry.io"] {
            expect(KillSwitchStore.neverSuggestRoots.contains(blocked), "neverSuggestRoots blocks \(blocked)")
        }
        for allowed in ["cdn-example.net", "media-shop.example", "bank-static.test"] {
            expect(!KillSwitchStore.neverSuggestRoots.contains(allowed), "neverSuggestRoots allows \(allowed)")
        }
    }

    private static func testDiscoverShareableFiles() {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("ks-share-test-\(UUID().uuidString)")
        let rulesDir = tmp.appendingPathComponent("rules")
        let directURL = rulesDir.appendingPathComponent("direct-domains.txt")
        defer { try? fm.removeItem(at: tmp) }

        // Empty directory -> empty list
        expect(KillSwitchStore.discoverShareableFiles(hubDir: tmp, directDomainsURL: directURL).isEmpty, "no files -> empty share list")

        try? fm.createDirectory(at: rulesDir, withIntermediateDirectories: true)
        fm.createFile(atPath: directURL.path, contents: Data("example.com\n".utf8))
        fm.createFile(atPath: tmp.appendingPathComponent("master-ios.yaml").path, contents: Data("mode: rule\n".utf8))
        fm.createFile(atPath: tmp.appendingPathComponent("clashmi-ios.backup.zip").path, contents: Data("PK".utf8))

        let items = KillSwitchStore.discoverShareableFiles(hubDir: tmp, directDomainsURL: directURL)
        expect(items.count == 3, "discovers exactly 3 existing shareable files")
        expect(items.first?.filename == "clashmi-ios.backup.zip", "iPhone backup appears first")
        expect(items[1].filename == "master-ios.yaml", "iPhone profile appears second")
        expect(items[2].filename == "direct-domains.txt", "direct domains file appears last")
    }
}
