import Foundation
import Darwin

// MARK: - CLI Arguments

struct Config {
    let username: String
    let userHome: String
    let port: UInt16
    let anchor: String
    let table: String
}

func parseConfig() -> Config {
    var username = ""
    var port: UInt16 = 10535
    var anchor = "com.killswitch.vpn"
    var table = "vpn_direct"

    let args = CommandLine.arguments
    var i = 1
    while i < args.count {
        switch args[i] {
        case "--user":
            if i + 1 < args.count { username = args[i + 1]; i += 1 }
        case "--port":
            if i + 1 < args.count, let p = UInt16(args[i + 1]) { port = p; i += 1 }
        case "--anchor":
            if i + 1 < args.count { anchor = args[i + 1]; i += 1 }
        case "--table":
            if i + 1 < args.count { table = args[i + 1]; i += 1 }
        default:
            break
        }
        i += 1
    }

    var home = FileManager.default.homeDirectoryForCurrentUser.path
    if !username.isEmpty, let pw = getpwnam(username), let dirPtr = pw.pointee.pw_dir {
        home = String(cString: dirPtr)
    } else if let sudoUser = ProcessInfo.processInfo.environment["SUDO_USER"],
              !sudoUser.isEmpty,
              let pw = getpwnam(sudoUser),
              let dirPtr = pw.pointee.pw_dir {
        username = sudoUser
        home = String(cString: dirPtr)
    }

    return Config(username: username, userHome: home, port: port, anchor: anchor, table: table)
}

// MARK: - Direct Domains Allowlist (Strictly Scoped)

final class DirectDomainAllowlist {
    private let lock = NSLock()
    private let paths: [String]
    private var mtimes: [String: TimeInterval] = [:]
    private var activeRoots: Set<String> = []

    init(userHome: String) {
        self.paths = [
            "\(userHome)/Library/Application Support/vpn-ks/direct-domains.txt",
            "\(userHome)/vpn-hub/rules/direct-domains.txt",
            "\(userHome)/vpn-hub/.generated/direct-domains-merged.txt",
        ]
        reloadIfNeeded(force: true)
    }

    func reloadIfNeeded(force: Bool = false) {
        lock.lock()
        defer { lock.unlock() }

        var changed = force
        for p in paths {
            var st = stat()
            let mt: TimeInterval = (stat(p, &st) == 0)
                ? TimeInterval(st.st_mtimespec.tv_sec) + TimeInterval(st.st_mtimespec.tv_nsec) / 1e9
                : -1
            if mtimes[p] != mt {
                mtimes[p] = mt
                changed = true
            }
        }
        guard changed else { return }

        var roots = Set<String>()
        for p in paths {
            guard let content = try? String(contentsOfFile: p, encoding: .utf8) else { continue }
            for rawLine in content.components(separatedBy: .newlines) {
                let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                let host = trimmed.split(separator: "#", maxSplits: 1).first.map(String.init)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                    .trimmingCharacters(in: CharacterSet(charactersIn: ".")) ?? ""
                if !host.isEmpty && host.contains(".") {
                    roots.insert(host)
                }
            }
        }
        activeRoots = roots
    }

    func matches(_ qname: String) -> Bool {
        reloadIfNeeded()
        let host = qname.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return false }
        lock.lock()
        let roots = activeRoots
        lock.unlock()
        if roots.contains(host) { return true }
        for r in roots {
            if host.hasSuffix("." + r) { return true }
        }
        return false
    }
}

// MARK: - PF Table Synchronizer (Synchronous, Bounded, Auto-Expiring)

final class PFTableUpdater {
    private let anchor: String
    private let table: String
    private let lock = NSLock()
    private var allowedTimestamps: [String: TimeInterval] = [:]
    private var lastExpireRun: TimeInterval = 0
    private var anchorWatchSource: DispatchSourceFileSystemObject?
    private var anchorWatchFD: Int32 = -1

    // Re-add an IP if it's older than 25 minutes; expire dynamic pf entries older than 60 minutes.
    private let cacheRefreshSeconds: TimeInterval = 1500
    private let pfExpireSeconds: Int = 3600
    private let expireIntervalSeconds: TimeInterval = 900

    init(anchor: String, table: String) {
        self.anchor = anchor
        self.table = table
        startAnchorWatcher()
    }

    /// Clears local IP cache whenever /etc/pf.anchors changes (vpn-ks on/off/direct-sync).
    private func startAnchorWatcher() {
        let fd = open("/etc/pf.anchors", O_EVTONLY)
        guard fd >= 0 else { return }
        anchorWatchFD = fd
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .attrib],
            queue: DispatchQueue.global(qos: .utility)
        )
        src.setEventHandler { [weak self] in
            self?.clearCache()
        }
        src.setCancelHandler { [weak self] in
            if let f = self?.anchorWatchFD, f >= 0 {
                close(f)
                self?.anchorWatchFD = -1
            }
        }
        src.resume()
        anchorWatchSource = src
    }

    func clearCache() {
        lock.lock()
        allowedTimestamps.removeAll()
        lock.unlock()
    }

    private func isAnchorFilePresent() -> Bool {
        FileManager.default.fileExists(atPath: "/etc/pf.anchors/\(anchor)")
    }

    /// Synchronously ensures every public IPv4 in `ips` is present in `pf` `<vpn_direct>` BEFORE returning.
    func allowSynchronously(_ ips: [String]) {
        guard !ips.isEmpty, isAnchorFilePresent() else { return }
        let now = Date().timeIntervalSince1970

        var toAdd: [String] = []
        var shouldExpire = false

        lock.lock()
        for ip in ips {
            if let ts = allowedTimestamps[ip], (now - ts) < cacheRefreshSeconds {
                continue
            }
            toAdd.append(ip)
        }
        if !toAdd.isEmpty && (now - lastExpireRun) >= expireIntervalSeconds {
            lastExpireRun = now
            shouldExpire = true
        }
        lock.unlock()

        guard !toAdd.isEmpty else { return }

        var args = ["-q", "-a", anchor, "-t", table, "-T", "add"]
        args.append(contentsOf: toAdd)
        if runPFCTL(args) == 0 {
            lock.lock()
            for ip in toAdd {
                allowedTimestamps[ip] = now
            }
            lock.unlock()
        }

        if shouldExpire {
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self = self else { return }
                _ = self.runPFCTL(["-q", "-a", self.anchor, "-t", self.table, "-T", "expire", String(self.pfExpireSeconds)])
                self.clearCache()
            }
        }
    }

    @discardableResult
    private func runPFCTL(_ arguments: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
        proc.arguments = arguments
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }
}

// MARK: - RFC 1035 DNS Wire Parser

struct DNSWire {
    /// Parses the first question QNAME from a DNS wire message.
    static func extractQuestionName(_ packet: Data) -> String? {
        guard packet.count >= 13 else { return nil }
        let qdcount = (UInt16(packet[4]) << 8) | UInt16(packet[5])
        guard qdcount >= 1 else { return nil }
        let bytes = [UInt8](packet)
        guard let (name, _) = readName(bytes: bytes, offset: 12, depth: 0) else { return nil }
        return name.lowercased()
    }

    /// Parses public non-private IPv4 A records from the Answer section of a DNS wire response.
    static func extractPublicIPv4Answers(_ packet: Data) -> [String] {
        guard packet.count >= 12 else { return [] }
        let bytes = [UInt8](packet)
        let qdcount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let ancount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard ancount > 0 else { return [] }

        var offset = 12
        for _ in 0..<qdcount {
            guard let (_, next) = readName(bytes: bytes, offset: offset, depth: 0) else { return [] }
            offset = next + 4 // QTYPE (2) + QCLASS (2)
            if offset > bytes.count { return [] }
        }

        var ips: [String] = []
        var seen = Set<String>()
        for _ in 0..<ancount {
            guard let (_, next) = readName(bytes: bytes, offset: offset, depth: 0) else { break }
            offset = next
            guard offset + 10 <= bytes.count else { break }
            let rtype = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
            let rclass = (UInt16(bytes[offset + 2]) << 8) | UInt16(bytes[offset + 3])
            let rdlen = Int((UInt16(bytes[offset + 8]) << 8) | UInt16(bytes[offset + 9]))
            offset += 10
            guard offset + rdlen <= bytes.count else { break }

            if rtype == 1 && rclass == 1 && rdlen == 4 {
                let a = bytes[offset], b = bytes[offset + 1], c = bytes[offset + 2], d = bytes[offset + 3]
                if isPublicSafeIPv4(a, b, c, d) {
                    let ip = "\(a).\(b).\(c).\(d)"
                    if !seen.contains(ip) {
                        seen.insert(ip)
                        ips.append(ip)
                    }
                }
            }
            offset += rdlen
        }
        return ips
    }

    private static func readName(bytes: [UInt8], offset start: Int, depth: Int) -> (String, Int)? {
        guard depth < 16, start < bytes.count else { return nil }
        var labels: [String] = []
        var idx = start
        var jumped = false
        var endOffset = start

        while idx < bytes.count {
            let len = bytes[idx]
            if len == 0 {
                if !jumped { endOffset = idx + 1 }
                return (labels.joined(separator: "."), endOffset)
            }
            if (len & 0xC0) == 0xC0 {
                guard idx + 1 < bytes.count else { return nil }
                let ptr = Int(((UInt16(len & 0x3F) << 8) | UInt16(bytes[idx + 1])))
                if !jumped { endOffset = idx + 2 }
                jumped = true
                guard let (tail, _) = readName(bytes: bytes, offset: ptr, depth: depth + 1) else { return nil }
                if !tail.isEmpty { labels.append(tail) }
                return (labels.joined(separator: "."), endOffset)
            }
            if (len & 0xC0) != 0 { return nil }
            let l = Int(len)
            guard idx + 1 + l <= bytes.count else { return nil }
            let slice = bytes[(idx + 1)..<(idx + 1 + l)]
            guard let label = String(bytes: slice, encoding: .ascii) else { return nil }
            labels.append(label)
            idx += 1 + l
        }
        return nil
    }

    private static func isPublicSafeIPv4(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> Bool {
        if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
        if a == 169 && b == 254 { return false }
        if a == 172 && (16...31).contains(b) { return false } // includes Clash Mi fake-ip 172.19.0.0/16
        if a == 192 && b == 168 { return false }
        if a == 100 && (64...127).contains(b) { return false } // CGNAT / Tailscale
        if a == 198 && (b == 18 || b == 19) { return false }  // Clash Verge fake-ip 198.18.0.0/15
        if a == 192 && b == 0 && c == 0 { return false }
        if a == 192 && b == 0 && c == 2 { return false }
        if a == 198 && b == 51 && c == 100 { return false }
        if a == 203 && b == 0 && c == 113 { return false }
        return true
    }

    /// Builds a minimal SERVFAIL response preserving TXID and Question if upstream DoH fails.
    static func buildServFail(for query: Data) -> Data? {
        guard query.count >= 12 else { return nil }
        var resp = Data(query.prefix(12))
        resp[2] = (query[2] & 0x01) | 0x80 // QR=1, preserve RD
        resp[3] = 0x82                     // RA=1, RCODE=2 (SERVFAIL)
        resp[6] = 0; resp[7] = 0           // ANCOUNT=0
        resp[8] = 0; resp[9] = 0           // NSCOUNT=0
        resp[10] = 0; resp[11] = 0         // ARCOUNT=0
        if query.count > 12 {
            // Preserve question section if valid
            let bytes = [UInt8](query)
            if let (_, qend) = readName(bytes: bytes, offset: 12, depth: 0), qend + 4 <= query.count {
                resp.append(query[12..<(qend + 4)])
            } else {
                resp[4] = 0; resp[5] = 0
            }
        }
        return resp
    }
}

// MARK: - Encrypted DoH Upstream Client (HTTP/2 Keep-Alive)

final class DoHForwarder {
    private let session: URLSession
    private let upstreams: [URL] = [
        URL(string: "https://1.1.1.1/dns-query")!,
        URL(string: "https://9.9.9.9/dns-query")!,
    ]

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 2.5
        cfg.timeoutIntervalForResource = 4.0
        cfg.httpMaximumConnectionsPerHost = 8
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        self.session = URLSession(configuration: cfg)
    }

    func forward(_ queryPacket: Data, completion: @escaping (Data?) -> Void) {
        tryUpstream(index: 0, query: queryPacket, completion: completion)
    }

    private func tryUpstream(index: Int, query: Data, completion: @escaping (Data?) -> Void) {
        guard index < upstreams.count else {
            completion(nil)
            return
        }
        var req = URLRequest(url: upstreams[index])
        req.httpMethod = "POST"
        req.httpBody = query
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")

        session.dataTask(with: req) { [weak self] data, response, error in
            if error == nil,
               let http = response as? HTTPURLResponse,
               http.statusCode == 200,
               let body = data,
               body.count >= 12 {
                completion(body)
            } else {
                self?.tryUpstream(index: index + 1, query: query, completion: completion)
            }
        }.resume()
    }
}

// MARK: - Loopback UDP + TCP DNS Server (127.0.0.1 only, Zero Idle CPU)

final class LocalDNSBridgeServer {
    private let config: Config
    private let allowlist: DirectDomainAllowlist
    private let pfUpdater: PFTableUpdater
    private let doh = DoHForwarder()
    private let workQueue = DispatchQueue(label: "com.killswitch.vpn.dns.work", qos: .userInitiated, attributes: .concurrent)
    private let ioQueue = DispatchQueue(label: "com.killswitch.vpn.dns.io", qos: .userInitiated)
    private var udpFD: Int32 = -1
    private var tcpFD: Int32 = -1
    private var udpSource: DispatchSourceRead?
    private var tcpSource: DispatchSourceRead?

    init(config: Config) {
        self.config = config
        self.allowlist = DirectDomainAllowlist(userHome: config.userHome)
        self.pfUpdater = PFTableUpdater(anchor: config.anchor, table: config.table)
    }

    func start() throws {
        try startUDP()
        try startTCP()
    }

    private func makeLoopbackAddr() -> sockaddr_in {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = config.port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        return addr
    }

    private func startUDP() throws {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = makeLoopbackAddr()
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let err = Int(errno)
            close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }

        udpFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        src.setEventHandler { [weak self] in
            self?.drainUDP()
        }
        src.resume()
        udpSource = src
    }

    private func drainUDP() {
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    recvfrom(udpFD, &buf, buf.count, 0, sa, &clientLen)
                }
            }
            if n <= 0 { break }
            let packet = Data(buf[0..<n])
            let dest = clientAddr
            let fd = udpFD
            handleQuery(packet) { resp in
                guard let resp = resp else { return }
                var d = dest
                resp.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    withUnsafePointer(to: &d) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            _ = sendto(fd, base, resp.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
            }
        }
    }

    private func startTCP() throws {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = makeLoopbackAddr()
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 64) == 0 else {
            let err = Int(errno)
            close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: err)
        }

        tcpFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        src.setEventHandler { [weak self] in
            self?.acceptTCP()
        }
        src.resume()
        tcpSource = src
    }

    private func acceptTCP() {
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    accept(tcpFD, sa, &clientLen)
                }
            }
            if cfd < 0 { break }
            // BSD accept() inherits O_NONBLOCK from listener; switch accepted client fd back to blocking with 3s timeout
            let cflags = fcntl(cfd, F_GETFL, 0)
            if cflags >= 0 {
                _ = fcntl(cfd, F_SETFL, cflags & ~O_NONBLOCK)
            }
            var tv = timeval(tv_sec: 3, tv_usec: 0)
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var noSig: Int32 = 1
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))

            workQueue.async { [weak self] in
                self?.serveTCPClient(cfd)
            }
        }
    }

    private func readExact(_ fd: Int32, count: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = recv(fd, &buf[got], count - got, 0)
            if n <= 0 { return nil }
            got += n
        }
        return Data(buf)
    }

    private func serveTCPClient(_ cfd: Int32) {
        defer { close(cfd) }
        guard let lenData = readExact(cfd, count: 2) else { return }
        let msgLen = Int((UInt16(lenData[0]) << 8) | UInt16(lenData[1]))
        guard msgLen >= 12 && msgLen <= 65535, let query = readExact(cfd, count: msgLen) else { return }

        let sem = DispatchSemaphore(value: 0)
        var replyData: Data? = nil
        handleQuery(query) { resp in
            replyData = resp
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5.0)
        guard let resp = replyData, resp.count <= 65535 else { return }
        var framed = Data(capacity: 2 + resp.count)
        framed.append(UInt8((resp.count >> 8) & 0xFF))
        framed.append(UInt8(resp.count & 0xFF))
        framed.append(resp)
        framed.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = send(cfd, base, framed.count, 0)
        }
    }

    private func handleQuery(_ query: Data, reply: @escaping (Data?) -> Void) {
        guard query.count >= 12 else {
            reply(nil)
            return
        }
        let qname = DNSWire.extractQuestionName(query)
        let isAllowedDirect = qname.map { allowlist.matches($0) } ?? false

        doh.forward(query) { [weak self] response in
            guard let self = self else {
                reply(response)
                return
            }
            guard var resp = response else {
                reply(DNSWire.buildServFail(for: query))
                return
            }
            // Guarantee response TXID matches query TXID
            resp[0] = query[0]
            resp[1] = query[1]
            let finalResp = resp
            // CRITICAL: Only inject returned public IPv4s into pf <vpn_direct> if qname strictly matches direct-domains.txt,
            // and do it SYNCHRONOUSLY before replying to Mihomo so TCP SYN #1 never races pf!
            if isAllowedDirect {
                let ips = DNSWire.extractPublicIPv4Answers(finalResp)
                if !ips.isEmpty {
                    self.workQueue.async {
                        self.pfUpdater.allowSynchronously(ips)
                        reply(finalResp)
                    }
                    return
                }
            }
            reply(finalResp)
        }
    }
}

// MARK: - Main

signal(SIGPIPE, SIG_IGN)
let cfg = parseConfig()
let server = LocalDNSBridgeServer(config: cfg)
do {
    try server.start()
    fputs("[OK] vpn-ks-dns listening on 127.0.0.1:\(cfg.port) (user=\(cfg.username), anchor=\(cfg.anchor))\n", stderr)
    fflush(stderr)
    dispatchMain()
} catch {
    fputs("[ERR] vpn-ks-dns failed to bind 127.0.0.1:\(cfg.port): \(error)\n", stderr)
    fflush(stderr)
    exit(1)
}
