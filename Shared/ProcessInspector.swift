import CryptoKit
import Darwin
import Foundation
import Security

public enum ProcessInspector {
    private static let csPlatformBinary: UInt32 = 0x0400_0000
    private static let csAdHoc: UInt32 = 0x0000_0002

    /// Audit-token keyed cache of resolved ProcessIdentity values.
    /// Each 32-byte `audit_token_t` includes the kernel's monotonic `pidversion`,
    /// so PID reuse produces a distinct key and cannot spoof a cached entry.
    private struct CacheKey: Hashable {
        let auditToken: Data
        let responsibleToken: Data?
    }

    private struct CacheEntry {
        let identity: ProcessIdentity
        let expiresAt: CFAbsoluteTime
    }

    private static let cacheLock = NSLock()
    private static var identityCache: [CacheKey: CacheEntry] = [:]
    private static let cacheTTLSeconds: CFAbsoluteTime = 120.0
    private static let maxCacheEntries = 1024

    private struct BinaryHashCacheKey: Hashable {
        let dev: dev_t
        let ino: ino_t
        let mtimeSec: Int
        let mtimeNsec: Int
        let size: off_t
    }
    private static let hashCacheLock = NSLock()
    private static var binaryHashCache: [BinaryHashCacheKey: String] = [:]
    private static let maxHashCacheEntries = 1024

    public static func clearCache() {
        cacheLock.lock()
        identityCache.removeAll(keepingCapacity: false)
        cacheLock.unlock()
        hashCacheLock.lock()
        binaryHashCache.removeAll(keepingCapacity: false)
        hashCacheLock.unlock()
    }

    /// Resolves an audit token (from NEFilterFlow or NEAppProxyFlow) into a rich ProcessIdentity.
    public static func inspect(auditTokenData: Data?, responsibleTokenData: Data? = nil) -> ProcessIdentity {
        guard let tokenData = auditTokenData,
              tokenData.count == MemoryLayout<audit_token_t>.size else {
            return ProcessIdentity(pid: -1, path: "<unknown>", name: "unknown")
        }

        let normalizedResp: Data?
        if let respData = responsibleTokenData,
           respData != tokenData,
           respData.count == MemoryLayout<audit_token_t>.size {
            normalizedResp = respData
        } else {
            normalizedResp = nil
        }

        let cacheKey = CacheKey(auditToken: tokenData, responsibleToken: normalizedResp)
        let now = CFAbsoluteTimeGetCurrent()

        cacheLock.lock()
        if let cached = identityCache[cacheKey] {
            if cached.expiresAt > now {
                cacheLock.unlock()
                return cached.identity
            }
            identityCache.removeValue(forKey: cacheKey)
        }
        cacheLock.unlock()

        let token: audit_token_t = tokenData.withUnsafeBytes { raw in
            raw.load(as: audit_token_t.self)
        }
        let pid = audit_token_to_pid(token)
        let uid = audit_token_to_euid(token)
        let resolvedPath = pathForPID(pid)
        let path = resolvedPath ?? "<pid:\(pid)>"
        let name = URL(fileURLWithPath: path).lastPathComponent

        let parentPID = parentPIDForPID(pid)
        let parentPath = parentPID.flatMap { pathForPID($0) }
        let parentName = parentPath.map { URL(fileURLWithPath: $0).lastPathComponent }
        let ancestry = ancestryForPID(pid)

        var responsiblePath: String?
        if let respData = normalizedResp {
            let respToken: audit_token_t = respData.withUnsafeBytes { $0.load(as: audit_token_t.self) }
            let respPID = audit_token_to_pid(respToken)
            responsiblePath = pathForPID(respPID)
        }

        let codeSign = signingInfo(forAuditTokenData: tokenData)
        let rawCmd = commandLineForPID(pid)
        let cmdLine = rawCmd.map { redactSensitiveCommandLine($0) }
        let sha256 = resolvedPath.flatMap { cachedBinarySHA256(forPath: $0) }

        let identity = ProcessIdentity(
            pid: pid,
            path: path,
            name: name,
            bundleID: codeSign.bundleID,
            signingID: codeSign.signingID,
            teamID: codeSign.teamID,
            isPlatformBinary: codeSign.isPlatformBinary,
            isAdHocSigned: codeSign.isAdHocSigned,
            parentPID: parentPID,
            parentPath: parentPath,
            parentName: parentName,
            responsiblePath: responsiblePath,
            commandLine: cmdLine,
            uid: uid,
            ancestry: ancestry.isEmpty ? nil : ancestry,
            binarySHA256: sha256
        )

        // Only cache live processes whose path resolved cleanly.
        if pid > 0, resolvedPath != nil {
            cacheLock.lock()
            if identityCache.count >= maxCacheEntries {
                identityCache = identityCache.filter { $0.value.expiresAt > now }
                if identityCache.count >= maxCacheEntries {
                    let dropCount = maxCacheEntries / 2
                    let oldestKeys = identityCache.sorted { $0.value.expiresAt < $1.value.expiresAt }
                        .prefix(dropCount)
                        .map(\.key)
                    for key in oldestKeys {
                        identityCache.removeValue(forKey: key)
                    }
                }
            }
            identityCache[cacheKey] = CacheEntry(identity: identity, expiresAt: now + cacheTTLSeconds)
            cacheLock.unlock()
        }

        return identity
    }

    /// Inspects a binary file on disk for the `snatch_inspect_process` MCP tool.
    public static func inspectBinaryOnDisk(path: String) -> BinaryInspectionResult {
        let fm = FileManager.default
        guard fm.fileExists(atPath: path) else {
            return BinaryInspectionResult(path: path, exists: false, error: "File does not exist")
        }
        // Hashing must never run on devices/FIFOs/sockets: /dev/zero would stream
        // forever and /dev/stdin would block. Only regular files are inspectable.
        let attributes = try? fm.attributesOfItem(atPath: path)
        guard attributes?[.type] as? FileAttributeType == .typeRegular else {
            return BinaryInspectionResult(path: path, exists: true, error: "Not a regular file")
        }
        // Bound the read: a multi-GB regular file (e.g. a sparse image) would
        // otherwise be hashed to completion on the caller's thread.
        if let size = (attributes?[.size] as? NSNumber)?.int64Value,
           size > SharedConstants.maxBinaryInspectBytes {
            return BinaryInspectionResult(path: path, exists: true, error: "File too large to inspect (\(size) bytes)")
        }

        let url = URL(fileURLWithPath: path)
        let sha256 = computeSHA256(url: url)

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return BinaryInspectionResult(
                path: path,
                exists: true,
                sha256: sha256,
                error: "SecStaticCodeCreateWithPath failed: \(createStatus)"
            )
        }

        let validSig = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil) == errSecSuccess

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return BinaryInspectionResult(
                path: path,
                exists: true,
                validSignature: validSig,
                sha256: sha256
            )
        }

        let parsed = parseSigningDictionary(info)
        var entitlementKeys: [String] = []
        if let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
            entitlementKeys = entitlements.keys.sorted()
        }

        return BinaryInspectionResult(
            path: path,
            exists: true,
            signingID: parsed.signingID,
            teamID: parsed.teamID,
            bundleID: parsed.bundleID,
            isPlatformBinary: parsed.isPlatformBinary,
            isAdHocSigned: parsed.isAdHocSigned,
            validSignature: validSig,
            sha256: sha256,
            entitlementKeys: entitlementKeys
        )
    }

    // MARK: - Helpers

    private struct SigningSummary {
        var signingID: String?
        var teamID: String?
        var bundleID: String?
        var isPlatformBinary = false
        var isAdHocSigned = false
    }

    private static func signingInfo(forAuditTokenData tokenData: Data) -> SigningSummary {
        let attributes: [String: Any] = [kSecGuestAttributeAudit as String: tokenData]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
              let guestCode = code else {
            return SigningSummary()
        }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(guestCode, [], &staticCode) == errSecSuccess,
              let resolvedStaticCode = staticCode else {
            return SigningSummary()
        }

        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(resolvedStaticCode, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return SigningSummary()
        }
        return parseSigningDictionary(info)
    }

    private static func parseSigningDictionary(_ info: [String: Any]) -> SigningSummary {
        var result = SigningSummary()
        result.signingID = info[kSecCodeInfoIdentifier as String] as? String
        result.teamID = info[kSecCodeInfoTeamIdentifier as String] as? String

        if let plist = info[kSecCodeInfoPList as String] as? [String: Any] {
            result.bundleID = plist[kCFBundleIdentifierKey as String] as? String
        }
        if let rawFlags = info[kSecCodeInfoFlags as String] as? UInt32 {
            result.isAdHocSigned = (rawFlags & csAdHoc) != 0
        }
        if let statusFlags = info[kSecCodeInfoStatus as String] as? UInt32 {
            result.isPlatformBinary = (statusFlags & csPlatformBinary) != 0
        }
        // Fallback check for Apple binaries inspected statically on disk
        if !result.isPlatformBinary,
           result.teamID == nil,
           let signingID = result.signingID,
           signingID.hasPrefix("com.apple.") {
            if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certs.isEmpty {
                result.isPlatformBinary = true
            }
        }
        return result
    }

    public static func pathForPID(_ pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private static func parentPIDForPID(_ pid: Int32) -> Int32? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size, info.pbi_ppid > 0 else { return nil }
        return Int32(info.pbi_ppid)
    }

    /// Walks `ppid` up to launchd (max 8 hops) and returns process names ordered root-first,
    /// e.g. `["launchd", "Terminal", "zsh", "npm", "node"]`.
    public static func ancestryForPID(_ pid: Int32, maxDepth: Int = 8) -> [String] {
        guard pid > 1 else { return [] }
        var chain: [String] = []
        var visited = Set<Int32>([pid])
        var cursor = parentPIDForPID(pid)
        for _ in 0..<maxDepth {
            guard let current = cursor, current > 0, !visited.contains(current) else { break }
            visited.insert(current)
            if let p = pathForPID(current) {
                chain.append(URL(fileURLWithPath: p).lastPathComponent)
            } else if current == 1 {
                chain.append("launchd")
            } else {
                chain.append("pid:\(current)")
            }
            if current == 1 { break }
            cursor = parentPIDForPID(current)
        }
        return chain.reversed()
    }

    /// Fast stat-keyed SHA-256 cache for hot-path binary tamper/drift detection.
    /// Skips non-regular files and binaries larger than `maxHotPathBinaryHashBytes`.
    public static func cachedBinarySHA256(forPath path: String) -> String? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard st.st_size > 0 && Int64(st.st_size) <= SharedConstants.maxHotPathBinaryHashBytes else {
            return nil
        }

        let key = BinaryHashCacheKey(
            dev: st.st_dev,
            ino: st.st_ino,
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec,
            size: st.st_size
        )

        hashCacheLock.lock()
        if let cached = binaryHashCache[key] {
            hashCacheLock.unlock()
            return cached
        }
        hashCacheLock.unlock()

        guard let digest = computeSHA256(url: URL(fileURLWithPath: path)) else { return nil }

        hashCacheLock.lock()
        if binaryHashCache.count >= maxHashCacheEntries {
            binaryHashCache.removeAll(keepingCapacity: true)
        }
        binaryHashCache[key] = digest
        hashCacheLock.unlock()
        return digest
    }

    /// Redacts obvious bearer tokens, API keys, passwords, and basic-auth credentials from argv
    /// before storing in persistent telemetry so secrets do not end up in agent query outputs.
    public static func redactSensitiveCommandLine(_ cmd: String) -> String {
        var out = cmd

        // 1. Basic-auth URLs: scheme://user:pass@host -> scheme://user:<redacted>@host
        if let regex = try? NSRegularExpression(pattern: "([a-zA-Z][a-zA-Z0-9+.-]*://[^\\s:@/]+:)([^\\s@/]+)(@)", options: []) {
            let range = NSRange(out.startIndex..., in: out)
            out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: "$1<redacted>$3")
        }

        // 2. Bearer / Basic auth tokens: "Bearer xyz..." -> "Bearer <redacted>"
        if let regex = try? NSRegularExpression(pattern: "(?i)\\b(Bearer|Basic)\\s+([A-Za-z0-9._~+/=-]{8,})", options: []) {
            let range = NSRange(out.startIndex..., in: out)
            out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: "$1 <redacted>")
        }

        // 3. Flag/env assignments containing secret keywords: --token=abc, API_KEY=xyz, -p secret
        if let regex = try? NSRegularExpression(
            pattern: "(?i)((?:--?(?:token|api[-_]?key|secret|password|passwd|auth|bearer|private[-_]?key)|[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|AUTH_KEY)))(?:=|\\s+)([^\\s\"']+|\"[^\"]*\"|'[^']*')",
            options: []
        ) {
            let range = NSRange(out.startIndex..., in: out)
            out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: "$1=<redacted>")
        }

        // 4. Known provider key prefixes (sk-..., ghp_..., xoxb-..., etc.)
        if let regex = try? NSRegularExpression(pattern: "\\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16})\\b", options: []) {
            let range = NSRange(out.startIndex..., in: out)
            out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: "<redacted>")
        }

        return out
    }

    /// Enumerates live TCP LISTEN and bound UDP sockets across visible processes on the Mac
    /// (for security sweeps to identify exposed services, backdoors, or unsigned listeners).
    public static func inspectListeningSockets(includeLoopback: Bool = false) -> [ListeningSocketInfo] {
        let countGuess = proc_listallpids(nil, 0)
        guard countGuess > 0 else { return [] }
        let capacity = Int(countGuess) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return [] }
        let pidCount = Int(bytesWritten) / MemoryLayout<pid_t>.stride

        var results: [ListeningSocketInfo] = []
        var seenKeys = Set<String>()
        var staticSignCache: [String: SigningSummary] = [:]

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0 else { continue }
            let fdBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard fdBytes > 0 else { continue }
            let fdCount = Int(fdBytes) / MemoryLayout<proc_fdinfo>.stride
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
            let actualBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, fdBytes)
            guard actualBytes > 0 else { continue }
            let actualCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.stride

            var bsdInfo = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            let hasBSD = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize) == bsdSize
            let uid: UInt32? = hasBSD ? bsdInfo.pbi_uid : nil

            var cachedProcPath: String?
            var resolvedProc = false

            for fdIdx in 0..<actualCount {
                let fd = fds[fdIdx]
                guard fd.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }
                var si = socket_fdinfo()
                let siSize = Int32(MemoryLayout<socket_fdinfo>.size)
                let ret = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, siSize)
                guard ret == siSize else { continue }

                let family = si.psi.soi_family
                guard family == AF_INET || family == AF_INET6 else { continue }

                let protoName: String
                let ini: in_sockinfo
                if si.psi.soi_kind == SOCKINFO_TCP {
                    // Only TCP sockets in LISTEN state (TSI_S_LISTEN == 1)
                    guard si.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN else { continue }
                    protoName = "tcp"
                    ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
                } else if si.psi.soi_kind == SOCKINFO_IN {
                    // Bound UDP socket with non-zero local port and no connected peer
                    guard si.psi.soi_protocol == IPPROTO_UDP else { continue }
                    ini = si.psi.soi_proto.pri_in
                    let fport = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                    guard fport == 0 else { continue }
                    protoName = "udp"
                } else {
                    continue
                }

                let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
                guard localPort > 0 else { continue }

                let localAddr: String
                let isWildcard: Bool
                if family == AF_INET {
                    var v4 = ini.insi_laddr.ina_46.i46a_addr4
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    localAddr = inet_ntop(AF_INET, &v4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil
                        ? String(cString: buf)
                        : "0.0.0.0"
                    isWildcard = (localAddr == "0.0.0.0")
                } else {
                    var v6 = ini.insi_laddr.ina_6
                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    localAddr = inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil
                        ? String(cString: buf)
                        : "::"
                    isWildcard = (localAddr == "::")
                }

                let isLoopback = !isWildcard && RuleEngine.isLoopbackIP(localAddr)
                if isLoopback && !includeLoopback { continue }

                let dedupKey = "\(pid)|\(protoName)|\(localAddr)|\(localPort)"
                guard seenKeys.insert(dedupKey).inserted else { continue }

                if !resolvedProc {
                    cachedProcPath = pathForPID(pid)
                    resolvedProc = true
                }
                let procPath = cachedProcPath ?? "<pid:\(pid)>"
                let procName = URL(fileURLWithPath: procPath).lastPathComponent

                let sign: SigningSummary
                if let existing = staticSignCache[procPath] {
                    sign = existing
                } else if let p = cachedProcPath {
                    let s = staticSigningInfo(forPath: p)
                    staticSignCache[procPath] = s
                    sign = s
                } else {
                    sign = SigningSummary()
                }

                results.append(ListeningSocketInfo(
                    pid: pid,
                    processName: procName,
                    processPath: procPath,
                    signingID: sign.signingID,
                    teamID: sign.teamID,
                    isPlatformBinary: sign.isPlatformBinary,
                    isAdHocSigned: sign.isAdHocSigned,
                    uid: uid,
                    networkProtocol: protoName,
                    localAddress: localAddr,
                    localPort: localPort,
                    isLoopback: isLoopback,
                    isWildcardBind: isWildcard
                ))
            }
        }

        return results.sorted {
            if $0.isWildcardBind != $1.isWildcardBind { return $0.isWildcardBind }
            if $0.localPort != $1.localPort { return $0.localPort < $1.localPort }
            return $0.processName < $1.processName
        }
    }

    private static func staticSigningInfo(forPath path: String) -> SigningSummary {
        let url = URL(fileURLWithPath: path)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return SigningSummary()
        }
        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, flags, &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any] else {
            return SigningSummary()
        }
        return parseSigningDictionary(info)
    }

    /// Extracts the enclosing `.../Pine.app/` bundle prefix when `path` lives inside a
    /// `Pine.app` bundle (installed or dev build). Never matches other `.app` bundles
    /// such as Terminal.app or Cursor.app.
    public static func pineAppBundlePrefix(forPath path: String) -> String? {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        var built = ""
        for (idx, comp) in components.enumerated() {
            if idx == 0 && comp.isEmpty {
                built = ""
                continue
            }
            built += "/\(comp)"
            if comp.lowercased() == "pine.app", idx + 1 < components.count {
                return built + "/"
            }
        }
        return nil
    }

    /// Returns true if an executable path (and optional argv string) belongs to a
    /// running Pine app or Pine daemon (`pine service` / `pine start`).
    public static func isPineProcess(path: String, commandLine: String?) -> Bool {
        if pineAppBundlePrefix(forPath: path) != nil {
            return true
        }
        let base = URL(fileURLWithPath: path).lastPathComponent.lowercased()
        if base == "pine" {
            return true
        }
        guard base == "node" || base == "bun" || base == "tsx",
              let commandLine, !commandLine.isEmpty else {
            return false
        }
        let tokens = commandLine.split(whereSeparator: \.isWhitespace).map(String.init)
        var hasPineEntrypoint = false
        var hasDaemonSubcommand = false
        for token in tokens {
            let lower = token.lowercased()
            let last = URL(fileURLWithPath: token).lastPathComponent.lowercased()
            if last == "pine" || last == "pine.js" || last == "pine.mjs" || last == "pine.cjs" {
                hasPineEntrypoint = true
            } else if lower == "service" || lower == "start" || lower == "daemon" {
                hasDaemonSubcommand = true
            }
        }
        return hasPineEntrypoint && hasDaemonSubcommand
    }

    /// Checks running local processes for a Pine app bundle or headless Pine CLI daemon.
    /// Designed to be called off the main thread on popover open / mode switch.
    public static func isPineDaemonRunning() -> Bool {
        let countGuess = proc_listallpids(nil, 0)
        guard countGuess > 0 else { return false }
        let capacity = Int(countGuess) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return false }
        let pidCount = Int(bytesWritten) / MemoryLayout<pid_t>.stride
        let selfPID = getpid()

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0, pid != selfPID else { continue }
            guard let path = pathForPID(pid) else { continue }
            if pineAppBundlePrefix(forPath: path) != nil {
                return true
            }
            let base = URL(fileURLWithPath: path).lastPathComponent.lowercased()
            if base == "pine" {
                return true
            }
            if base == "node" || base == "bun" || base == "tsx" {
                if isPineProcess(path: path, commandLine: commandLineForPID(pid)) {
                    return true
                }
            }
        }
        return false
    }

    /// Resolves the kernel PID of the local process owning an IPv4 loopback TCP socket
    /// (`127.0.0.1:clientPort -> 127.0.0.1:serverPort`). Called only after Bearer token
    /// authentication succeeds on `LocalHTTPServer`, never on the per-packet hot path.
    public static func findLoopbackTCPClientPID(clientPort: UInt16, serverPort: UInt16) -> Int32? {
        let countGuess = proc_listallpids(nil, 0)
        guard countGuess > 0 else { return nil }
        let capacity = Int(countGuess) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return nil }
        let pidCount = Int(bytesWritten) / MemoryLayout<pid_t>.stride
        let selfPID = getpid()
        let loopbackBE = UInt32(0x7F00_0001).bigEndian

        for idx in 0..<pidCount {
            let pid = pids[idx]
            guard pid > 0, pid != selfPID else { continue }
            let fdBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard fdBytes > 0 else { continue }
            let fdCount = Int(fdBytes) / MemoryLayout<proc_fdinfo>.stride
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
            let actualBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, fdBytes)
            guard actualBytes > 0 else { continue }
            let actualCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.stride

            for fdIdx in 0..<actualCount {
                let fd = fds[fdIdx]
                guard fd.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }
                var si = socket_fdinfo()
                let siSize = Int32(MemoryLayout<socket_fdinfo>.size)
                let ret = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, siSize)
                guard ret == siSize,
                      si.psi.soi_family == AF_INET,
                      si.psi.soi_kind == SOCKINFO_TCP else {
                    continue
                }
                let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
                let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))
                let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                guard localPort == clientPort, remotePort == serverPort else { continue }
                if ini.insi_laddr.ina_46.i46a_addr4.s_addr == loopbackBE
                    && ini.insi_faddr.ina_46.i46a_addr4.s_addr == loopbackBE {
                    return pid
                }
            }
        }
        return nil
    }

    /// Builds a `ControlPlaneIdentity` for authenticated Pine client PIDs, including any
    /// enclosing `Pine.app/` bundle found along each client's process ancestry.
    public static func controlPlaneIdentity(forPeerPIDs peerPIDs: [Int32]) -> ControlPlaneIdentity {
        var pidSet = Set<Int32>()
        var prefixSet = Set<String>()

        for pid in peerPIDs where pid > 0 {
            pidSet.insert(pid)
            var cursor: Int32? = pid
            var visited = Set<Int32>()
            for _ in 0..<8 {
                guard let current = cursor, current > 1, !visited.contains(current) else { break }
                visited.insert(current)
                if let path = pathForPID(current), let prefix = pineAppBundlePrefix(forPath: path) {
                    prefixSet.insert(prefix)
                }
                cursor = parentPIDForPID(current)
            }
        }

        return ControlPlaneIdentity(
            pids: pidSet.sorted(),
            appPrefixes: prefixSet.sorted()
        )
    }

    /// Reads argv via KERN_PROCARGS2 (clipped to 512 chars) so interpreters like node/python
    /// can be identified accurately (and Pine's own daemon is never deadlocked).
    public static func commandLineForPID(_ pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
            return nil
        }
        let cappedSize = min(size, 16_384)
        var buffer = [UInt8](repeating: 0, count: cappedSize)
        var outSize = cappedSize
        guard sysctl(&mib, 3, &buffer, &outSize, nil, 0) == 0, outSize > MemoryLayout<Int32>.size else {
            return nil
        }

        let argc: Int32 = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        guard argc > 0 && argc < 256 else { return nil }

        var idx = MemoryLayout<Int32>.size
        // Skip exec_path
        while idx < outSize && buffer[idx] != 0 { idx += 1 }
        // Skip trailing NUL padding after exec_path
        while idx < outSize && buffer[idx] == 0 { idx += 1 }

        var args: [String] = []
        args.reserveCapacity(Int(min(argc, 16)))
        var totalChars = 0

        for _ in 0..<argc {
            guard idx < outSize else { break }
            let start = idx
            while idx < outSize && buffer[idx] != 0 { idx += 1 }
            if idx > start, let arg = String(bytes: buffer[start..<idx], encoding: .utf8) {
                args.append(arg)
                totalChars += arg.count + 1
                if totalChars >= 512 { break }
            }
            idx += 1
        }

        guard !args.isEmpty else { return nil }
        let joined = args.joined(separator: " ")
        return joined.count > 512 ? String(joined.prefix(512)) : joined
    }

    private static func computeSHA256(url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = handle.readData(ofLength: 65_536)
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
