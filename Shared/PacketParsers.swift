import CryptoKit
import Foundation

// MARK: - TLS ClientHello Parser (SNI + Version + ALPN + JA4)

public struct TLSClientHelloMetadata: Equatable, Sendable {
    public let sni: String?
    public let tlsVersion: String
    public let alpn: String?
    public let ja4: String
    public let cipherCount: Int
    public let hasECH: Bool
}

public enum TLSSNIParser {
    private static func isGREASE(_ value: UInt16) -> Bool {
        (value & 0x0f0f) == 0x0a0a && ((value >> 8) == (value & 0x00ff))
    }

    private static func versionCode(_ raw: UInt16) -> (ja4: String, display: String) {
        switch raw {
        case 0x0304: return ("13", "1.3")
        case 0x0303: return ("12", "1.2")
        case 0x0302: return ("11", "1.1")
        case 0x0301: return ("10", "1.0")
        case 0x0300: return ("s3", "SSL3")
        default: return ("00", String(format: "0x%04x", raw))
        }
    }

    private static func sha256Prefix12(_ input: String) -> String {
        guard !input.isEmpty else { return "000000000000" }
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.prefix(6).map { String(format: "%02x", $0) }.joined()
    }

    /// Parses full TLS ClientHello metadata (SNI, negotiated/advertised version, ALPN, ECH, and JA4 fingerprint).
    /// Returns nil cleanly if the data is not a TLS ClientHello or is truncated/malformed.
    public static func parseClientHello(from data: Data) -> TLSClientHelloMetadata? {
        let bytes = [UInt8](data)
        // Minimum TLS record header (5) + handshake header (4) + client version (2) + random (32) = 43 bytes
        guard bytes.count >= 43 else { return nil }

        // ContentType: Handshake (0x16)
        guard bytes[0] == 0x16 else { return nil }
        // TLS major version 0x03 (SSL 3.0 / TLS 1.0-1.3 record layer)
        guard bytes[1] == 0x03 else { return nil }

        let recordLength = Int(bytes[3]) << 8 | Int(bytes[4])
        let recordEnd = min(bytes.count, 5 + recordLength)
        guard recordEnd >= 9 else { return nil }

        // HandshakeType: ClientHello (0x01)
        var offset = 5
        guard bytes[offset] == 0x01 else { return nil }
        offset += 1

        let handshakeLength = (Int(bytes[offset]) << 16) | (Int(bytes[offset + 1]) << 8) | Int(bytes[offset + 2])
        offset += 3
        let handshakeEnd = min(recordEnd, offset + handshakeLength)

        guard offset + 34 <= handshakeEnd else { return nil }
        let legacyVersion = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
        // Skip ClientVersion (2) + Random (32)
        offset += 34
        guard offset < handshakeEnd else { return nil }

        // Session ID
        let sessionIDLen = Int(bytes[offset])
        offset += 1 + sessionIDLen
        guard offset + 2 <= handshakeEnd else { return nil }

        // Cipher Suites
        let cipherSuitesLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        guard offset + cipherSuitesLen <= handshakeEnd, cipherSuitesLen % 2 == 0 else { return nil }

        var ciphers: [UInt16] = []
        ciphers.reserveCapacity(cipherSuitesLen / 2)
        var cIdx = offset
        while cIdx + 2 <= offset + cipherSuitesLen {
            let cs = (UInt16(bytes[cIdx]) << 8) | UInt16(bytes[cIdx + 1])
            if !isGREASE(cs) {
                ciphers.append(cs)
            }
            cIdx += 2
        }
        offset += cipherSuitesLen
        guard offset + 1 <= handshakeEnd else { return nil }

        // Compression Methods
        let compressionLen = Int(bytes[offset])
        offset += 1 + compressionLen

        var sni: String?
        var alpn: String?
        var supportedMaxVersion: UInt16?
        var hasECH = false
        var allNonGreaseExtensions: [UInt16] = []
        var sigAlgs: [UInt16] = []

        if offset + 2 <= handshakeEnd {
            let extensionsLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            offset += 2
            let extensionsEnd = min(handshakeEnd, offset + extensionsLen)

            while offset + 4 <= extensionsEnd {
                let extType = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
                let extLen = (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
                offset += 4
                guard offset + extLen <= extensionsEnd else { break }

                if !isGREASE(extType) {
                    allNonGreaseExtensions.append(extType)
                }

                switch extType {
                case 0x0000: // server_name (SNI)
                    if extLen >= 2 {
                        let listLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                        var sniOffset = offset + 2
                        let listEnd = min(offset + extLen, sniOffset + listLen)
                        while sniOffset + 3 <= listEnd {
                            let nameType = bytes[sniOffset]
                            let nameLen = (Int(bytes[sniOffset + 1]) << 8) | Int(bytes[sniOffset + 2])
                            sniOffset += 3
                            guard sniOffset + nameLen <= listEnd else { break }
                            if nameType == 0x00, sni == nil {
                                let slice = bytes[sniOffset..<(sniOffset + nameLen)]
                                if let host = String(bytes: slice, encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines),
                                   !host.isEmpty {
                                    sni = host.lowercased()
                                }
                            }
                            sniOffset += nameLen
                        }
                    }

                case 0x0010: // ALPN
                    if extLen >= 3 {
                        let listLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                        let firstPos = offset + 2
                        let listEnd = min(offset + extLen, firstPos + listLen)
                        if firstPos < listEnd {
                            let protoLen = Int(bytes[firstPos])
                            if firstPos + 1 + protoLen <= listEnd, protoLen > 0 {
                                let slice = bytes[(firstPos + 1)..<(firstPos + 1 + protoLen)]
                                if let proto = String(bytes: slice, encoding: .ascii), !proto.isEmpty {
                                    alpn = proto
                                }
                            }
                        }
                    }

                case 0x002b: // supported_versions
                    if extLen >= 3 {
                        let listLen = Int(bytes[offset])
                        var vPos = offset + 1
                        let vEnd = min(offset + extLen, vPos + listLen)
                        while vPos + 2 <= vEnd {
                            let v = (UInt16(bytes[vPos]) << 8) | UInt16(bytes[vPos + 1])
                            if !isGREASE(v) {
                                if let cur = supportedMaxVersion {
                                    if v > cur { supportedMaxVersion = v }
                                } else {
                                    supportedMaxVersion = v
                                }
                            }
                            vPos += 2
                        }
                    }

                case 0x000d: // signature_algorithms
                    if extLen >= 2 {
                        let listLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                        var sPos = offset + 2
                        let sEnd = min(offset + extLen, sPos + listLen)
                        while sPos + 2 <= sEnd {
                            let alg = (UInt16(bytes[sPos]) << 8) | UInt16(bytes[sPos + 1])
                            sigAlgs.append(alg)
                            sPos += 2
                        }
                    }

                case 0xfe0d: // encrypted_client_hello (ECH)
                    hasECH = true

                default:
                    break
                }

                offset += extLen
            }
        }

        let effectiveVersion = supportedMaxVersion ?? legacyVersion
        let (ja4Ver, displayVer) = versionCode(effectiveVersion)
        let sniFlag = (sni != nil) ? "d" : "i"
        let cipherCountStr = String(format: "%02d", min(ciphers.count, 99))
        let extCountStr = String(format: "%02d", min(allNonGreaseExtensions.count, 99))
        let alpnTag: String = {
            guard let alpn, !alpn.isEmpty else { return "00" }
            let chars = Array(alpn)
            let first = chars.first!
            let last = chars.last!
            let ok = { (ch: Character) -> Bool in
                guard let ascii = ch.asciiValue else { return false }
                return (ascii >= 0x30 && ascii <= 0x39)
                    || (ascii >= 0x41 && ascii <= 0x5A)
                    || (ascii >= 0x61 && ascii <= 0x7A)
            }
            if ok(first) && ok(last) {
                return "\(first)\(last)"
            }
            let firstHex = String(format: "%02x", first.asciiValue ?? 0)
            let lastHex = String(format: "%02x", last.asciiValue ?? 0)
            return "\(firstHex.prefix(1))\(lastHex.suffix(1))"
        }()

        let ja4a = "t\(ja4Ver)\(sniFlag)\(cipherCountStr)\(extCountStr)\(alpnTag)"
        let sortedCiphers = ciphers.sorted().map { String(format: "%04x", $0) }.joined(separator: ",")
        let ja4b = sha256Prefix12(sortedCiphers)

        let filteredExts = allNonGreaseExtensions
            .filter { $0 != 0x0000 && $0 != 0x0010 }
            .sorted()
            .map { String(format: "%04x", $0) }
            .joined(separator: ",")
        let sigAlgStr = sigAlgs.map { String(format: "%04x", $0) }.joined(separator: ",")
        let extInput = sigAlgStr.isEmpty ? filteredExts : "\(filteredExts)_\(sigAlgStr)"
        let ja4c = sha256Prefix12(extInput)

        return TLSClientHelloMetadata(
            sni: sni,
            tlsVersion: displayVer,
            alpn: alpn,
            ja4: "\(ja4a)_\(ja4b)_\(ja4c)",
            cipherCount: ciphers.count,
            hasECH: hasECH
        )
    }

    /// Extracts the TLS Server Name Indication (SNI) hostname from an outbound TLS ClientHello record.
    /// Returns nil cleanly if the data is not a TLS ClientHello or is truncated/malformed.
    public static func extractSNI(from data: Data) -> String? {
        parseClientHello(from: data)?.sni
    }
}

// MARK: - HTTP Request Metadata Parser (Query-Stripped, Secret-Safe)

public struct HTTPRequestMetadata: Equatable, Sendable {
    public let host: String?
    public let method: String
    /// Request path with query string and fragment stripped (never stores URL tokens/secrets).
    public let path: String
    public let userAgent: String?
    public let contentLength: Int64?
}

public enum HTTPHostParser {
    private static let methods = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]

    /// Parses safe metadata (method, query-stripped path, Host, User-Agent, Content-Length) from
    /// a plaintext HTTP/1.x request head. Explicitly ignores Authorization, Cookie, and body bytes.
    public static func parseRequest(from data: Data) -> HTTPRequestMetadata? {
        let prefixCount = min(data.count, 4096)
        guard prefixCount >= 12,
              let text = String(data: data.prefix(prefixCount), encoding: .utf8) ?? String(data: data.prefix(prefixCount), encoding: .isoLatin1) else {
            return nil
        }

        guard let matchedMethod = methods.first(where: { text.hasPrefix($0) }) else {
            return nil
        }

        let lines = text.split(maxSplits: 40, omittingEmptySubsequences: false, whereSeparator: { $0.isNewline })
        guard let requestLine = lines.first else { return nil }
        let reqParts = requestLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard reqParts.count >= 2 else { return nil }

        let method = matchedMethod.trimmingCharacters(in: .whitespaces)
        var rawPath = String(reqParts[1])
        if let qIdx = rawPath.firstIndex(of: "?") {
            rawPath = String(rawPath[..<qIdx])
        }
        if let hIdx = rawPath.firstIndex(of: "#") {
            rawPath = String(rawPath[..<hIdx])
        }
        if rawPath.count > 256 {
            rawPath = String(rawPath.prefix(256))
        }

        var host: String?
        var userAgent: String?
        var contentLength: Int64?

        for line in lines.dropFirst() {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { break }
            let lower = trimmed.lowercased()
            if lower.hasPrefix("host:") {
                var value = trimmed.dropFirst(5).trimmingCharacters(in: .whitespaces)
                if value.hasPrefix("[") {
                    if let closeBracket = value.firstIndex(of: "]") {
                        value = String(value[value.index(after: value.startIndex)..<closeBracket])
                    }
                } else if let colon = value.firstIndex(of: ":") {
                    value = String(value[..<colon])
                }
                if !value.isEmpty {
                    host = value.lowercased()
                }
            } else if lower.hasPrefix("user-agent:") {
                let ua = trimmed.dropFirst(11).trimmingCharacters(in: .whitespaces)
                if !ua.isEmpty {
                    userAgent = ua.count > 160 ? String(ua.prefix(160)) : ua
                }
            } else if lower.hasPrefix("content-length:") {
                let clStr = trimmed.dropFirst(15).trimmingCharacters(in: .whitespaces)
                contentLength = Int64(clStr)
            }
        }

        return HTTPRequestMetadata(
            host: host,
            method: method,
            path: rawPath,
            userAgent: userAgent,
            contentLength: contentLength
        )
    }

    /// Extracts the hostname from a plaintext HTTP/1.x request's `Host:` header (stripping any `:port`).
    public static func extractHost(from data: Data) -> String? {
        parseRequest(from: data)?.host
    }
}

// MARK: - Lightweight Protocol Fingerprinter (Metadata Only, Zero Payload Storage)

public struct ProtocolFingerprint: Equatable, Sendable {
    public var hostname: String?
    public var hostnameSource: String?
    public var protocolHint: String?
    public var protocolBanner: String?
    public var tls: TLSClientHelloMetadata?
    public var http: HTTPRequestMetadata?

    public init(
        hostname: String? = nil,
        hostnameSource: String? = nil,
        protocolHint: String? = nil,
        protocolBanner: String? = nil,
        tls: TLSClientHelloMetadata? = nil,
        http: HTTPRequestMetadata? = nil
    ) {
        self.hostname = hostname
        self.hostnameSource = hostnameSource
        self.protocolHint = protocolHint
        self.protocolBanner = protocolBanner
        self.tls = tls
        self.http = http
    }
}

public enum ProtocolFingerprinter {
    /// Inspects the first outbound peeked bytes for safe protocol metadata (TLS JA4/SNI/ALPN,
    /// plaintext HTTP method/path/UA, or lightweight non-TLS protocol tag + safe banner).
    public static func inspect(_ data: Data) -> ProtocolFingerprint {
        guard !data.isEmpty else { return ProtocolFingerprint() }

        if let tls = TLSSNIParser.parseClientHello(from: data) {
            return ProtocolFingerprint(
                hostname: tls.sni,
                hostnameSource: tls.sni != nil ? "tls_sni" : nil,
                protocolHint: "tls",
                tls: tls
            )
        }

        if let http = HTTPHostParser.parseRequest(from: data) {
            return ProtocolFingerprint(
                hostname: http.host,
                hostnameSource: http.host != nil ? "http_host" : nil,
                protocolHint: "http",
                http: http
            )
        }

        let prefix = data.prefix(64)
        if let ascii = String(data: prefix, encoding: .ascii) {
            let firstLine = ascii.split(whereSeparator: { $0 == "\r" || $0 == "\n" }).first.map(String.init) ?? ascii
            let cleanBanner = String(firstLine.filter { $0.asciiValue.map { $0 >= 0x20 && $0 <= 0x7E } ?? false }.prefix(64))
            if cleanBanner.hasPrefix("SSH-") {
                return ProtocolFingerprint(protocolHint: "ssh", protocolBanner: cleanBanner)
            }
            if cleanBanner.hasPrefix("PRI * HTTP/2.0") {
                return ProtocolFingerprint(protocolHint: "http2_cleartext")
            }
            if cleanBanner.hasPrefix("EHLO ") || cleanBanner.hasPrefix("HELO ") || cleanBanner.hasPrefix("MAIL FROM:") {
                return ProtocolFingerprint(protocolHint: "smtp")
            }
        }

        let bytes = [UInt8](prefix)
        if bytes.count >= 3 && bytes[0] == 0x05 && bytes[1] >= 1 && bytes[1] <= 4 && bytes.count >= Int(bytes[1]) + 2 {
            return ProtocolFingerprint(protocolHint: "socks5")
        }
        if bytes.count >= 8 && bytes[0] == 0x04 && (bytes[1] == 0x01 || bytes[1] == 0x02) {
            return ProtocolFingerprint(protocolHint: "socks4")
        }
        if bytes.count >= 4 && bytes[0] == 0x03 && bytes[1] == 0x00 {
            return ProtocolFingerprint(protocolHint: "rdp_tpkt")
        }

        return ProtocolFingerprint(protocolHint: "unknown_binary")
    }
}

// MARK: - RFC 1035 DNS Wire Parser & Synthesizer

public struct DNSQuestion: Equatable, Sendable {
    public let txID: UInt16
    public let domain: String
    public let qtype: UInt16
    public let qclass: UInt16

    public var qtypeName: String {
        switch qtype {
        case 1: return "A"
        case 2: return "NS"
        case 5: return "CNAME"
        case 6: return "SOA"
        case 12: return "PTR"
        case 15: return "MX"
        case 16: return "TXT"
        case 28: return "AAAA"
        case 33: return "SRV"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        default: return "TYPE\(qtype)"
        }
    }
}

public struct DNSAnswerRecord: Equatable, Sendable {
    public let domain: String
    public let ip: String
    public let ttl: UInt32
}

public struct DNSResponseMetadata: Equatable, Sendable {
    public let rcode: UInt8
    public let rcodeName: String
    public let answers: [DNSAnswerRecord]
    public let cnames: [String]
    public let minTTL: UInt32?
}

public struct DNSDomainMetrics: Equatable, Sendable {
    public let subdomainEntropy: Double
    public let maxLabelLength: Int
    public let labelCount: Int

    /// Computes Shannon entropy (bits/char) over the subdomain prefix (labels left of the
    /// registrable domain, or the leftmost label for 2-label domains) plus label metrics
    /// for detecting DNS tunneling and DGA domains.
    public static func analyze(_ domain: String) -> DNSDomainMetrics {
        let clean = RuleEngine.normalizeDomain(domain)
        guard !clean.isEmpty else {
            return DNSDomainMetrics(subdomainEntropy: 0, maxLabelLength: 0, labelCount: 0)
        }
        let labels = clean.split(separator: ".").map(String.init)
        let labelCount = labels.count
        let maxLabelLen = labels.map(\.count).max() ?? 0

        let reg = RuleEngine.registrableDomainName(for: clean)
        let targetForEntropy: String
        if clean.count > reg.count && clean.hasSuffix(".\(reg)") {
            targetForEntropy = String(clean.dropLast(reg.count + 1))
        } else if let first = labels.first {
            targetForEntropy = first
        } else {
            targetForEntropy = clean
        }

        let entropy = shannonEntropy(targetForEntropy)
        return DNSDomainMetrics(
            subdomainEntropy: (entropy * 1000).rounded() / 1000,
            maxLabelLength: maxLabelLen,
            labelCount: labelCount
        )
    }

    public static func shannonEntropy(_ s: String) -> Double {
        let chars = Array(s.filter { $0 != "." })
        guard chars.count > 1 else { return 0.0 }
        var counts: [Character: Int] = [:]
        for ch in chars {
            counts[ch, default: 0] += 1
        }
        let total = Double(chars.count)
        var h = 0.0
        for count in counts.values {
            let p = Double(count) / total
            h -= p * log2(p)
        }
        return h
    }
}

public enum DNSWireParser {
    public static func rcodeName(for code: UInt8) -> String {
        switch code {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        default: return "RCODE\(code)"
        }
    }

    /// Parses full DNS response metadata: RCODE, A/AAAA answers, CNAME targets, and minimum TTL.
    public static func parseResponse(from data: Data) -> DNSResponseMetadata? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }

        let rcode = bytes[3] & 0x0F
        let qdcount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let ancount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))

        var offset = 12
        var primaryQueryDomain: String?

        for idx in 0..<qdcount {
            guard let (qname, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 4 <= bytes.count else {
                return DNSResponseMetadata(
                    rcode: rcode,
                    rcodeName: rcodeName(for: rcode),
                    answers: [],
                    cnames: [],
                    minTTL: nil
                )
            }
            if idx == 0 {
                primaryQueryDomain = qname.lowercased()
            }
            offset = next + 4
        }

        var answers: [DNSAnswerRecord] = []
        var cnames: [String] = []
        var minTTL: UInt32?

        for _ in 0..<ancount {
            guard let (rrName, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 10 <= bytes.count else {
                break
            }
            let rtype = (UInt16(bytes[next]) << 8) | UInt16(bytes[next + 1])
            let ttl = (UInt32(bytes[next + 4]) << 24)
                | (UInt32(bytes[next + 5]) << 16)
                | (UInt32(bytes[next + 6]) << 8)
                | UInt32(bytes[next + 7])
            let rdlength = Int((UInt16(bytes[next + 8]) << 8) | UInt16(bytes[next + 9]))
            let rdataStart = next + 10
            guard rdataStart + rdlength <= bytes.count else { break }

            if let cur = minTTL {
                if ttl < cur { minTTL = ttl }
            } else {
                minTTL = ttl
            }

            let effectiveDomain = primaryQueryDomain ?? rrName.lowercased()
            if rtype == 1 && rdlength == 4 {
                let ip = "\(bytes[rdataStart]).\(bytes[rdataStart + 1]).\(bytes[rdataStart + 2]).\(bytes[rdataStart + 3])"
                answers.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
            } else if rtype == 28 && rdlength == 16 {
                var addr = in6_addr()
                withUnsafeMutableBytes(of: &addr) { dst in
                    for i in 0..<16 {
                        dst[i] = bytes[rdataStart + i]
                    }
                }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    answers.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
                }
            } else if rtype == 5 { // CNAME
                if let (cname, _) = readDomainName(bytes: bytes, startOffset: rdataStart) {
                    let cleanCName = cname.lowercased()
                    if !cleanCName.isEmpty && !cnames.contains(cleanCName) {
                        cnames.append(cleanCName)
                    }
                }
            }
            offset = rdataStart + rdlength
        }

        return DNSResponseMetadata(
            rcode: rcode,
            rcodeName: rcodeName(for: rcode),
            answers: answers,
            cnames: cnames,
            minTTL: minTTL
        )
    }

    /// Parses the first question from a raw DNS wire-format packet.
    public static func parseQuestion(from data: Data) -> DNSQuestion? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let txID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (name, nextOffset) = readDomainName(bytes: bytes, startOffset: 12),
              nextOffset + 4 <= bytes.count else {
            return nil
        }

        let qtype = (UInt16(bytes[nextOffset]) << 8) | UInt16(bytes[nextOffset + 1])
        let qclass = (UInt16(bytes[nextOffset + 2]) << 8) | UInt16(bytes[nextOffset + 3])
        return DNSQuestion(txID: txID, domain: name.lowercased(), qtype: qtype, qclass: qclass)
    }

    /// Extracts all A and AAAA answer records (with their query domain and TTL) from a raw DNS response.
    public static func parseAnswerIPs(from data: Data) -> [DNSAnswerRecord] {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return [] }

        let qdcount = Int((UInt16(bytes[4]) << 8) | UInt16(bytes[5]))
        let ancount = Int((UInt16(bytes[6]) << 8) | UInt16(bytes[7]))
        guard ancount > 0 else { return [] }

        var offset = 12
        var primaryQueryDomain: String?

        // Skip questions
        for idx in 0..<qdcount {
            guard let (qname, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 4 <= bytes.count else {
                return []
            }
            if idx == 0 {
                primaryQueryDomain = qname.lowercased()
            }
            offset = next + 4
        }

        var results: [DNSAnswerRecord] = []
        for _ in 0..<ancount {
            guard let (rrName, next) = readDomainName(bytes: bytes, startOffset: offset),
                  next + 10 <= bytes.count else {
                break
            }
            let rtype = (UInt16(bytes[next]) << 8) | UInt16(bytes[next + 1])
            let ttl = (UInt32(bytes[next + 4]) << 24)
                | (UInt32(bytes[next + 5]) << 16)
                | (UInt32(bytes[next + 6]) << 8)
                | UInt32(bytes[next + 7])
            let rdlength = Int((UInt16(bytes[next + 8]) << 8) | UInt16(bytes[next + 9]))
            let rdataStart = next + 10
            guard rdataStart + rdlength <= bytes.count else { break }

            let effectiveDomain = primaryQueryDomain ?? rrName.lowercased()
            if rtype == 1 && rdlength == 4 {
                // IPv4 A record
                let ip = "\(bytes[rdataStart]).\(bytes[rdataStart + 1]).\(bytes[rdataStart + 2]).\(bytes[rdataStart + 3])"
                results.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
            } else if rtype == 28 && rdlength == 16 {
                // IPv6 AAAA record
                var addr = in6_addr()
                withUnsafeMutableBytes(of: &addr) { dst in
                    for i in 0..<16 {
                        dst[i] = bytes[rdataStart + i]
                    }
                }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    results.append(DNSAnswerRecord(domain: effectiveDomain, ip: ip, ttl: ttl))
                }
            }
            offset = rdataStart + rdlength
        }

        return results
    }

    /// Synthesizes an RFC 1035 NXDOMAIN response for a blocked DNS query.
    public static func synthesizeBlockedResponse(for query: Data) -> Data? {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return nil }
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (_, afterName) = readDomainName(bytes: bytes, startOffset: 12),
              afterName + 4 <= bytes.count else {
            return nil
        }

        let questionEnd = afterName + 4
        var response = [UInt8]()
        response.reserveCapacity(questionEnd)

        // Transaction ID
        response.append(bytes[0])
        response.append(bytes[1])

        // Flags: QR=1 (response), preserve RD bit from query, RA=1, RCODE=3 (NXDOMAIN)
        let rdBit = bytes[2] & 0x01
        response.append(0x80 | rdBit)
        response.append(0x83) // RA=1, RCODE=3 (NXDOMAIN)

        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        response.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

        // Copy first question verbatim
        response.append(contentsOf: bytes[12..<questionEnd])
        return Data(response)
    }

    /// Synthesizes an RFC 1035 DNS response (A, AAAA, NODATA, or NXDOMAIN) for a query.
    /// Used when Tailscale MagicDNS (`100.100.100.100` / `fd7a:115c:a1e0::53`) is unreachable
    /// from inside the combined NEPacketTunnelProvider + NEDNSProxyProvider process due to
    /// macOS NECP's anti-routing-loop policy.
    public static func synthesizeAddressResponse(
        for query: Data,
        ipv4s: [String] = [],
        ipv6s: [String] = [],
        ttl: UInt32 = 30,
        rcode: UInt8 = 0
    ) -> Data? {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return nil }
        let qdcount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdcount >= 1 else { return nil }

        guard let (_, afterName) = readDomainName(bytes: bytes, startOffset: 12),
              afterName + 4 <= bytes.count else {
            return nil
        }

        let qtype = (UInt16(bytes[afterName]) << 8) | UInt16(bytes[afterName + 1])
        let questionEnd = afterName + 4

        var answerRRs: [[UInt8]] = []
        if rcode == 0 {
            if qtype == 1 { // A
                for ip in ipv4s {
                    var addr = in_addr()
                    if inet_pton(AF_INET, ip, &addr) == 1 {
                        var rr: [UInt8] = [
                            0xC0, 0x0C,             // Name pointer to question at offset 12
                            0x00, 0x01,             // TYPE = A (1)
                            0x00, 0x01,             // CLASS = IN (1)
                            UInt8((ttl >> 24) & 0xFF),
                            UInt8((ttl >> 16) & 0xFF),
                            UInt8((ttl >> 8) & 0xFF),
                            UInt8(ttl & 0xFF),
                            0x00, 0x04              // RDLENGTH = 4
                        ]
                        withUnsafeBytes(of: &addr) { raw in
                            rr.append(contentsOf: raw.prefix(4))
                        }
                        answerRRs.append(rr)
                    }
                }
            } else if qtype == 28 { // AAAA
                for ip in ipv6s {
                    var addr = in6_addr()
                    if inet_pton(AF_INET6, ip, &addr) == 1 {
                        var rr: [UInt8] = [
                            0xC0, 0x0C,             // Name pointer to question at offset 12
                            0x00, 0x1C,             // TYPE = AAAA (28)
                            0x00, 0x01,             // CLASS = IN (1)
                            UInt8((ttl >> 24) & 0xFF),
                            UInt8((ttl >> 16) & 0xFF),
                            UInt8((ttl >> 8) & 0xFF),
                            UInt8(ttl & 0xFF),
                            0x00, 0x10              // RDLENGTH = 16
                        ]
                        withUnsafeBytes(of: &addr) { raw in
                            rr.append(contentsOf: raw.prefix(16))
                        }
                        answerRRs.append(rr)
                    }
                }
            }
        }

        let ancount = UInt16(min(answerRRs.count, Int(UInt16.max)))
        var response = [UInt8]()
        response.reserveCapacity(questionEnd + answerRRs.reduce(0) { $0 + $1.count })

        // Transaction ID
        response.append(bytes[0])
        response.append(bytes[1])

        // Flags: QR=1, preserve RD, RA=1, RCODE
        let rdBit = bytes[2] & 0x01
        response.append(0x80 | rdBit)
        response.append(0x80 | (rcode & 0x0F))

        // QDCOUNT = 1, ANCOUNT, NSCOUNT = 0, ARCOUNT = 0
        response.append(contentsOf: [
            0x00, 0x01,
            UInt8((ancount >> 8) & 0xFF), UInt8(ancount & 0xFF),
            0x00, 0x00,
            0x00, 0x00
        ])

        // Copy first question verbatim
        response.append(contentsOf: bytes[12..<questionEnd])

        // Append answer RRs
        for rr in answerRRs {
            response.append(contentsOf: rr)
        }
        return Data(response)
    }

    /// True if `host` is a Tailscale MagicDNS resolver address (`100.100.100.100` or `fd7a:115c:a1e0::53`).
    public static func isTailscaleMagicDNSAddress(_ host: String) -> Bool {
        let cleaned = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\n\r"))
            .split(separator: "%", maxSplits: 1)
            .first
            .map { String($0).lowercased() } ?? ""
        return cleaned == "100.100.100.100" || cleaned == "fd7a:115c:a1e0::53"
    }

    /// Reads an RFC 1035 domain name with safe compression pointer resolution.
    private static func readDomainName(bytes: [UInt8], startOffset: Int) -> (String, Int)? {
        var labels: [String] = []
        var offset = startOffset
        var jumped = false
        var endOffset = startOffset
        var jumps = 0

        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 {
                if !jumped {
                    endOffset = offset + 1
                }
                return (labels.joined(separator: "."), endOffset)
            }

            if (length & 0xC0) == 0xC0 {
                // Compression pointer
                guard offset + 1 < bytes.count else { return nil }
                let pointer = ((length & 0x3F) << 8) | Int(bytes[offset + 1])
                guard pointer < bytes.count else { return nil }
                if !jumped {
                    endOffset = offset + 2
                    jumped = true
                }
                jumps += 1
                if jumps > 16 { return nil } // Prevent pointer loop
                offset = pointer
            } else if (length & 0xC0) == 0 {
                offset += 1
                guard offset + length <= bytes.count else { return nil }
                let slice = bytes[offset..<(offset + length)]
                guard let label = String(bytes: slice, encoding: .utf8) else { return nil }
                labels.append(label)
                offset += length
            } else {
                return nil
            }
        }
        return nil
    }
}

// MARK: - Filter Peek Accumulation (split TLS ClientHello / HTTP request head)

public enum PeekAccumulation {
    /// Total bytes the filter will buffer while peeking for SNI/Host.
    public static let maxPeekBytes = 4096
    /// Max outbound chunks examined per flow before deciding without a hostname.
    /// Bounds the stall for flows that trickle bytes or never produce a parseable
    /// ClientHello/HTTP head: after this many chunks we decide on whatever we have
    /// (plus DNS-cache attribution), exactly as the single-chunk peek did before.
    public static let maxPeekChunks = 8

    /// Splices a newly delivered chunk into the accumulated peek buffer by offset.
    /// `readOffset` is the framework's readBytesStartOffset for the chunk: bytes
    /// before it are already buffered (re-delivered overlap is dropped), bytes at
    /// or after the current end are appended.
    public static func splicedBuffer(existing: Data, chunk: Data, readOffset: Int) -> Data {
        guard readOffset >= 0 else { return existing }
        if readOffset >= existing.count {
            return existing + chunk
        }
        let overlap = existing.count - readOffset
        guard chunk.count > overlap else { return existing }
        return existing + chunk.dropFirst(overlap)
    }

    /// Returns true only when `buffer` could still become a complete TLS ClientHello
    /// or HTTP request head if more outbound chunks arrive. Non-TLS / non-HTTP
    /// traffic (SSH, raw TCP, custom binary protocols) returns false so it is
    /// decided immediately on chunk 1 with zero bytes leaked onto the wire.
    public static func couldBeIncompleteProtocolHeader(_ buffer: Data) -> Bool {
        guard !buffer.isEmpty else { return true }
        return couldBeIncompleteTLSClientHello(buffer) || couldBeIncompleteHTTPRequest(buffer)
    }

    private static func couldBeIncompleteTLSClientHello(_ buffer: Data) -> Bool {
        let bytes = [UInt8](buffer)
        // Byte 0: TLS Handshake record content type (0x16)
        guard bytes[0] == 0x16 else { return false }
        // Byte 1: TLS record major version (0x03 covers SSL 3.0 through TLS 1.3)
        if bytes.count >= 2, bytes[1] != 0x03 { return false }
        // Byte 2: TLS record minor version (0x00 .. 0x04)
        if bytes.count >= 3, bytes[2] > 0x04 { return false }
        // Byte 5: HandshakeType ClientHello (0x01)
        if bytes.count >= 6, bytes[5] != 0x01 { return false }
        // If we already hold the full first TLS record and SNI extraction returned nil,
        // more chunks cannot reveal an SNI in this record.
        if bytes.count >= 5 {
            let recordLen = (Int(bytes[3]) << 8) | Int(bytes[4])
            if recordLen == 0 || bytes.count >= 5 + recordLen {
                return false
            }
        }
        return true
    }

    private static let httpMethodPrefixes: [String] = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "
    ]

    private static func couldBeIncompleteHTTPRequest(_ buffer: Data) -> Bool {
        for b in buffer {
            let ok = (b >= 0x20 && b <= 0x7E) || b == 0x0D || b == 0x0A || b == 0x09
            if !ok { return false }
        }
        guard let text = String(data: buffer, encoding: .ascii) else { return false }
        if text.contains("\r\n\r\n") || text.contains("\n\n") {
            return false
        }
        return httpMethodPrefixes.contains { method in
            text.hasPrefix(method) || method.hasPrefix(text)
        }
    }

    /// Whether another peek round is worthwhile: nothing parsed yet (caller checks),
    /// the buffer grew on this call (prevents spin-loops on re-delivered buffers),
    /// bytes still look like an incomplete TLS ClientHello or HTTP request head,
    /// and both buffer size and chunk count remain under their caps.
    public static func shouldContinuePeeking(buffer: Data, growth: Int, chunkCount: Int) -> Bool {
        growth > 0
            && buffer.count < maxPeekBytes
            && chunkCount < maxPeekChunks
            && couldBeIncompleteProtocolHeader(buffer)
    }
}

// MARK: - RFC 1035 TCP Framing (2-byte length prefix)

public enum DNSMessageFramer {
    /// Extracts the first complete length-prefixed message from `buffer`, if present.
    /// Returns nil when fewer than 2 (length) or 2+length (payload) bytes are buffered.
    /// Callers must drain repeatedly: a buffer arrived from readData may contain
    /// several pipelined messages, and waiting for the next read before answering
    /// the ones already buffered stalls clients that pipeline and then wait.
    public static func nextMessage(in buffer: Data) -> (message: Data, remaining: Data)? {
        guard buffer.count >= 2 else { return nil }
        let length = (Int(buffer[buffer.startIndex]) << 8) | Int(buffer[buffer.startIndex + 1])
        guard buffer.count >= 2 + length else { return nil }
        let message = Data(buffer[buffer.startIndex + 2 ..< buffer.startIndex + 2 + length])
        let remaining = Data(buffer.dropFirst(2 + length))
        return (message, remaining)
    }
}
