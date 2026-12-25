import Foundation

// MARK: - Loopback /healthz

public struct HealthzResponse: Codable, Sendable, Equatable {
    public let status: String
    public let cacheCleanEntries: Int
    public let haywardAvailable: Bool
    public let cleanCacheHits: Int
    public let diskCacheHits: Int
    public let cleanScans: Int
    public let blockedFlagged: Int
    public let blockedNotVerified: Int
    public let blockedOsv: Int
    public let blockedSizeCap: Int
    public let blockedDisallowedUrl: Int
    public let blockedUpstreamError: Int
    public let filteredMinAge: Int

    enum CodingKeys: String, CodingKey {
        case status
        case cacheCleanEntries = "cache_clean_entries"
        case haywardAvailable = "hayward_available"
        case cleanCacheHits = "clean_cache_hits"
        case diskCacheHits = "disk_cache_hits"
        case cleanScans = "clean_scans"
        case blockedFlagged = "blocked_flagged"
        case blockedNotVerified = "blocked_not_verified"
        case blockedOsv = "blocked_osv"
        case blockedSizeCap = "blocked_size_cap"
        case blockedDisallowedUrl = "blocked_disallowed_url"
        case blockedUpstreamError = "blocked_upstream_error"
        case filteredMinAge = "filtered_min_age"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        status = try c.decodeIfPresent(String.self, forKey: .status) ?? "ok"
        cacheCleanEntries = try c.decodeIfPresent(Int.self, forKey: .cacheCleanEntries) ?? 0
        haywardAvailable = try c.decodeIfPresent(Bool.self, forKey: .haywardAvailable) ?? false
        cleanCacheHits = try c.decodeIfPresent(Int.self, forKey: .cleanCacheHits) ?? 0
        diskCacheHits = try c.decodeIfPresent(Int.self, forKey: .diskCacheHits) ?? 0
        cleanScans = try c.decodeIfPresent(Int.self, forKey: .cleanScans) ?? 0
        blockedFlagged = try c.decodeIfPresent(Int.self, forKey: .blockedFlagged) ?? 0
        blockedNotVerified = try c.decodeIfPresent(Int.self, forKey: .blockedNotVerified) ?? 0
        blockedOsv = try c.decodeIfPresent(Int.self, forKey: .blockedOsv) ?? 0
        blockedSizeCap = try c.decodeIfPresent(Int.self, forKey: .blockedSizeCap) ?? 0
        blockedDisallowedUrl = try c.decodeIfPresent(Int.self, forKey: .blockedDisallowedUrl) ?? 0
        blockedUpstreamError = try c.decodeIfPresent(Int.self, forKey: .blockedUpstreamError) ?? 0
        filteredMinAge = try c.decodeIfPresent(Int.self, forKey: .filteredMinAge) ?? 0
    }

    public var totalCached: Int {
        cleanCacheHits
    }

    public var totalBlocked: Int {
        blockedFlagged + blockedNotVerified + blockedOsv + blockedSizeCap + blockedDisallowedUrl + blockedUpstreamError
    }

    public var totalScanned: Int {
        cleanScans + totalBlocked
    }
}

// MARK: - Loopback /events

struct EventsResponse: Codable, Sendable, Equatable {
    let latestSeq: Int
    let events: [ProxyEvent]

    enum CodingKeys: String, CodingKey {
        case latestSeq = "latest_seq"
        case events
    }
}

public struct EventRule: Codable, Sendable, Equatable, Hashable {
    public let ruleId: String
    public let severity: String
    public let member: String?
    public let message: String?

    enum CodingKeys: String, CodingKey {
        case ruleId = "rule_id"
        case severity
        case member
        case message
    }
}

public struct ProxyEvent: Codable, Sendable, Equatable, Identifiable {
    public let seq: Int
    public let ts: String
    public let ecosystem: String
    public let artifact: String
    public let sha256: String
    public let verdict: String
    public let rules: [EventRule]

    public var id: String { "event-\(seq)" }

    public init(
        seq: Int,
        ts: String,
        ecosystem: String,
        artifact: String,
        sha256: String,
        verdict: String,
        rules: [EventRule] = []
    ) {
        self.seq = seq
        self.ts = ts
        self.ecosystem = ecosystem
        self.artifact = artifact
        self.sha256 = sha256
        self.verdict = verdict
        self.rules = rules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        seq = try c.decode(Int.self, forKey: .seq)
        ts = try c.decodeIfPresent(String.self, forKey: .ts) ?? ""
        ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem) ?? "file"
        artifact = try c.decodeIfPresent(String.self, forKey: .artifact) ?? "unknown"
        sha256 = try c.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        verdict = try c.decodeIfPresent(String.self, forKey: .verdict) ?? "clean"
        rules = try c.decodeIfPresent([EventRule].self, forKey: .rules) ?? []
    }
}

// MARK: - hedgerow status --json

public struct HedgerowStatus: Codable, Sendable, Equatable {
    public let version: String
    public let buckthorn: String
    public let hayward: String
    public let haywardAvailable: Bool
    public let configSource: String?
    public let daemon: DaemonStatus
    public let osv: OsvStatus
    public let bypassEnv: [String]
    public let proxyEnvActive: Bool
    public let recentBlocks: Int

    enum CodingKeys: String, CodingKey {
        case version
        case buckthorn
        case hayward
        case haywardAvailable = "hayward_available"
        case configSource = "config_source"
        case daemon
        case osv
        case bypassEnv = "bypass_env"
        case proxyEnvActive = "proxy_env_active"
        case recentBlocks = "recent_blocks"
    }
}

public struct DaemonStatus: Codable, Sendable, Equatable {
    public let running: Bool
    public let pid: Int?
    public let url: String?
    public let startedAt: String?
    public let paused: Bool
    public let pausedUntil: String?
    public let pauseRemainingSeconds: Int?
    public let health: HealthzResponse?

    enum CodingKeys: String, CodingKey {
        case running
        case pid
        case url
        case startedAt = "started_at"
        case paused
        case pausedUntil = "paused_until"
        case pauseRemainingSeconds = "pause_remaining_seconds"
        case health
    }

    init(
        running: Bool = false,
        pid: Int? = nil,
        url: String? = nil,
        startedAt: String? = nil,
        paused: Bool = false,
        pausedUntil: String? = nil,
        pauseRemainingSeconds: Int? = nil,
        health: HealthzResponse? = nil
    ) {
        self.running = running
        self.pid = pid
        self.url = url
        self.startedAt = startedAt
        self.paused = paused
        self.pausedUntil = pausedUntil
        self.pauseRemainingSeconds = pauseRemainingSeconds
        self.health = health
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        pid = try c.decodeIfPresent(Int.self, forKey: .pid)
        url = try c.decodeIfPresent(String.self, forKey: .url)
        startedAt = try c.decodeIfPresent(String.self, forKey: .startedAt)
        paused = try c.decodeIfPresent(Bool.self, forKey: .paused) ?? false
        pausedUntil = try c.decodeIfPresent(String.self, forKey: .pausedUntil)
        pauseRemainingSeconds = try c.decodeIfPresent(Int.self, forKey: .pauseRemainingSeconds)
        health = try c.decodeIfPresent(HealthzResponse.self, forKey: .health)
    }
}

public struct OsvStatus: Codable, Sendable, Equatable {
    public let ok: Bool
    public let status: String
    public let lines: [String]

    public var ageSummary: String? {
        for line in lines {
            if line.hasPrefix("created:"), let open = line.firstIndex(of: "("), let close = line.lastIndex(of: ")"), open < close {
                let inner = line[line.index(after: open)..<close]
                return String(inner)
            }
        }
        return nil
    }

    public var advisoryCounts: [String] {
        lines.compactMap { line in
            guard line.contains("MAL advisories") else { return nil }
            let parts = line.split(separator: " ", maxSplits: 3)
            if parts.count >= 2 {
                let eco = parts[0].replacingOccurrences(of: ":", with: "")
                return "\(parts[1]) \(eco)"
            }
            return nil
        }
    }

    var lastRefreshed: String? {
        for line in lines where line.contains("refreshed ") {
            if let range = line.range(of: "refreshed ") {
                let tail = line[range.upperBound...]
                if let space = tail.firstIndex(of: " ") {
                    return String(tail[..<space])
                }
                return String(tail)
            }
        }
        return nil
    }
}

// MARK: - hedgerow doctor --json

public struct DoctorReport: Codable, Sendable, Equatable {
    public let ok: Bool
    public let checks: [DoctorCheck]
}

public struct DoctorCheck: Codable, Sendable, Equatable, Identifiable {
    public let name: String
    public let status: String
    public let detail: String

    public var id: String { name }

    public var displayName: String {
        switch name {
        case "versions": return "Engine versions"
        case "config": return "Configuration"
        case "osv": return "Offline malware list (OSV)"
        case "bypass_env": return "Bypass environment"
        case "proxy_self_test": return "Proxy self-test"
        case "guard_self_test": return "Model guard self-test"
        case "daemon": return "Background daemon"
        default: return name.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }
}

// MARK: - hedgerow log --json

public struct LogBlock: Codable, Sendable, Equatable, Hashable {
    public let ecosystem: String
    public let artifact: String
    public let sha256: String
    public let verdict: String
    public let ruleIds: [String]

    enum CodingKeys: String, CodingKey {
        case ecosystem
        case artifact
        case sha256
        case verdict
        case ruleIds = "rule_ids"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem) ?? "file"
        artifact = try c.decodeIfPresent(String.self, forKey: .artifact) ?? "unknown"
        sha256 = try c.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        verdict = try c.decodeIfPresent(String.self, forKey: .verdict) ?? "flagged"
        ruleIds = try c.decodeIfPresent([String].self, forKey: .ruleIds) ?? []
    }
}

public struct AuditLogEntry: Codable, Sendable, Equatable, Identifiable {
    public let ts: String
    public let event: String
    public let cmd: String
    public let exitCode: Int
    public let proxyEnabled: Bool
    public let guardEnabled: Bool
    public let counts: [String: Int]
    public let blocks: [LogBlock]?

    public var id: String { "\(ts)-\(event)-\(cmd)-\(exitCode)" }

    enum CodingKeys: String, CodingKey {
        case ts
        case event
        case cmd
        case exitCode = "exit_code"
        case proxyEnabled = "proxy_enabled"
        case guardEnabled = "guard_enabled"
        case counts
        case blocks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ts = try c.decodeIfPresent(String.self, forKey: .ts) ?? ""
        event = try c.decodeIfPresent(String.self, forKey: .event) ?? "run"
        cmd = try c.decodeIfPresent(String.self, forKey: .cmd) ?? "hedgerow"
        exitCode = try c.decodeIfPresent(Int.self, forKey: .exitCode) ?? 0
        proxyEnabled = try c.decodeIfPresent(Bool.self, forKey: .proxyEnabled) ?? false
        guardEnabled = try c.decodeIfPresent(Bool.self, forKey: .guardEnabled) ?? false
        counts = try c.decodeIfPresent([String: Int].self, forKey: .counts) ?? [:]
        blocks = try c.decodeIfPresent([LogBlock].self, forKey: .blocks)
    }

    var totalBlocked: Int {
        let keys = [
            "blocked_flagged",
            "blocked_not_verified",
            "blocked_osv",
            "blocked_size_cap",
            "blocked_disallowed_url",
            "blocked_upstream_error"
        ]
        return keys.reduce(0) { $0 + (counts[$1] ?? 0) }
    }
}

// MARK: - hedgerow shell-status --json

struct ShellStatusResponse: Codable, Sendable, Equatable {
    let targets: [ShellTarget]
}

public struct ShellTarget: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let kind: String
    public let installed: Bool
    public let status: String
    public let path: String
    public let detail: String
}

// MARK: - hedgerow allow list --json

public struct AllowListResponse: Codable, Sendable, Equatable {
    public let allow: [AllowEntry]
    public let acknowledgeUnverified: [AckEntry]

    enum CodingKeys: String, CodingKey {
        case allow
        case acknowledgeUnverified = "acknowledge_unverified"
    }
}

public struct AllowEntry: Codable, Sendable, Equatable, Identifiable {
    public let rule: String
    public let package: String
    public let reason: String
    public let version: String?
    public let ecosystem: String?
    public let file: String?

    public var id: String { "allow:\(rule):\(package):\(version ?? "*"):\(file ?? "")" }
}

public struct AckEntry: Codable, Sendable, Equatable, Identifiable {
    public let rule: String
    public let package: String
    public let version: String
    public let sha256: String
    public let reason: String

    public var id: String { "ack:\(rule):\(package):\(version):\(sha256)" }
}

// MARK: - hedgerow cache status --json

public struct CacheStatus: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let path: String?
    public let exists: Bool
    public let files: Int
    public let bytes: Int64
}

// MARK: - hedgerow config show --json

public struct HedgerowConfig: Codable, Sendable, Equatable {
    public let source: String?
    public let proxy: ProxyConfig
    public let guardConfig: GuardConfig
    public let audit: AuditConfig

    enum CodingKeys: String, CodingKey {
        case source
        case proxy
        case guardConfig = "guard"
        case audit
    }
}

public struct ProxyConfig: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let host: String
    public let port: Int
    public let allowNonLoopback: Bool
    public let minAge: String
    public let maxBytes: String
    public let cacheEnabled: Bool
    public let cacheDir: String?
    public let cacheMaxBytes: String
    public let osv: String?
    public let allowlist: String?
    public let pypiUpstream: String
    public let npmUpstream: String
    public let hfUpstream: String

    enum CodingKeys: String, CodingKey {
        case enabled
        case host
        case port
        case allowNonLoopback = "allow_non_loopback"
        case minAge = "min_age"
        case maxBytes = "max_bytes"
        case cacheEnabled = "cache_enabled"
        case cacheDir = "cache_dir"
        case cacheMaxBytes = "cache_max_bytes"
        case osv
        case allowlist
        case pypiUpstream = "pypi_upstream"
        case npmUpstream = "npm_upstream"
        case hfUpstream = "hf_upstream"
    }
}

public struct GuardConfig: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let mode: String
    public let failOn: String
    public let strict: Bool
    public let vetRemoteCode: Bool
    public let remoteCode: [String]

    enum CodingKeys: String, CodingKey {
        case enabled
        case mode
        case failOn = "fail_on"
        case strict
        case vetRemoteCode = "vet_remote_code"
        case remoteCode = "remote_code"
    }
}

public struct AuditConfig: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let path: String?
}

// MARK: - Unified Activity Feed

public enum VerdictKind: String, Sendable, Equatable {
    case clean
    case cached
    case flagged
    case notVerified = "not_verified"
    case osv
    case sizeCap = "size_cap"
    case disallowedUrl = "disallowed_url"
    case upstreamError = "upstream_error"
    case run

    init(raw: String) {
        switch raw.lowercased() {
        case "clean", "ok", "allow": self = .clean
        case "cached": self = .cached
        case "flagged", "block", "blocked", "warn": self = .flagged
        case "not_verified", "unverified": self = .notVerified
        case "osv": self = .osv
        case "size_cap": self = .sizeCap
        case "disallowed_url": self = .disallowedUrl
        case "upstream_error": self = .upstreamError
        default: self = .run
        }
    }

    public var isBlocked: Bool {
        switch self {
        case .flagged, .notVerified, .osv, .sizeCap, .disallowedUrl, .upstreamError:
            return true
        case .clean, .cached, .run:
            return false
        }
    }

    public var isCached: Bool {
        self == .cached
    }

    public var glyph: String {
        switch self {
        case .clean: return "+"
        case .cached: return "="
        case .flagged, .osv: return "x"
        case .notVerified, .sizeCap, .disallowedUrl, .upstreamError: return "-"
        case .run: return ">"
        }
    }

    public var badgeText: String {
        switch self {
        case .clean: return "CLEAN"
        case .cached: return "CACHED"
        case .flagged: return "BLOCKED"
        case .notVerified: return "NOT VERIFIED"
        case .osv: return "MALWARE"
        case .sizeCap: return "SIZE CAP"
        case .disallowedUrl: return "DISALLOWED"
        case .upstreamError: return "UPSTREAM"
        case .run: return "RUN"
        }
    }
}

public enum ActivityFilter: String, CaseIterable, Sendable {
    case all
    case scanned
    case cached
    case blocked
}

public struct ActivityItem: Identifiable, Sendable, Equatable {
    public let id: String
    public let ts: String
    public let date: Date?
    public let ecosystem: String
    public let artifact: String
    public let sha256: String
    public let verdict: VerdictKind
    public let rules: [EventRule]
    public let fromLiveDaemon: Bool
    public let commandSummary: String?

    public var ecosystemLabel: String {
        switch ecosystem.lowercased() {
        case "pypi": return "PyPI"
        case "npm": return "npm"
        case "hf", "huggingface": return "HF"
        case "file", "local": return "File"
        case "cli": return "CLI"
        default: return ecosystem.uppercased()
        }
    }

    public var inferredPackageName: String {
        let base = URL(fileURLWithPath: artifact).lastPathComponent
        if base.hasSuffix(".whl") {
            let trimmed = String(base.dropLast(4))
            let parts = trimmed.split(separator: "-")
            if parts.count >= 2 { return String(parts[0]) }
        }
        for suffix in [".tar.gz", ".tgz", ".zip", ".nupkg", ".vsix"] where base.hasSuffix(suffix) {
            let trimmed = String(base.dropLast(suffix.count))
            if let range = trimmed.range(of: #"-\d"#, options: .regularExpression) {
                return String(trimmed[..<range.lowerBound])
            }
            return trimmed
        }
        return base
    }

    public var inferredVersion: String? {
        let base = URL(fileURLWithPath: artifact).lastPathComponent
        if base.hasSuffix(".whl") {
            let trimmed = String(base.dropLast(4))
            let parts = trimmed.split(separator: "-")
            if parts.count >= 2 { return String(parts[1]) }
        }
        for suffix in [".tar.gz", ".tgz", ".zip", ".nupkg", ".vsix"] where base.hasSuffix(suffix) {
            let trimmed = String(base.dropLast(suffix.count))
            if let range = trimmed.range(of: #"-\d"#, options: .regularExpression) {
                let start = trimmed.index(after: range.lowerBound)
                return String(trimmed[start...])
            }
        }
        return nil
    }

    public var shortSha256: String {
        sha256.isEmpty ? "" : String(sha256.prefix(12))
    }

    public var isCoverageGap: Bool {
        verdict == .notVerified
    }
}

// MARK: - Drag-and-Drop Scan Verdict

public enum DropTargetKind: String, Sendable {
    case model
    case package
    case folder
    case ideExtensions

    static func classify(url: URL) -> DropTargetKind {
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue {
            return .folder
        }
        let lower = url.lastPathComponent.lowercased()
        let modelExts = [".pt", ".pth", ".pkl", ".pickle", ".safetensors", ".gguf", ".joblib", ".onnx", ".keras", ".h5", ".bin", ".npy", ".npz"]
        if modelExts.contains(where: { lower.hasSuffix($0) }) {
            return .model
        }
        let pkgExts = [".whl", ".tar.gz", ".tgz", ".nupkg", ".vsix"]
        if pkgExts.contains(where: { lower.hasSuffix($0) }) {
            return .package
        }
        return .model
    }
}

public struct ScanFinding: Identifiable, Sendable, Equatable {
    public let id: String
    public let ruleId: String
    public let severity: String
    public let member: String?
    public let message: String
}

public struct ScanVerdict: Identifiable, Sendable, Equatable {
    public let id = UUID()
    public let url: URL
    public let kind: DropTargetKind
    public let verdict: VerdictKind
    public let summary: String
    public let findings: [ScanFinding]
    public let rawJSON: String
    public let sarifEligible: Bool
}

// MARK: - Plain-English Rule Translator

public enum HumanRuleTranslator {
    public static func explain(rule: EventRule, fallbackVerdict: VerdictKind) -> String {
        let id = rule.ruleId.uppercased()
        let memberClause: String
        if let member = rule.member, !member.isEmpty {
            memberClause = " (via \(member))"
        } else {
            memberClause = ""
        }

        if let mapped = exactRuleMap[id] {
            return mapped + memberClause + "."
        }
        if id.hasPrefix("OSV-") || id.hasPrefix("MAL-") {
            return "Matches a known malware advisory in the offline OSV database\(memberClause)."
        }
        if id.hasPrefix("MFV-PICKLE") {
            return "Contains executable Python pickle code that can run when the model is loaded\(memberClause)."
        }
        if id.hasPrefix("MFV-KERAS") || id.hasPrefix("MFV-H5") {
            return "Contains custom Keras or Lambda code that executes during model loading\(memberClause)."
        }
        if id.hasPrefix("MFV-ST") {
            return "Contains a suspicious SafeTensors structure or weight pattern\(memberClause)."
        }
        if id.hasPrefix("MFV-GGUF") || id.hasPrefix("MFV-ONNX") {
            return "Contains a suspicious model graph or template directive\(memberClause)."
        }
        if id.hasPrefix("BKT-PTH") {
            return "Runs code automatically when Python starts\(memberClause)."
        }
        if id.hasPrefix("BKT-SETUP") || id.hasPrefix("BKT-HOOK") || id.hasPrefix("BKT-POSTINSTALL") {
            return "Runs an install-time script that could execute untrusted code\(memberClause)."
        }
        if id.hasPrefix("BKT-NET") || id.hasPrefix("BKT-EXFIL") {
            return "Reaches out to the network unexpectedly during install or startup\(memberClause)."
        }
        if id.hasPrefix("BKT-EXEC") || id.hasPrefix("BKT-SUBPROC") {
            return "Launches a shell command or subprocess inside package code\(memberClause)."
        }
        if let message = rule.message, !message.isEmpty {
            let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
            let capitalized = trimmed.prefix(1).uppercased() + trimmed.dropFirst()
            let period = capitalized.hasSuffix(".") ? "" : "."
            return "\(capitalized)\(memberClause)\(period)"
        }
        switch fallbackVerdict {
        case .notVerified:
            return "Could not fully inspect this file. Acknowledge by exact SHA-256 only if you trust the source."
        case .osv:
            return "Listed as known malware in the offline OSV snapshot."
        case .sizeCap:
            return "Exceeded the maximum artifact size cap before scanning completed."
        case .disallowedUrl:
            return "Attempted to fetch from an upstream URL that is not allowed."
        default:
            return "Flagged by local policy rule \(rule.ruleId)\(memberClause)."
        }
    }

    public static func explain(verdict: VerdictKind, rules: [EventRule]) -> String {
        if let first = rules.first {
            return explain(rule: first, fallbackVerdict: verdict)
        }
        switch verdict {
        case .clean: return "No known malware or risky patterns were found."
        case .cached: return "Served from the verified local clean cache."
        case .notVerified: return "Could not fully inspect this artifact, so it was held for review."
        case .osv: return "Matched a known malware advisory in the offline OSV database."
        case .sizeCap: return "Blocked because the artifact exceeded the configured scan size limit."
        case .disallowedUrl: return "Blocked because the requested upstream URL is not permitted."
        case .upstreamError: return "Blocked because the upstream registry returned an error."
        case .flagged: return "Blocked because local safety checks detected suspicious behavior."
        case .run: return "Command completed."
        }
    }

    private static let exactRuleMap: [String: String] = [
        "BKT-PTH-001": "Runs code automatically when Python starts",
        "BKT-PTH-002": "Uses a .pth file to inject executable startup code",
        "BKT-SETUP-001": "Runs arbitrary code inside setup.py during installation",
        "BKT-NPM-001": "Runs an npm lifecycle script automatically during install",
        "BKT-EXFIL-001": "Reads sensitive environment variables or sends data to a remote host",
        "MFV-PICKLE-001": "Executes arbitrary code via Python pickle reduction when loaded",
        "MFV-PICKLE-002": "Imports a dangerous module inside a serialized pickle payload",
        "MFV-KERAS-001": "Runs executable Python code inside a Keras Lambda layer",
        "MFV-ST-007": "Contains extreme SafeTensors weight values associated with Weight2Shell-style attacks"
    ]
}

// MARK: - Timestamp Helpers

public enum TimestampHelper {
    public static func parse(_ iso: String) -> Date? {
        guard !iso.isEmpty else { return nil }
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = frac.date(from: iso) { return d }

        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: iso)
    }

    public static func relativeString(from date: Date?, now: Date = Date()) -> String {
        guard let date else { return "just now" }
        let seconds = max(0, Int(now.timeIntervalSince(date)))
        if seconds < 10 { return "now" }
        if seconds < 60 { return "\(seconds)s ago" }
        let minutes = seconds / 60
        if minutes < 60 { return "\(minutes)m ago" }
        let hours = minutes / 60
        if hours < 24 { return "\(hours)h ago" }
        let days = hours / 24
        return "\(days)d ago"
    }

    public static func byteCountString(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}

// MARK: - Defensive JSON Parsing for Scan Reports

enum ScanReportParser {
    static func parse(data: Data, url: URL, kind: DropTargetKind) -> ScanVerdict {
        let rawString = String(data: data, encoding: .utf8) ?? "{}"
        let prettyJSON: String
        if let obj = try? JSONSerialization.jsonObject(with: data),
           let formatted = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
           let str = String(data: formatted, encoding: .utf8) {
            prettyJSON = str
        } else {
            prettyJSON = rawString
        }

        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ScanVerdict(
                url: url,
                kind: kind,
                verdict: .notVerified,
                summary: "Scanner output was not valid JSON.",
                findings: [],
                rawJSON: prettyJSON,
                sarifEligible: kind == .folder
            )
        }

        var findings: [ScanFinding] = []
        collectFindings(from: root, into: &findings)

        var verdict: VerdictKind = .clean
        var sawSpecificPackageVerdict = false

        // 1. Buckthorn guard --json --mode warn: inspect packages[].verdict directly.
        if let packages = root["packages"] as? [[String: Any]], !packages.isEmpty {
            var worst: VerdictKind = .clean
            for pkg in packages {
                if let rawPkgVerdict = pkg["verdict"] as? String {
                    sawSpecificPackageVerdict = true
                    let pv = VerdictKind(raw: rawPkgVerdict)
                    worst = worseVerdict(worst, pv)
                }
            }
            if sawSpecificPackageVerdict {
                verdict = worst
            }
        }

        // 2. Hayward scan -f json: check coverage_gaps and verdicts map.
        var hasCoverageGap = false
        if let gapsArray = root["coverage_gaps"] as? [Any], !gapsArray.isEmpty {
            hasCoverageGap = true
        } else if let gapsDict = root["coverage_gaps"] as? [String: Any], !gapsDict.isEmpty {
            hasCoverageGap = true
        }

        if let verdictsDict = root["verdicts"] as? [String: Any] {
            for (_, val) in verdictsDict {
                if let vStr = val as? String {
                    let lower = vStr.lowercased()
                    if lower.contains("coverage") || lower == "not_verified" || lower == "unverified" {
                        hasCoverageGap = true
                        verdict = worseVerdict(verdict, .notVerified)
                        sawSpecificPackageVerdict = true
                    } else {
                        let mapped = VerdictKind(raw: vStr)
                        verdict = worseVerdict(verdict, mapped)
                        sawSpecificPackageVerdict = true
                    }
                }
            }
        }

        // 3. Fallback to top-level verdict/status only when package-level verdicts were absent.
        if !sawSpecificPackageVerdict,
           let rawVerdict = (root["verdict"] as? String) ?? (root["decision"] as? String) ?? (root["status"] as? String) {
            let lower = rawVerdict.lowercased()
            if lower == "warn" {
                verdict = hasCoverageGap ? .notVerified : (findings.isEmpty ? .clean : .flagged)
            } else {
                verdict = VerdictKind(raw: rawVerdict)
            }
        }

        if let unverified = root["not_verified"] as? Bool, unverified {
            hasCoverageGap = true
        }
        if let notVerifiedList = root["not_verified"] as? [Any], !notVerifiedList.isEmpty {
            hasCoverageGap = true
        }

        let hasNonSkipFindings = findings.contains { !$0.ruleId.uppercased().contains("-SKIP-") }
        if hasNonSkipFindings && (!verdict.isBlocked || verdict == .notVerified) {
            verdict = .flagged
        } else if (hasCoverageGap || !findings.isEmpty) && verdict == .clean {
            verdict = .notVerified
        }

        let summary: String
        if findings.isEmpty {
            switch verdict {
            case .clean:
                summary = "No threats or risky patterns found."
            case .notVerified:
                summary = "Could not fully inspect this target (coverage gap)."
            default:
                summary = HumanRuleTranslator.explain(verdict: verdict, rules: [])
            }
        } else {
            let noun = findings.count == 1 ? "finding" : "findings"
            summary = "\(findings.count) \(noun) detected."
        }

        return ScanVerdict(
            url: url,
            kind: kind,
            verdict: verdict,
            summary: summary,
            findings: Array(findings.prefix(40)),
            rawJSON: prettyJSON,
            sarifEligible: kind == .folder
        )
    }

    private static func worseVerdict(_ a: VerdictKind, _ b: VerdictKind) -> VerdictKind {
        func rank(_ v: VerdictKind) -> Int {
            switch v {
            case .osv: return 5
            case .flagged: return 4
            case .sizeCap, .disallowedUrl, .upstreamError: return 3
            case .notVerified: return 2
            case .cached: return 1
            case .clean, .run: return 0
            }
        }
        return rank(b) > rank(a) ? b : a
    }

    private static func collectFindings(from node: Any, into out: inout [ScanFinding], depth: Int = 0) {
        guard depth < 8 else { return }
        if let dict = node as? [String: Any] {
            if let ruleId = (dict["rule_id"] as? String) ?? (dict["rule"] as? String) ?? (dict["id"] as? String),
               (dict["severity"] != nil || dict["message"] != nil || dict["reason"] != nil || dict["description"] != nil),
               ruleId.contains("-") {
                let severity = (dict["severity"] as? String) ?? "medium"
                let member = (dict["member"] as? String) ?? (dict["file"] as? String) ?? (dict["path"] as? String)
                let message = (dict["message"] as? String) ?? (dict["description"] as? String) ?? (dict["reason"] as? String) ?? ""
                let translated = HumanRuleTranslator.explain(
                    rule: EventRule(ruleId: ruleId, severity: severity, member: member, message: message),
                    fallbackVerdict: .flagged
                )
                let uniqueID = "\(ruleId)-\(member ?? "")-\(out.count)"
                out.append(ScanFinding(id: uniqueID, ruleId: ruleId, severity: severity, member: member, message: translated))
                return
            }

            let priorityKeys = ["findings", "issues", "alerts", "violations", "results", "models", "lockfiles", "mcp", "packages", "artifacts", "items"]
            for key in priorityKeys {
                if let child = dict[key] {
                    collectFindings(from: child, into: &out, depth: depth + 1)
                }
            }
        } else if let array = node as? [Any] {
            for item in array {
                collectFindings(from: item, into: &out, depth: depth + 1)
            }
        }
    }
}
