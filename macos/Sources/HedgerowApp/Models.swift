import Foundation

// MARK: - Loopback /healthz

struct HealthzResponse: Codable, Sendable, Equatable {
    let status: String
    let cacheCleanEntries: Int
    let haywardAvailable: Bool
    let cleanCacheHits: Int
    let diskCacheHits: Int
    let cleanScans: Int
    let blockedFlagged: Int
    let blockedNotVerified: Int
    let blockedOsv: Int
    let blockedSizeCap: Int
    let blockedDisallowedUrl: Int
    let blockedUpstreamError: Int
    let filteredMinAge: Int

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

    init(from decoder: Decoder) throws {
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

    var totalCached: Int {
        cleanCacheHits
    }

    var totalBlocked: Int {
        blockedFlagged + blockedNotVerified + blockedOsv + blockedSizeCap + blockedDisallowedUrl + blockedUpstreamError
    }

    var totalScanned: Int {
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

struct EventRule: Codable, Sendable, Equatable, Hashable {
    let ruleId: String
    let severity: String
    let member: String?
    let message: String?

    enum CodingKeys: String, CodingKey {
        case ruleId = "rule_id"
        case severity
        case member
        case message
    }
}

struct ProxyEvent: Codable, Sendable, Equatable, Identifiable {
    let seq: Int
    let ts: String
    let ecosystem: String
    let artifact: String
    let sha256: String
    let verdict: String
    let rules: [EventRule]

    var id: String { "event-\(seq)" }

    init(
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

    init(from decoder: Decoder) throws {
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

struct HedgerowStatus: Codable, Sendable, Equatable {
    let version: String
    let buckthorn: String
    let hayward: String
    let haywardAvailable: Bool
    let configSource: String?
    let daemon: DaemonStatus
    let osv: OsvStatus
    let bypassEnv: [String]
    let proxyEnvActive: Bool
    let recentBlocks: Int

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

struct DaemonStatus: Codable, Sendable, Equatable {
    let running: Bool
    let pid: Int?
    let url: String?
    let startedAt: String?
    let paused: Bool
    let pausedUntil: String?
    let pauseRemainingSeconds: Int?
    let health: HealthzResponse?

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

    init(from decoder: Decoder) throws {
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

struct OsvStatus: Codable, Sendable, Equatable {
    let ok: Bool
    let status: String
    let lines: [String]

    var ageSummary: String? {
        for line in lines {
            if line.hasPrefix("created:"), let open = line.firstIndex(of: "("), let close = line.lastIndex(of: ")"), open < close {
                let inner = line[line.index(after: open)..<close]
                return String(inner)
            }
        }
        return nil
    }

    var advisoryCounts: [String] {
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

struct DoctorReport: Codable, Sendable, Equatable {
    let ok: Bool
    let checks: [DoctorCheck]
}

struct DoctorCheck: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let status: String
    let detail: String

    var id: String { name }

    var displayName: String {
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

struct LogBlock: Codable, Sendable, Equatable, Hashable {
    let ecosystem: String
    let artifact: String
    let sha256: String
    let verdict: String
    let ruleIds: [String]

    enum CodingKeys: String, CodingKey {
        case ecosystem
        case artifact
        case sha256
        case verdict
        case ruleIds = "rule_ids"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem) ?? "file"
        artifact = try c.decodeIfPresent(String.self, forKey: .artifact) ?? "unknown"
        sha256 = try c.decodeIfPresent(String.self, forKey: .sha256) ?? ""
        verdict = try c.decodeIfPresent(String.self, forKey: .verdict) ?? "flagged"
        ruleIds = try c.decodeIfPresent([String].self, forKey: .ruleIds) ?? []
    }
}

struct AuditLogEntry: Codable, Sendable, Equatable, Identifiable {
    let ts: String
    let event: String
    let cmd: String
    let exitCode: Int
    let proxyEnabled: Bool
    let guardEnabled: Bool
    let counts: [String: Int]
    let blocks: [LogBlock]?

    var id: String { "\(ts)-\(event)-\(cmd)-\(exitCode)" }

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

    init(from decoder: Decoder) throws {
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

struct ShellTarget: Codable, Sendable, Equatable, Identifiable {
    let id: String
    let name: String
    let kind: String
    let installed: Bool
    let status: String
    let path: String
    let detail: String
}

// MARK: - hedgerow allow list --json

struct AllowListResponse: Codable, Sendable, Equatable {
    let allow: [AllowEntry]
    let acknowledgeUnverified: [AckEntry]

    enum CodingKeys: String, CodingKey {
        case allow
        case acknowledgeUnverified = "acknowledge_unverified"
    }
}

struct AllowEntry: Codable, Sendable, Equatable, Identifiable {
    let rule: String
    let package: String
    let reason: String
    let version: String?
    let ecosystem: String?
    let file: String?

    var id: String { "allow:\(rule):\(package):\(version ?? "*"):\(file ?? "")" }
}

struct AckEntry: Codable, Sendable, Equatable, Identifiable {
    let rule: String
    let package: String
    let version: String
    let sha256: String
    let reason: String

    var id: String { "ack:\(rule):\(package):\(version):\(sha256)" }
}

// MARK: - hedgerow cache status --json

struct CacheStatus: Codable, Sendable, Equatable {
    let enabled: Bool
    let path: String?
    let exists: Bool
    let files: Int
    let bytes: Int64
}

// MARK: - hedgerow config show --json

struct HedgerowConfig: Codable, Sendable, Equatable {
    let source: String?
    let proxy: ProxyConfig
    let guardConfig: GuardConfig
    let audit: AuditConfig

    enum CodingKeys: String, CodingKey {
        case source
        case proxy
        case guardConfig = "guard"
        case audit
    }
}

struct ProxyConfig: Codable, Sendable, Equatable {
    let enabled: Bool
    let host: String
    let port: Int
    let allowNonLoopback: Bool
    let minAge: String
    let maxBytes: String
    let cacheEnabled: Bool
    let cacheDir: String?
    let cacheMaxBytes: String
    let osv: String?
    let allowlist: String?
    let pypiUpstream: String
    let npmUpstream: String
    let hfUpstream: String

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

struct GuardConfig: Codable, Sendable, Equatable {
    let enabled: Bool
    let mode: String
    let failOn: String
    let strict: Bool
    let vetRemoteCode: Bool
    let remoteCode: [String]

    enum CodingKeys: String, CodingKey {
        case enabled
        case mode
        case failOn = "fail_on"
        case strict
        case vetRemoteCode = "vet_remote_code"
        case remoteCode = "remote_code"
    }
}

struct AuditConfig: Codable, Sendable, Equatable {
    let enabled: Bool
    let path: String?
}

// MARK: - Unified Activity Feed

enum VerdictKind: String, Sendable, Equatable {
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

    var isBlocked: Bool {
        switch self {
        case .flagged, .notVerified, .osv, .sizeCap, .disallowedUrl, .upstreamError:
            return true
        case .clean, .cached, .run:
            return false
        }
    }

    var isCached: Bool {
        self == .cached
    }

    var glyph: String {
        switch self {
        case .clean: return "+"
        case .cached: return "="
        case .flagged, .osv: return "x"
        case .notVerified, .sizeCap, .disallowedUrl, .upstreamError: return "-"
        case .run: return ">"
        }
    }

    var badgeText: String {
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

enum ActivityFilter: String, CaseIterable, Sendable {
    case all
    case scanned
    case cached
    case blocked
}

struct ActivityItem: Identifiable, Sendable, Equatable {
    let id: String
    let ts: String
    let date: Date?
    let ecosystem: String
    let artifact: String
    let sha256: String
    let verdict: VerdictKind
    let rules: [EventRule]
    let fromLiveDaemon: Bool
    let commandSummary: String?

    var ecosystemLabel: String {
        switch ecosystem.lowercased() {
        case "pypi": return "PyPI"
        case "npm": return "npm"
        case "hf", "huggingface": return "HF"
        case "file", "local": return "File"
        case "cli": return "CLI"
        default: return ecosystem.uppercased()
        }
    }

    var inferredPackageName: String {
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

    var inferredVersion: String? {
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

    var shortSha256: String {
        sha256.isEmpty ? "" : String(sha256.prefix(12))
    }

    var isCoverageGap: Bool {
        verdict == .notVerified
    }
}

// MARK: - Drag-and-Drop Scan Verdict

enum DropTargetKind: String, Sendable {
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

struct ScanFinding: Identifiable, Sendable, Equatable {
    let id: String
    let ruleId: String
    let severity: String
    let member: String?
    let message: String
}

struct ScanVerdict: Identifiable, Sendable, Equatable {
    let id = UUID()
    let url: URL
    let kind: DropTargetKind
    let verdict: VerdictKind
    let summary: String
    let findings: [ScanFinding]
    let rawJSON: String
    let sarifEligible: Bool
}

// MARK: - Plain-English Rule Translator

enum HumanRuleTranslator {
    static func explain(rule: EventRule, fallbackVerdict: VerdictKind) -> String {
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

    static func explain(verdict: VerdictKind, rules: [EventRule]) -> String {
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

enum TimestampHelper {
    static func parse(_ iso: String) -> Date? {
        guard !iso.isEmpty else { return nil }
        let frac = ISO8601DateFormatter()
        frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = frac.date(from: iso) { return d }

        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: iso)
    }

    static func relativeString(from date: Date?, now: Date = Date()) -> String {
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

    static func byteCountString(_ bytes: Int64) -> String {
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

        if !findings.isEmpty && !verdict.isBlocked {
            verdict = .flagged
        } else if hasCoverageGap && verdict == .clean {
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
