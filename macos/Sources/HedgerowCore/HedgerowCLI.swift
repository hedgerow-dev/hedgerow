import Darwin
import Foundation

struct CLIResult: Sendable {
    let exitCode: Int32
    let stdout: Data
    let stderr: Data

    var stdoutString: String {
        String(data: stdout, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    var stderrString: String {
        String(data: stderr, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
}

enum CLIError: LocalizedError, Sendable {
    case binaryNotFound
    case timedOut(seconds: TimeInterval)
    case nonZeroExit(code: Int32, detail: String)
    case invalidJSON(detail: String)
    case invalidLoopbackURL
    case loopbackRejected(detail: String)
    case responseTooLarge(bytes: Int)

    var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            return "hedgerow CLI was not found on this Mac."
        case .timedOut(let seconds):
            return "Command timed out after \(Int(seconds)) seconds."
        case .nonZeroExit(let code, let detail):
            return detail.isEmpty ? "Command failed with exit code \(code)." : detail
        case .invalidJSON(let detail):
            return "Could not read JSON output: \(detail)"
        case .invalidLoopbackURL:
            return "Refused to connect to a non-loopback address."
        case .loopbackRejected(let detail):
            return "Local proxy check failed: \(detail)"
        case .responseTooLarge(let bytes):
            return "Local proxy response exceeded 64 KB limit (\(bytes) bytes)."
        }
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public actor HedgerowCLI {
    static let maxLoopbackBytes = 65_536
    static let maxProcessOutputBytes = 8 * 1024 * 1024
    static let maxShellProfileBytes = 262_144
    private static let allowedLoopbackHosts: Set<String> = ["127.0.0.1", "localhost", "::1"]

    private let session: URLSession
    private let redirectDelegate: NoRedirectDelegate
    private let decoder: JSONDecoder
    private let binaryPathProvider: @Sendable () -> URL?

    public init(binaryPathProvider: @escaping @Sendable () -> URL? = { HedgerowCLI.findHedgerowBinary() }) {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 3.0
        config.timeoutIntervalForResource = 3.0
        let delegate = NoRedirectDelegate()
        self.redirectDelegate = delegate
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        self.decoder = JSONDecoder()
        self.binaryPathProvider = binaryPathProvider
    }

    // MARK: - Binary Discovery & Ownership

    public nonisolated static func isSafeExecutable(atPath path: String) -> Bool {
        guard FileManager.default.isExecutableFile(atPath: path) else {
            return false
        }
        let uid = getuid()
        var lst = Darwin.stat()
        guard lstat(path, &lst) == 0 else {
            return false
        }
        guard lst.st_uid == uid || lst.st_uid == 0 else {
            return false
        }
        var st = Darwin.stat()
        guard stat(path, &st) == 0 else {
            return false
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            return false
        }
        guard st.st_uid == uid || st.st_uid == 0 else {
            return false
        }
        guard (st.st_mode & 0o022) == 0 else {
            return false
        }
        return true
    }

    public nonisolated static func findHedgerowBinary() -> URL? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var candidates: [String] = []
        if let resURL = Bundle.main.resourceURL {
            candidates.append(resURL.appendingPathComponent("runtime/bin/hedgerow").path)
        }
        candidates.append("\(home)/.local/bin/hedgerow")
        candidates.append("/opt/homebrew/bin/hedgerow")
        candidates.append("/usr/local/bin/hedgerow")

        for path in candidates where isSafeExecutable(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    nonisolated static func findUvBinary() -> URL? {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/.local/bin/uv",
            "\(home)/.cargo/bin/uv",
            "/opt/homebrew/bin/uv",
            "/usr/local/bin/uv"
        ]
        for path in candidates where isSafeExecutable(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return nil
    }

    public nonisolated static func readDaemonNonce(statePath: URL? = nil) -> String? {
        let path: String
        if let statePath {
            path = statePath.path
        } else if let xdg = ProcessInfo.processInfo.environment["XDG_STATE_HOME"], !xdg.isEmpty {
            path = URL(fileURLWithPath: xdg, isDirectory: true)
                .appendingPathComponent("hedgerow/daemon.json").path
        } else {
            path = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".local/state/hedgerow/daemon.json").path
        }

        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var st = Darwin.stat()
        guard fstat(fd, &st) == 0 else { return nil }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard st.st_size > 0 && st.st_size <= Int64(maxLoopbackBytes) else { return nil }

        var data = Data()
        data.reserveCapacity(Int(st.st_size))
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let bytesRead = buffer.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return read(fd, base, min(ptr.count, maxLoopbackBytes + 1 - data.count))
            }
            if bytesRead < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if bytesRead == 0 { break }
            data.append(contentsOf: buffer[0..<bytesRead])
            if data.count > maxLoopbackBytes { return nil }
        }

        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let nonce = obj["nonce"] as? String,
              !nonce.isEmpty else {
            return nil
        }
        return nonce
    }

    private nonisolated static func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let aBytes = Array(a.utf8)
        let bBytes = Array(b.utf8)
        var diff: UInt8 = aBytes.count == bBytes.count ? 0 : 1
        let count = max(aBytes.count, bBytes.count)
        for i in 0..<count {
            let x = i < aBytes.count ? aBytes[i] : 0
            let y = i < bBytes.count ? bBytes[i] : 0
            diff |= x ^ y
        }
        return diff == 0
    }

    public nonisolated static func logFolderURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/state/hedgerow", isDirectory: true)
    }

    nonisolated static func defaultAllowlistPath() -> String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/hedgerow/buckthorn-allow.json")
            .path
    }

    nonisolated static func claudeSettingsPath() -> String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claude/settings.json")
            .path
    }

    private nonisolated static func readBounded(handle: FileHandle, maxBytes: Int) -> Data {
        var result = Data()
        let chunkSize = 65_536
        while result.count < maxBytes {
            let remaining = maxBytes - result.count
            guard let chunk = try? handle.read(upToCount: min(chunkSize, remaining)), !chunk.isEmpty else {
                break
            }
            result.append(chunk)
        }
        // Drain remaining bytes if output exceeded cap so the child does not block on a full pipe.
        if result.count >= maxBytes {
            while let chunk = try? handle.read(upToCount: chunkSize), !chunk.isEmpty {}
        }
        return result
    }

    // MARK: - Core Process Runner (No Shell Ever)

    private final class ProcessCancellationBox: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?
        private var cancelled = false

        func set(_ proc: Process) {
            lock.lock()
            process = proc
            let shouldTerminate = cancelled
            lock.unlock()
            if shouldTerminate && proc.isRunning {
                proc.terminate()
            }
        }

        func cancel() {
            lock.lock()
            cancelled = true
            let proc = process
            lock.unlock()
            if let proc, proc.isRunning {
                proc.terminate()
            }
        }
    }

    private final class DataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()

        func set(_ newValue: Data) {
            lock.lock()
            data = newValue
            lock.unlock()
        }

        func get() -> Data {
            lock.lock()
            defer { lock.unlock() }
            return data
        }
    }

    func run(executable: URL, arguments: [String], timeout: TimeInterval = 30) async throws -> CLIResult {
        let box = ProcessCancellationBox()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    let process = Process()
                    process.executableURL = executable
                    process.arguments = arguments

                    // Include common user tool locations so subprocess helpers locate python/uv.
                    var env = ProcessInfo.processInfo.environment
                    let home = FileManager.default.homeDirectoryForCurrentUser.path
                    let extraPaths = ["\(home)/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
                    let currentPath = env["PATH"] ?? ""
                    let combined = (extraPaths + currentPath.split(separator: ":").map(String.init))
                    var seen = Set<String>()
                    env["PATH"] = combined.filter { !$0.isEmpty && seen.insert($0).inserted }.joined(separator: ":")
                    process.environment = env

                    let outPipe = Pipe()
                    let errPipe = Pipe()
                    process.standardOutput = outPipe
                    process.standardError = errPipe
                    process.standardInput = FileHandle.nullDevice

                    let exitSemaphore = DispatchSemaphore(value: 0)
                    process.terminationHandler = { _ in
                        exitSemaphore.signal()
                    }

                    do {
                        try process.run()
                        box.set(process)
                    } catch {
                        continuation.resume(throwing: error)
                        return
                    }

                    let stdoutBox = DataBox()
                    let stderrBox = DataBox()
                    let readGroup = DispatchGroup()

                    readGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        stdoutBox.set(Self.readBounded(handle: outPipe.fileHandleForReading, maxBytes: Self.maxProcessOutputBytes))
                        readGroup.leave()
                    }

                    readGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        stderrBox.set(Self.readBounded(handle: errPipe.fileHandleForReading, maxBytes: Self.maxProcessOutputBytes))
                        readGroup.leave()
                    }

                    let waitResult = exitSemaphore.wait(timeout: .now() + timeout)
                    if waitResult == .timedOut {
                        if process.isRunning {
                            process.terminate()
                            _ = exitSemaphore.wait(timeout: .now() + 1.5)
                            if process.isRunning {
                                kill(process.processIdentifier, SIGKILL)
                            }
                        }
                        _ = readGroup.wait(timeout: .now() + 2.0)
                        try? outPipe.fileHandleForReading.close()
                        try? errPipe.fileHandleForReading.close()
                        continuation.resume(throwing: CLIError.timedOut(seconds: timeout))
                        return
                    }

                    _ = readGroup.wait(timeout: .now() + 2.0)
                    try? outPipe.fileHandleForReading.close()
                    try? errPipe.fileHandleForReading.close()
                    continuation.resume(
                        returning: CLIResult(exitCode: process.terminationStatus, stdout: stdoutBox.get(), stderr: stderrBox.get())
                    )
                }
            }
        } onCancel: {
            box.cancel()
        }
    }

    private func runHedgerow(_ arguments: [String], timeout: TimeInterval = 30) async throws -> CLIResult {
        guard let bin = binaryPathProvider() else {
            throw CLIError.binaryNotFound
        }
        return try await run(executable: bin, arguments: arguments, timeout: timeout)
    }

    private func decodeJSON<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try decoder.decode(type, from: data)
        } catch {
            let preview = String(data: data.prefix(240), encoding: .utf8) ?? "<binary>"
            throw CLIError.invalidJSON(detail: "\(error.localizedDescription) [\(preview)]")
        }
    }

    // MARK: - Loopback HTTP Poller

    func fetchLoopback(url: URL, nonce: String? = nil) async throws -> Data {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" else {
            throw CLIError.invalidLoopbackURL
        }
        guard let host = url.host?.lowercased(), Self.allowedLoopbackHosts.contains(host) else {
            throw CLIError.invalidLoopbackURL
        }

        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 2.5)
        request.httpMethod = "GET"
        let expectedNonce: String?
        if let nonce, !nonce.isEmpty {
            request.setValue(nonce, forHTTPHeaderField: "X-Hedgerow-Nonce")
            expectedNonce = nonce
        } else {
            expectedNonce = nil
        }

        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw CLIError.loopbackRejected(detail: "Non-HTTP response.")
        }
        guard http.statusCode == 200 else {
            throw CLIError.loopbackRejected(detail: "HTTP \(http.statusCode).")
        }
        let headerValue = http.value(forHTTPHeaderField: "X-Hedgerow-Proxy")
        guard headerValue == "active" else {
            throw CLIError.loopbackRejected(detail: "Missing X-Hedgerow-Proxy: active header.")
        }
        if let expectedNonce {
            guard let responseNonce = http.value(forHTTPHeaderField: "X-Hedgerow-Nonce"),
                  Self.constantTimeEquals(responseNonce, expectedNonce) else {
                throw CLIError.loopbackRejected(detail: "Invalid or missing X-Hedgerow-Nonce header.")
            }
        }

        var buffer = Data()
        buffer.reserveCapacity(4096)
        for try await byte in bytes {
            buffer.append(byte)
            if buffer.count > Self.maxLoopbackBytes {
                throw CLIError.responseTooLarge(bytes: buffer.count)
            }
        }
        return buffer
    }

    func fetchHealthz(baseURL: String, nonce: String? = nil) async throws -> HealthzResponse {
        guard let url = URL(string: baseURL)?.appendingPathComponent("healthz") else {
            throw CLIError.invalidLoopbackURL
        }
        let resolvedNonce = nonce ?? Self.readDaemonNonce()
        let data = try await fetchLoopback(url: url, nonce: resolvedNonce)
        return try decodeJSON(HealthzResponse.self, from: data)
    }

    func fetchEvents(baseURL: String, since: Int, nonce: String? = nil) async throws -> EventsResponse {
        guard var components = URLComponents(string: baseURL) else {
            throw CLIError.invalidLoopbackURL
        }
        components.path = "/events"
        components.queryItems = [URLQueryItem(name: "since", value: String(max(0, since)))]
        guard let url = components.url else {
            throw CLIError.invalidLoopbackURL
        }
        let resolvedNonce = nonce ?? Self.readDaemonNonce()
        let data = try await fetchLoopback(url: url, nonce: resolvedNonce)
        return try decodeJSON(EventsResponse.self, from: data)
    }

    // MARK: - Core Status & Lifecycle

    func installWithUv() async throws -> String {
        guard let uv = Self.findUvBinary() else {
            throw CLIError.nonZeroExit(code: 127, detail: "uv is not installed. Run: pip install hedgerow")
        }
        let rawVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let version: String
        if let rawVersion, !rawVersion.isEmpty {
            version = rawVersion
        } else {
            version = "0.1.3"
        }
        let res = try await run(executable: uv, arguments: ["tool", "install", "hedgerow==\(version)"], timeout: 180)
        if res.exitCode != 0 {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
        return res.stdoutString.isEmpty ? "Installed hedgerow with uv." : res.stdoutString
    }

    func status() async throws -> HedgerowStatus {
        let res = try await runHedgerow(["status", "--json"], timeout: 20)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
        return try decodeJSON(HedgerowStatus.self, from: res.stdout)
    }

    func doctor() async throws -> DoctorReport {
        let res = try await runHedgerow(["doctor", "--json"], timeout: 30)
        if !res.stdout.isEmpty, let report = try? decodeJSON(DoctorReport.self, from: res.stdout) {
            return report
        }
        throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
    }

    func up() async throws {
        let res = try await runHedgerow(["up"], timeout: 25)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func down() async throws {
        let res = try await runHedgerow(["down"], timeout: 20)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func pause(duration: String) async throws {
        let res = try await runHedgerow(["pause", "--", duration], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func resume() async throws {
        let res = try await runHedgerow(["resume"], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func osvRefresh() async throws -> String {
        let res = try await runHedgerow(["osv", "refresh"], timeout: 180)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
        return res.stdoutString.isEmpty ? "OSV snapshot refreshed." : res.stdoutString
    }

    func log() async throws -> [AuditLogEntry] {
        let res = try await runHedgerow(["log", "--json"], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return try decodeJSON([AuditLogEntry].self, from: res.stdout)
    }

    // MARK: - Shells & Agents

    func shellStatus() async throws -> [ShellTarget] {
        let res = try await runHedgerow(["shell-status", "--json"], timeout: 15)
        if res.exitCode == 0, let decoded = try? decodeJSON(ShellStatusResponse.self, from: res.stdout) {
            return decoded.targets
        }
        // Fallback for hedgerow 0.1.1 before Phase 0 CLI upgrades are installed.
        return Self.detectShellTargetsLocally()
    }

    nonisolated private static func detectShellTargetsLocally() -> [ShellTarget] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let candidates: [(id: String, name: String, kind: String, path: String)] = [
            ("zsh", "zsh", "shell", "\(home)/.zshrc"),
            ("bash", "bash", "shell", "\(home)/.bashrc"),
            ("fish", "fish", "shell", "\(home)/.config/fish/config.fish"),
            ("claude-code", "Claude Code", "agent", "\(home)/.claude/settings.json")
        ]
        return candidates.map { item in
            let attrs = try? fm.attributesOfItem(atPath: item.path)
            let fileType = attrs?[.type] as? FileAttributeType
            if fileType == .typeSymbolicLink {
                return ShellTarget(
                    id: item.id,
                    name: item.name,
                    kind: item.kind,
                    installed: false,
                    status: "unavailable",
                    path: item.path,
                    detail: "Refused symlink config file"
                )
            }
            let exists = (fileType == .typeRegular)
            var content = ""
            if exists,
               let size = (attrs?[.size] as? NSNumber)?.intValue,
               size <= Self.maxShellProfileBytes,
               let handle = FileHandle(forReadingAtPath: item.path) {
                defer { try? handle.close() }
                let data = Self.readBounded(handle: handle, maxBytes: Self.maxShellProfileBytes)
                content = String(data: data, encoding: .utf8) ?? ""
            }
            let connected = content.contains("hedgerow") && (item.kind == "agent" || content.contains("shell-hook"))
            return ShellTarget(
                id: item.id,
                name: item.name,
                kind: item.kind,
                installed: exists,
                status: connected ? "connected" : (exists ? "not_connected" : "unavailable"),
                path: item.path,
                detail: exists ? (connected ? "Connected" : "Not connected") : "Config file not found"
            )
        }
    }

    func shellInstall(targetId: String, uninstall: Bool, dryRun: Bool) async throws -> String {
        if targetId == "claude-code" {
            let settingsPath = Self.claudeSettingsPath()
            var args = ["hook", uninstall ? "uninstall" : "install", "--settings=\(settingsPath)"]
            if dryRun { args.append("--dry-run") }
            let res = try await runHedgerow(args, timeout: 25)
            guard res.exitCode == 0 else {
                throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
            }
            if !res.stdoutString.isEmpty { return res.stdoutString }
            return uninstall ? "Disconnected Claude Code hook." : "Connected Claude Code hook."
        }

        var args = ["shell-install", targetId]
        if uninstall { args.append("--uninstall") }
        if dryRun { args.append("--dry-run") }
        let res = try await runHedgerow(args, timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
        return res.stdoutString
    }

    // MARK: - Allowlist

    private func resolvedAllowlistPath(_ allowlistPath: String?) -> String {
        if let allowlistPath, !allowlistPath.isEmpty {
            return allowlistPath
        }
        return Self.defaultAllowlistPath()
    }

    func allowList(allowlistPath: String? = nil) async throws -> AllowListResponse {
        let path = resolvedAllowlistPath(allowlistPath)
        let res = try await runHedgerow(["allow", "list", "--allowlist=\(path)", "--json"], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return try decodeJSON(AllowListResponse.self, from: res.stdout)
    }

    func allowAdd(
        rule: String,
        package: String,
        version: String?,
        ecosystem: String?,
        reason: String,
        allowlistPath: String? = nil
    ) async throws {
        let path = resolvedAllowlistPath(allowlistPath)
        var args = [
            "allow", "add",
            "--allowlist=\(path)",
            "--rule=\(rule)",
            "--package=\(package)",
            "--reason=\(reason)"
        ]
        if let version, !version.isEmpty {
            args.append("--version=\(version)")
        }
        if let ecosystem, !ecosystem.isEmpty {
            args.append("--ecosystem=\(ecosystem.lowercased())")
        }
        let res = try await runHedgerow(args, timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func allowAck(
        rule: String,
        package: String,
        version: String,
        sha256: String,
        reason: String,
        allowlistPath: String? = nil
    ) async throws {
        let path = resolvedAllowlistPath(allowlistPath)
        let args = [
            "allow", "ack",
            "--allowlist=\(path)",
            "--rule=\(rule)",
            "--package=\(package)",
            "--version=\(version)",
            "--sha256=\(sha256)",
            "--reason=\(reason)"
        ]
        let res = try await runHedgerow(args, timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func allowRemove(
        rule: String,
        package: String,
        version: String?,
        sha256: String?,
        allowlistPath: String? = nil
    ) async throws {
        let path = resolvedAllowlistPath(allowlistPath)
        var args = [
            "allow", "remove",
            "--allowlist=\(path)",
            "--rule=\(rule)",
            "--package=\(package)"
        ]
        if let version, !version.isEmpty {
            args.append("--version=\(version)")
        }
        if let sha256, !sha256.isEmpty {
            args.append("--sha256=\(sha256)")
        }
        let res = try await runHedgerow(args, timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    // MARK: - Cache & Config

    func cacheStatus() async throws -> CacheStatus {
        let res = try await runHedgerow(["cache", "status", "--json"], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return try decodeJSON(CacheStatus.self, from: res.stdout)
    }

    func cacheClear() async throws {
        let res = try await runHedgerow(["cache", "clear", "--json"], timeout: 20)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func configShow() async throws -> HedgerowConfig {
        let res = try await runHedgerow(["config", "show", "--json"], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return try decodeJSON(HedgerowConfig.self, from: res.stdout)
    }

    func configSet(key: String, value: String) async throws {
        let res = try await runHedgerow(["config", "set", "--", key, value], timeout: 15)
        guard res.exitCode == 0 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    // MARK: - Scanning (Drag and Drop + Audit + IDE Extensions)

    func scanModel(at url: URL) async throws -> ScanVerdict {
        let res = try await runHedgerow(["scan", "-f", "json", "--fail-on", "never", "--", url.path], timeout: 90)
        let data = res.stdout.isEmpty ? Data("{}".utf8) : res.stdout
        if res.exitCode != 0 && res.stdout.isEmpty {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return ScanReportParser.parse(data: data, url: url, kind: .model)
    }

    func guardPackage(at url: URL) async throws -> ScanVerdict {
        let res = try await runHedgerow(["guard", "--json", "--mode", "warn", "--", url.path], timeout: 90)
        let data = res.stdout.isEmpty ? Data("{}".utf8) : res.stdout
        if res.exitCode != 0 && res.exitCode != 1 && res.exitCode != 3 && res.stdout.isEmpty {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return ScanReportParser.parse(data: data, url: url, kind: .package)
    }

    func auditFolder(at url: URL) async throws -> ScanVerdict {
        // Security invariant: always pass --no-config --offline on dropped folders.
        let res = try await runHedgerow(
            ["audit", "--no-config", "--offline", "--format", "json", "--fail-on", "never", "--", url.path],
            timeout: 180
        )
        let data = res.stdout.isEmpty ? Data("{}".utf8) : res.stdout
        if res.exitCode != 0 && res.exitCode != 1 && res.stdout.isEmpty {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return ScanReportParser.parse(data: data, url: url, kind: .folder)
    }

    func exportAuditSARIF(for folderURL: URL, outputURL: URL) async throws {
        let res = try await runHedgerow(
            ["audit", "--no-config", "--offline", "--format", "sarif", "--output=\(outputURL.path)", "--fail-on", "never", "--", folderURL.path],
            timeout: 180
        )
        guard res.exitCode == 0 || res.exitCode == 1 else {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString.isEmpty ? res.stdoutString : res.stderrString)
        }
    }

    func scanIDEExtensions(at folderURL: URL) async throws -> ScanVerdict {
        let res = try await runHedgerow(["env", "-f", "json", "--", folderURL.path], timeout: 120)
        let data = res.stdout.isEmpty ? Data("{}".utf8) : res.stdout
        if res.exitCode != 0 && res.exitCode != 1 && res.stdout.isEmpty {
            throw CLIError.nonZeroExit(code: res.exitCode, detail: res.stderrString)
        }
        return ScanReportParser.parse(data: data, url: folderURL, kind: .ideExtensions)
    }
}
