import Darwin
import Foundation

/// The installer moves prelogin.conf aside on disable. The app and TLS
/// identity stay on disk, so their presence alone must never select this mode.
struct PreloginMode {
    static let root = URL(fileURLWithPath: "/Library/Application Support/macrdp")
    static let app = root.appendingPathComponent("macrdp.app")
    let socket = Self.root.appendingPathComponent("run/broker.sock").path
    let bind: String

    static var current: PreloginMode? {
        load(root.appendingPathComponent("prelogin.conf"), uid: getuid())
    }

    static func load(_ url: URL, uid: uid_t) -> PreloginMode? {
        // Check and read the same inode, even if disable runs concurrently.
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, trusted(info),
              let data = try? FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd(),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return PreloginMode(text: text, uid: uid)
    }

    static func trusted(_ info: stat) -> Bool {
        info.st_uid == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_mode & 0o022 == 0
    }

    init?(text: String, uid: uid_t) {
        let config = parseConfigText(text)
        guard uid != 0, config["AUTHORIZED_UID"] == String(uid),
              let address = config["BIND"], !address.isEmpty else { return nil }
        bind = address
    }

    // The daemon owns the listener. lsof exits 1 when the agent has no TCP FDs.
    static func hasActiveDesktop(exitCode: Int32, listing: String) -> Bool {
        guard exitCode == 0 || exitCode == 1 else { return true }
        return listing.split(separator: "\n").contains { $0.hasPrefix("n") && $0.contains("->") }
    }

    // Both peers check the exact cdhash. Even an older signed copy in
    // /Applications won't work, and a direct listener would compete for TCP.
    static func arguments(serverApp: URL, config: URL, mode: PreloginMode?) -> [String] {
        let bundle = mode == nil ? serverApp : app
        var args = [bundle.appendingPathComponent("Contents/MacOS/macrdp").path, "--config", config.path]
        if let mode { args += ["--broker-socket", mode.socket] }
        return args
    }
}
