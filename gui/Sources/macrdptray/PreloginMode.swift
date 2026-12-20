import Foundation

/// The installer moves prelogin.conf aside on disable. The app and TLS
/// identity stay on disk, so their presence alone must never select this mode.
struct PreloginMode {
    static let root = URL(fileURLWithPath: "/Library/Application Support/macrdp")
    static let app = root.appendingPathComponent("macrdp.app")
    let socket: String
    let bind: String

    static var current: PreloginMode? {
        guard let text = try? String(contentsOf: root.appendingPathComponent("prelogin.conf"),
                                     encoding: .utf8) else { return nil }
        return PreloginMode(text: text, uid: getuid())
    }

    init?(text: String, uid: uid_t) {
        let config = parseConfigText(text)
        guard uid != 0, config["AUTHORIZED_UID"] == String(uid) else { return nil }
        socket = config["BROKER_SOCKET"] ?? Self.root.appendingPathComponent("run/broker.sock").path
        bind = config["BIND"] ?? "0.0.0.0:3390"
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
