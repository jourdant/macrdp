import XCTest
@testable import macrdptray

final class PreloginModeTests: XCTestCase {
    let app = URL(fileURLWithPath: "/Applications/macrdp.app")
    let config = URL(fileURLWithPath: "/Users/test/Library/Application Support/macrdp/config.env")

    func testOnlyAuthorizedUserRunsSystemCopyWithBroker() {
        let mode = PreloginMode(text: "AUTHORIZED_UID=501\nBIND=127.0.0.1:4444\n", uid: 501)
        XCTAssertEqual(mode?.bind, "127.0.0.1:4444")
        XCTAssertEqual(PreloginMode.arguments(serverApp: app, config: config, mode: mode), [
            "/Library/Application Support/macrdp/macrdp.app/Contents/MacOS/macrdp",
            "--config", config.path, "--broker-socket",
            "/Library/Application Support/macrdp/run/broker.sock",
        ])
        XCTAssertEqual(PreloginMode(text: "AUTHORIZED_UID=501\nBIND=[::1]:3390\nBROKER_SOCKET=/a b/c", uid: 501)?.socket,
                       "/Library/Application Support/macrdp/run/broker.sock")
    }

    func testOnlyRootOwnedRegularConfigWithoutGroupOrWorldWriteIsTrusted() {
        var info = stat()
        info.st_uid = 0
        info.st_mode = S_IFREG | 0o644
        XCTAssertTrue(PreloginMode.trusted(info))
        info.st_uid = 501
        XCTAssertFalse(PreloginMode.trusted(info))
        info.st_uid = 0
        for mode: mode_t in [S_IFREG | 0o664, S_IFREG | 0o646, S_IFDIR | 0o755,
                            S_IFLNK | 0o644, S_IFIFO | 0o600] {
            info.st_mode = mode
            XCTAssertFalse(PreloginMode.trusted(info))
        }
    }

    func testLoadRefusesSymlinksAndUnprivilegedFiles() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("prelogin.conf")
        let link = dir.appendingPathComponent("link")
        try "AUTHORIZED_UID=501\nBIND=[::1]:3390".write(to: file, atomically: false, encoding: .utf8)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertNil(PreloginMode.load(link, uid: 501))
        if getuid() != 0 {
            XCTAssertNil(PreloginMode.load(file, uid: 501))
        }
    }

    func testConfigRequiresBind() {
        XCTAssertNil(PreloginMode(text: "AUTHORIZED_UID=501", uid: 501))
        XCTAssertNil(PreloginMode(text: "AUTHORIZED_UID=501\nBIND=", uid: 501))
    }

    func testBrokerDesktopDoesNotNeedAListener() {
        XCTAssertFalse(PreloginMode.hasActiveDesktop(exitCode: 1, listing: ""))
        XCTAssertFalse(PreloginMode.hasActiveDesktop(exitCode: 0, listing: "p10\nn*:3390"))
        XCTAssertTrue(PreloginMode.hasActiveDesktop(exitCode: 0, listing: "p10\nn127.0.0.1:3390->127.0.0.1:54545"))
        XCTAssertTrue(PreloginMode.hasActiveDesktop(exitCode: 2, listing: ""))
    }

    func testOrdinaryLaunchArguments() {
        XCTAssertNil(PreloginMode(text: "AUTHORIZED_UID=0\nBIND=127.0.0.1:3390", uid: 0))
        for text in ["", "AUTHORIZED_UID=502", "AUTHORIZED_UID=501x"] {
            let mode = PreloginMode(text: text + "\nBIND=127.0.0.1:3390", uid: 501)
            XCTAssertNil(mode)
            XCTAssertEqual(PreloginMode.arguments(serverApp: app, config: config, mode: mode),
                           ["/Applications/macrdp.app/Contents/MacOS/macrdp", "--config", config.path])
        }
    }
}
