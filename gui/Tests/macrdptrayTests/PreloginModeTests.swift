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
        XCTAssertEqual(PreloginMode(text: "AUTHORIZED_UID=501\nBROKER_SOCKET=/a b/c", uid: 501)?.socket,
                       "/Library/Application Support/macrdp/run/broker.sock")
    }

    func testBrokerDesktopDoesNotNeedAListener() {
        XCTAssertFalse(PreloginMode.hasActiveDesktop(exitCode: 1, listing: ""))
        XCTAssertFalse(PreloginMode.hasActiveDesktop(exitCode: 0, listing: "p10\nn*:3390"))
        XCTAssertTrue(PreloginMode.hasActiveDesktop(exitCode: 0, listing: "p10\nn127.0.0.1:3390->127.0.0.1:54545"))
        XCTAssertTrue(PreloginMode.hasActiveDesktop(exitCode: 2, listing: ""))
    }

    func testOrdinaryLaunchArguments() {
        XCTAssertNil(PreloginMode(text: "AUTHORIZED_UID=0", uid: 0))
        for text in ["", "AUTHORIZED_UID=502", "AUTHORIZED_UID=501x"] {
            let mode = PreloginMode(text: text, uid: 501)
            XCTAssertNil(mode)
            XCTAssertEqual(PreloginMode.arguments(serverApp: app, config: config, mode: mode),
                           ["/Applications/macrdp.app/Contents/MacOS/macrdp", "--config", config.path])
        }
    }
}
