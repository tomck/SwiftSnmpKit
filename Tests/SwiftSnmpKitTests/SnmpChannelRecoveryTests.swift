//
//  SnmpChannelRecoveryTests.swift
//

import XCTest
import SwiftSnmpKit

/// Live tests for the shared channel: one dead agent must not break the others, and a closed channel must rebuild.
///
/// Set SWIFTSNMPKIT_TEST_RECOVERY=1 to run them. Environment:
///   SWIFTSNMPKIT_TEST_AGENT      live agent (default 192.168.4.120)
///   SWIFTSNMPKIT_TEST_PORT       UDP port of the agent (default 161)
///   SWIFTSNMPKIT_TEST_DEAD_HOST  an address with no agent on the test port (default 127.0.0.2)
class SnmpChannelRecoveryTests: XCTestCase {
    private static let environment = ProcessInfo.processInfo.environment
    private let oid = "1.3.6.1.2.1.1.5.0" // sysName
    private var agent: String { Self.environment["SWIFTSNMPKIT_TEST_AGENT"] ?? "192.168.4.120" }
    private var deadHost: String { Self.environment["SWIFTSNMPKIT_TEST_DEAD_HOST"] ?? "127.0.0.2" }

    override func setUpWithError() throws {
        try XCTSkipUnless(Self.environment["SWIFTSNMPKIT_TEST_RECOVERY"] == "1",
                          "Set SWIFTSNMPKIT_TEST_RECOVERY=1 to run the live channel tests")
        SnmpSender.snmpPort = Int(Self.environment["SWIFTSNMPKIT_TEST_PORT"] ?? "161") ?? 161
        SnmpSender.snmpTimeout = 2
    }

    /// A host that never answers must not stop requests to the live agent.
    func testDeadAgentDoesNotBreakLiveAgent() async throws {
        async let dead = SnmpSender.shared!.send(host: deadHost, command: .getRequest, community: "public", oid: oid)
        async let live = SnmpSender.shared!.send(host: agent, command: .getRequest, community: "public", oid: oid)
        _ = await dead
        let result = await live
        if case .failure(let error) = result {
            XCTFail("live agent request failed after a dead-agent request: \(error)")
        }
    }

    /// After the shared channel is closed, the next request binds a fresh one and succeeds.
    func testRequestAfterResetSucceeds() async throws {
        let first = await SnmpSender.shared!.send(host: agent, command: .getRequest, community: "public", oid: oid)
        guard case .success = first else { return XCTFail("first request failed: \(first)") }
        SnmpSender.shared!.reset()
        let second = await SnmpSender.shared!.send(host: agent, command: .getRequest, community: "public", oid: oid)
        guard case .success = second else { return XCTFail("request after reset failed: \(second)") }
    }

    /// A request pending when the channel is reset resolves once with noResponse, not a hang or a crash.
    func testPendingRequestResolvesAfterReset() async throws {
        let pending = Task { await SnmpSender.shared!.send(host: deadHost, command: .getRequest, community: "public", oid: oid) }
        try await Task.sleep(nanoseconds: 500_000_000)
        SnmpSender.shared!.reset()
        let result = await pending.value
        guard case .failure(let error) = result, let snmpError = error as? SnmpError, case .noResponse = snmpError else {
            return XCTFail("expected noResponse, got \(result)")
        }
    }
}
