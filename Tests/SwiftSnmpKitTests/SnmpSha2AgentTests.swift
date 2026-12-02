//
//  SnmpSha2AgentTests.swift
//

import XCTest
import SwiftSnmpKit

/// Live SNMPv3 SHA-224 / SHA-384 tests. Skipped unless the agent has these users.
///
/// Set SWIFTSNMPKIT_TEST_SHA2=1 to run them. The agent must have:
///   createUser sha224user SHA-224 "sha224password"
///   createUser sha384user SHA-384 "sha384password"
///   rouser sha224user auth
///   rouser sha384user auth
/// Host comes from SWIFTSNMPKIT_TEST_AGENT (default 192.168.4.120).
/// Port comes from SnmpSender.snmpPort (default 161).
class SnmpSha2AgentTests: XCTestCase {
    private static let environment = ProcessInfo.processInfo.environment
    private static let oid = "1.3.6.1.2.1.1.5.0" // sysName

    override func setUpWithError() throws {
        try XCTSkipUnless(Self.environment["SWIFTSNMPKIT_TEST_SHA2"] == "1",
                          "Set SWIFTSNMPKIT_TEST_SHA2=1 when the agent has the sha224user and sha384user users")
    }

    private var agent: String { Self.environment["SWIFTSNMPKIT_TEST_AGENT"] ?? "192.168.4.120" }

    func testV3Sha224Get() async throws {
        let result = await SnmpSender.shared!.send(host: agent, userName: "sha224user", pduType: .getRequest, oid: Self.oid, authenticationType: .sha224, authPassword: "sha224password")
        assertSysName(result)
    }

    func testV3Sha384Get() async throws {
        let result = await SnmpSender.shared!.send(host: agent, userName: "sha384user", pduType: .getRequest, oid: Self.oid, authenticationType: .sha384, authPassword: "sha384password")
        assertSysName(result)
    }

    /// The agent must reject a SHA-224 user signed with the wrong password.
    func testV3Sha224WrongPassword() async throws {
        let result = await SnmpSender.shared!.send(host: agent, userName: "sha224user", pduType: .getRequest, oid: Self.oid, authenticationType: .sha224, authPassword: "wrongpassword")
        guard case .failure = result else {
            return XCTFail("wrong SHA-224 password was accepted")
        }
    }

    private func assertSysName(_ result: Result<SnmpVariableBinding, Error>, file: StaticString = #filePath, line: UInt = #line) {
        switch result {
        case .failure(let error):
            XCTFail("get failed: \(error.localizedDescription)", file: file, line: line)
        case .success(let variableBinding):
            XCTAssertEqual(variableBinding.oid, SnmpOid(Self.oid)!, file: file, line: line)
        }
    }
}
