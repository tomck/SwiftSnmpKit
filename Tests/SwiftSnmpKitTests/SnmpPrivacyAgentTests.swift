//
//  SnmpPrivacyAgentTests.swift
//

import XCTest
import SwiftSnmpKit

/// Live SNMPv3 AES-192 / AES-256 tests, both key-extension schemes. Skipped unless the agent
/// has these users.
///
/// Set SWIFTSNMPKIT_TEST_AES256=1 to run them. The agent (net-snmp built with
/// --enable-blumenthal-aes) must have:
///   createUser sha224aes128  SHA-224 "sha224password" AES     "aes128password"
///   createUser sha224aes192  SHA-224 "sha224password" AES192  "aes192password"
///   createUser sha224aes256  SHA-224 "sha224password" AES256  "aes256password"
///   createUser sha224aes192c SHA-224 "sha224password" AES192C "aes192cpassword"
///   createUser sha224aes256c SHA-224 "sha224password" AES256C "aes256cpassword"
///   createUser sha1aes192    SHA     "sha1password"   AES192  "aes192password"
///   createUser sha1aes192c   SHA     "sha1password"   AES192C "aes192cpassword"
///   createUser sha1aes256    SHA     "sha1password"   AES256  "aes256password"
///   createUser sha1aes256c   SHA     "sha1password"   AES256C "aes256cpassword"
///   createUser sha384aes256  SHA-384 "sha384password" AES256  "aes256password"
/// each with `rouser <name> priv`.
/// Host comes from SWIFTSNMPKIT_TEST_AGENT (default 192.168.4.120).
/// Port comes from SnmpSender.snmpPort (default 161).
class SnmpPrivacyAgentTests: XCTestCase {
    private static let environment = ProcessInfo.processInfo.environment
    private static let oid = "1.3.6.1.2.1.1.5.0" // sysName

    override func setUpWithError() throws {
        try XCTSkipUnless(Self.environment["SWIFTSNMPKIT_TEST_AES256"] == "1",
                          "Set SWIFTSNMPKIT_TEST_AES256=1 when the agent has the AES-192/256 users")
    }

    private var agent: String { Self.environment["SWIFTSNMPKIT_TEST_AGENT"] ?? "192.168.4.120" }

    func testSha224Aes128() async { await get("sha224aes128", .sha224, "sha224password", "aes128password", .aes128) }
    func testSha224Aes192Blumenthal() async { await get("sha224aes192", .sha224, "sha224password", "aes192password", .aes192Blumenthal) }
    func testSha224Aes256Blumenthal() async { await get("sha224aes256", .sha224, "sha224password", "aes256password", .aes256Blumenthal) }
    func testSha224Aes192Reeder() async { await get("sha224aes192c", .sha224, "sha224password", "aes192cpassword", .aes192Reeder) }
    func testSha224Aes256Reeder() async { await get("sha224aes256c", .sha224, "sha224password", "aes256cpassword", .aes256Reeder) }
    func testSha1Aes192Blumenthal() async { await get("sha1aes192", .sha1, "sha1password", "aes192password", .aes192Blumenthal) }
    func testSha1Aes192Reeder() async { await get("sha1aes192c", .sha1, "sha1password", "aes192cpassword", .aes192Reeder) }
    func testSha1Aes256Blumenthal() async { await get("sha1aes256", .sha1, "sha1password", "aes256password", .aes256Blumenthal) }
    func testSha1Aes256Reeder() async { await get("sha1aes256c", .sha1, "sha1password", "aes256cpassword", .aes256Reeder) }
    func testSha384Aes256() async { await get("sha384aes256", .sha384, "sha384password", "aes256password", .aes256Blumenthal) }

    /// The schemes give different keys for SHA-1 + AES-256, so the wrong one must not get a reply.
    func testSha1Aes256WrongScheme() async {
        let result = await SnmpSender.shared!.send(host: agent, userName: "sha1aes256", pduType: .getRequest, oid: Self.oid, authenticationType: .sha1, authPassword: "sha1password", privPassword: "aes256password", privacy: .aes256Reeder)
        guard case .failure = result else {
            return XCTFail("a Blumenthal AES-256 user answered a Reeder-keyed request")
        }
    }

    private func get(_ userName: String, _ authentication: SnmpV3Authentication, _ authPassword: String, _ privPassword: String, _ privacy: SnmpV3Privacy, file: StaticString = #filePath, line: UInt = #line) async {
        let result = await SnmpSender.shared!.send(host: agent, userName: userName, pduType: .getRequest, oid: Self.oid, authenticationType: authentication, authPassword: authPassword, privPassword: privPassword, privacy: privacy)
        switch result {
        case .failure(let error):
            XCTFail("\(userName) get failed: \(error.localizedDescription)", file: file, line: line)
        case .success(let variableBinding):
            XCTAssertEqual(variableBinding.oid, SnmpOid(Self.oid)!, file: file, line: line)
        }
    }
}
