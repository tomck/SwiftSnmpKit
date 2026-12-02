//
//  SnmpV3Sha2AuthTests.swift
//
//  Known-answer tests for SHA-224 / SHA-384 authentication (RFC 7860).
//
//  Source of the vectors: net-snmp 5.9.3 (Debian 12 package, snmpd + snmpget) on a
//  throwaway test agent, with test-only passwords:
//    createUser sha224user SHA-224 "sha224password"
//    createUser sha384user SHA-384 "sha384password"
//  - Localized keys: the `usmUser` lines snmpd wrote to its persistent store.
//  - Packets: the authenticated GET requests printed by `snmpget -d`, signed by net-snmp.
//

import XCTest
@testable import SwiftSnmpKit

class SnmpV3Sha2AuthTests: XCTestCase {
    /// snmpd's engineID on the test agent.
    static let engineId = "80001f88808e333c2b71b00f6b00000000".hexstream!

    // MARK: Key localization (RFC 3414 A.2 with the RFC 7860 hashes)

    func testSha224LocalizedKey() throws {
        let key = try SnmpV3Message.passwordToKey(password: "sha224password", engineId: Self.engineId, authentication: .sha224)
        XCTAssertEqual(key, "2875c38f4b99f6cba3d0b79f116dcf4df62657a9f9e7a4e8a7d320a2".hexstream!)
        XCTAssertEqual(key.count, 28)
    }

    func testSha384LocalizedKey() throws {
        let key = try SnmpV3Message.passwordToKey(password: "sha384password", engineId: Self.engineId, authentication: .sha384)
        XCTAssertEqual(key, "ce990423a23edc4abd5634b7c7145e8a9027525889b772e700d124bccda1d25b254f903706dfa5fa14aad8168ab5ffa7".hexstream!)
        XCTAssertEqual(key.count, 48)
    }

    /// RFC 3414 A.3.2 (maplesyrup) still holds for SHA-1 through the shared code path.
    func testSha1LocalizedKeyRfc3414() throws {
        let key = try SnmpV3Message.passwordToKey(password: "maplesyrup", engineId: Data([0,0,0,0,0,0,0,0,0,0,0,2]), authentication: .sha1)
        XCTAssertEqual(key, "6695febc9288e36282235fc7151f128497b38f3f".hexstream!)
    }

    // MARK: HMAC over net-snmp's own packets

    /// SHA-224 GET request from snmpget; msgAuthenticationParameters (16 bytes) is 0a7fd28a399fc3f88b438685bed31212.
    func testSha224MacMatchesNetSnmp() throws {
        let packet = "3081880201033011020443c427c1020300ffe3040105020103043b3039041180001f88808e333c2b71b00f6b00000000020101020117040a7368613232347573657204100a7fd28a399fc3f88b438685bed3121204003033041180001f88808e333c2b71b00f6b000000000400a01c020419a557bc020100020100300e300c06082b060102010105000500".hexstream!
        try assertMac(packet: packet, mac: "0a7fd28a399fc3f88b438685bed31212".hexstream!, password: "sha224password", authentication: .sha224)
    }

    /// SHA-384 GET request from snmpget; msgAuthenticationParameters is 32 bytes.
    func testSha384MacMatchesNetSnmp() throws {
        let packet = "308198020103301102041ddf7a1b020300ffe3040105020103044b3049041180001f88808e333c2b71b00f6b00000000020101020117040a736861333834757365720420f409c90f6eb843d97102cec0907302f7cb14aadd2f30dfdf59b374a34d9ff38404003033041180001f88808e333c2b71b00f6b000000000400a01c02043b73f459020100020100300e300c06082b060102010105000500".hexstream!
        try assertMac(packet: packet, mac: "f409c90f6eb843d97102cec0907302f7cb14aadd2f30dfdf59b374a34d9ff384".hexstream!, password: "sha384password", authentication: .sha384)
    }

    func testMacLengthsRfc7860() {
        XCTAssertEqual(SnmpV3Authentication.sha1.macLength, 12)
        XCTAssertEqual(SnmpV3Authentication.sha224.macLength, 16)
        XCTAssertEqual(SnmpV3Authentication.sha256.macLength, 24)
        XCTAssertEqual(SnmpV3Authentication.sha384.macLength, 32)
        XCTAssertEqual(SnmpV3Authentication.sha512.macLength, 48)
    }

    /// Building a SHA-224 message produces a 16-byte MAC in the right place, and the same
    /// MAC we compute directly over the blanked message.
    func testSha224MessageCarriesMac() throws {
        guard let message = SnmpV3Message(engineId: "80001f88808e333c2b71b00f6b00000000", userName: "sha224user", type: .getRequest, variableBindings: [SnmpVariableBinding(oid: SnmpOid("1.3.6.1.2.1.1.5.0")!)], authenticationType: .sha224, authPassword: "sha224password", engineBoots: 1, engineTime: 23) else {
            return XCTFail("message init failed")
        }
        let expected = try SnmpV3Message.authenticationParameters(messageData: message.asnBlankAuth.asnData, password: "sha224password", engineId: Self.engineId, authentication: .sha224)
        XCTAssertEqual(expected.count, 16)
        XCTAssertNotNil(message.asnData.range(of: expected))
    }

    // MARK: Short passwords throw instead of crashing

    func testShortPasswordThrows() {
        for authentication in [SnmpV3Authentication.sha1, .sha224, .sha256, .sha384, .sha512] {
            XCTAssertThrowsError(try SnmpV3Message.passwordToKey(password: "short", engineId: Self.engineId, authentication: authentication)) { error in
                XCTAssertEqual(error as? SnmpError, .passwordTooShort)
            }
        }
    }

    func testShortPasswordFailsMessageInit() {
        XCTAssertNil(SnmpV3Message(engineId: "80001f88808e333c2b71b00f6b00000000", userName: "u", type: .getRequest, variableBindings: [SnmpVariableBinding(oid: SnmpOid("1.3.6.1.2.1.1.5.0")!)], authenticationType: .sha384, authPassword: "short", engineBoots: 1, engineTime: 1))
        XCTAssertNil(SnmpV3Message(engineId: "80001f88808e333c2b71b00f6b00000000", userName: "u", type: .getRequest, variableBindings: [SnmpVariableBinding(oid: SnmpOid("1.3.6.1.2.1.1.5.0")!)], authenticationType: .sha224, authPassword: "longenough", privPassword: "short", engineBoots: 1, engineTime: 1))
    }

    /// Zeroes the MAC inside `packet`, recomputes it, and checks it matches what net-snmp sent.
    private func assertMac(packet: Data, mac: Data, password: String, authentication: SnmpV3Authentication, file: StaticString = #filePath, line: UInt = #line) throws {
        let range = try XCTUnwrap(packet.range(of: mac), "MAC not found in packet", file: file, line: line)
        var blanked = packet
        blanked.replaceSubrange(range, with: Data(count: mac.count))
        let computed = try SnmpV3Message.authenticationParameters(messageData: blanked, password: password, engineId: Self.engineId, authentication: authentication)
        XCTAssertEqual(computed, mac, file: file, line: line)
    }
}
