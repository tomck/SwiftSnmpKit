//
//  SnmpV3PrivacyTests.swift
//
//  Known-answer tests for AES-192 / AES-256 privacy keys, both key-extension schemes.
//
//  Source of the vectors: net-snmp 5.9.3 (Debian 12 package, built with
//  --enable-blumenthal-aes) on a throwaway test agent, with test-only passwords:
//    createUser sha224aes128  SHA-224 "sha224password" AES     "aes128password"
//    createUser sha224aes192  SHA-224 "sha224password" AES192  "aes192password"
//    createUser sha224aes256  SHA-224 "sha224password" AES256  "aes256password"
//    createUser sha224aes192c SHA-224 "sha224password" AES192C "aes192cpassword"
//    createUser sha224aes256c SHA-224 "sha224password" AES256C "aes256cpassword"
//    createUser sha1aes256    SHA     "sha1password"   AES256  "aes256password"
//    createUser sha1aes256c   SHA     "sha1password"   AES256C "aes256cpassword"
//    createUser sha384aes256  SHA-384 "sha384password" AES256  "aes256password"
//    createUser sha1aes192    SHA     "sha1password"   AES192  "aes192password"
//    createUser sha1aes192c   SHA     "sha1password"   AES192C "aes192cpassword"
//  - Keys: the privKey of each `usmUser` line snmpd wrote to its persistent store,
//    which net-snmp has already extended (netsnmp_extend_kul) and cut to the AES key length.
//  - Packets: encrypted GET requests printed by `snmpget -d`, encrypted by net-snmp.
//

import XCTest
import CryptoSwift
@testable import SwiftSnmpKit

class SnmpV3PrivacyTests: XCTestCase {
    static let engineIdHex = "80001f88808e333c2b71b00f6b00000000"
    static let engineId = engineIdHex.hexstream!

    // MARK: Keys

    func testSha224Aes128Key() throws {
        try assertKey("e547d71a3667623eaced5bff1a1e8e27", password: "aes128password", authentication: .sha224, privacy: .aes128)
    }

    /// SHA-224 gives 28 bytes; Blumenthal appends SHA-224 of those 28 bytes (only 4 bytes needed for 32).
    func testSha224Aes192BlumenthalKey() throws {
        try assertKey("2caff95ede7b6086527c89becc127f773938b92883d47c6e", password: "aes192password", authentication: .sha224, privacy: .aes192Blumenthal)
    }

    func testSha224Aes256BlumenthalKey() throws {
        try assertKey("5072b6ad6f6775ccf7a635a96c9b4351c1b7b43a3ac1d2b6ed5609a62c3ce9c8", password: "aes256password", authentication: .sha224, privacy: .aes256Blumenthal)
    }

    func testSha224Aes192ReederKey() throws {
        try assertKey("1ae48acb2e9139cff3d1115bfe48872ecba701543cb5e627", password: "aes192cpassword", authentication: .sha224, privacy: .aes192Reeder)
    }

    func testSha224Aes256ReederKey() throws {
        try assertKey("5949ef34ee57f43a262b446daa25dae6a7a4d53ad497ccba4813461a41643e15", password: "aes256cpassword", authentication: .sha224, privacy: .aes256Reeder)
    }

    /// SHA-1 gives 20 bytes, so AES-256 needs 12 more: the two schemes diverge after byte 20.
    func testSha1Aes256BlumenthalKey() throws {
        try assertKey("c26aa865627f95242f9e849dee0e6f050420f7b40bc25db966b04df9ddd0c41c", password: "aes256password", authentication: .sha1, privacy: .aes256Blumenthal)
    }

    func testSha1Aes256ReederKey() throws {
        try assertKey("953edb4830b1711caae377bc28e0571d7ed7649efd6d062cf9d0075f0139b66d", password: "aes256cpassword", authentication: .sha1, privacy: .aes256Reeder)
    }

    /// SHA-1 gives 20 bytes and AES-192 needs 24, so the schemes differ after byte 20.
    /// From a later run of the same agent, which had generated a new engineID:
    ///   createUser sha1aes192  SHA "sha1password" AES192  "aes192password"
    ///   createUser sha1aes192c SHA "sha1password" AES192C "aes192cpassword"
    func testSha1Aes192Keys() throws {
        let engineId = "80001f8880113cd42a60b20f6b00000000".hexstream!
        let blumenthal = try SnmpV3Message.privacyKey(password: "aes192password", engineId: engineId, authentication: .sha1, privacy: .aes192Blumenthal)
        XCTAssertEqual(Data(blumenthal), "6b59ca90e6c6e5839556c07a2c1ba961c976005dace1344d".hexstream!)
        let reeder = try SnmpV3Message.privacyKey(password: "aes192cpassword", engineId: engineId, authentication: .sha1, privacy: .aes192Reeder)
        XCTAssertEqual(Data(reeder), "3a70039ef2f858620a1d97ed7b2da43c4457c00e6615da47".hexstream!)
        // The auth key from the same usmUser lines, as a check on the engineID.
        XCTAssertEqual(try SnmpV3Message.passwordToKey(password: "sha1password", engineId: engineId, authentication: .sha1), "ff67e08cae4e9cebea703ef5099719531b77701c".hexstream!)
    }

    /// SHA-384 already gives 48 bytes, so no extension: the key is the first 32.
    func testSha384Aes256Key() throws {
        try assertKey("d8e22770756f91e44adc46fa3e4c84bf633a8a2b6bde887a4f130fa09512f47c", password: "aes256password", authentication: .sha384, privacy: .aes256Blumenthal)
        try assertKey("d8e22770756f91e44adc46fa3e4c84bf633a8a2b6bde887a4f130fa09512f47c", password: "aes256password", authentication: .sha384, privacy: .aes256Reeder)
    }

    /// Both schemes keep the localized key as the prefix and only differ in what they append.
    func testSchemesShareLocalizedPrefix() throws {
        let blumenthal = try SnmpV3Message.privacyKey(password: "aes256password", engineId: Self.engineId, authentication: .sha1, privacy: .aes256Blumenthal)
        let reeder = try SnmpV3Message.privacyKey(password: "aes256password", engineId: Self.engineId, authentication: .sha1, privacy: .aes256Reeder)
        XCTAssertEqual(Array(blumenthal.prefix(20)), Array(reeder.prefix(20)))
        XCTAssertNotEqual(Array(blumenthal.suffix(12)), Array(reeder.suffix(12)))
    }

    /// SHA-224's 28-byte key already covers AES-192's 24, so neither scheme extends it:
    /// net-snmp's AES192 and AES192C users with the same passwords share a key.
    func testSha224Aes192NeedsNoExtension() throws {
        let blumenthal = try SnmpV3Message.privacyKey(password: "aes192password", engineId: Self.engineId, authentication: .sha224, privacy: .aes192Blumenthal)
        let reeder = try SnmpV3Message.privacyKey(password: "aes192password", engineId: Self.engineId, authentication: .sha224, privacy: .aes192Reeder)
        XCTAssertEqual(blumenthal, reeder)
        XCTAssertEqual(Data(blumenthal), try SnmpV3Message.passwordToKey(password: "aes192password", engineId: Self.engineId, authentication: .sha224).prefix(24))
    }

    func testMessageUsesPrivacyKeyLength() {
        for privacy in SnmpV3Privacy.allCases {
            let message = SnmpV3Message(engineId: Self.engineIdHex, userName: "u", type: .getRequest, variableBindings: [SnmpVariableBinding(oid: SnmpOid("1.3.6.1.2.1.1.5.0")!)], authenticationType: .sha224, authPassword: "sha224password", privPassword: "privpassword", privacy: privacy, engineBoots: 1, engineTime: 23)
            XCTAssertEqual(message?.privKey?.count, privacy.keyLength, "\(privacy)")
        }
    }

    // MARK: Decrypting net-snmp's packets

    func testDecryptNetSnmpAes192Blumenthal() throws {
        try assertDecrypts("30819402010330110204350730aa020300ffe304010702010304453043041180001f88808e333c2b71b00f6b00000000020101020117040c736861323234616573313932041060ad1c635a56138378f370093d31a2d00408c99a8495b22515740435e3c0ed8059abe7156483a565e17d75c03514c37d94e864f1aa5004b90a268e98c7184964b48d0af2c040ecc83938e5df2ec41da130",
                           password: "aes192password", privacy: .aes192Blumenthal, wrongPrivacy: nil)
    }

    func testDecryptNetSnmpAes256Blumenthal() throws {
        try assertDecrypts("308194020103301102046b1bb434020300ffe304010702010304453043041180001f88808e333c2b71b00f6b00000000020101020117040c7368613232346165733235360410c19473a0aaadd2ebd5edaefeb0c300fa0408ef37ae47ab3e4c8b043551db8474e250ea92c0533ffb06767ee82aa4955b85f6440bc99cb2b51ea8568e9cbd10c05c5d295a434350da43cd2cbf0163fa64d2",
                           password: "aes256password", privacy: .aes256Blumenthal, wrongPrivacy: .aes256Reeder)
    }

    func testDecryptNetSnmpAes192Reeder() throws {
        try assertDecrypts("308195020103301102045647fd42020300ffe304010702010304463044041180001f88808e333c2b71b00f6b00000000020101020117040d736861323234616573313932630410c4104720a9e7d57bd39520f594ab266904080cc89147fb3f0f3e0435d932e06c9cb929126b30737f136f60f60893cee2302714d30edb93c7b4b51fba40d46aa794ec60fb9a32c4903a639cebc0c8ceb667",
                           password: "aes192cpassword", privacy: .aes192Reeder, wrongPrivacy: nil)
    }

    func testDecryptNetSnmpAes256Reeder() throws {
        try assertDecrypts("308195020103301102041bb20259020300ffe304010702010304463044041180001f88808e333c2b71b00f6b00000000020101020117040d73686132323461657332353663041015b30861819fb6052e6723efff5664de040813692f509a3d843304355a7294c448afcaf15acaec69b16f596e9289f0a1d14c39db169eed592a6b64fb09dac63a251871c4805dca265169d7d7c2f3a52092",
                           password: "aes256cpassword", privacy: .aes256Reeder, wrongPrivacy: .aes256Blumenthal)
    }

    // MARK: Helpers

    private func assertKey(_ expectedHex: String, password: String, authentication: SnmpV3Authentication, privacy: SnmpV3Privacy, file: StaticString = #filePath, line: UInt = #line) throws {
        let key = try SnmpV3Message.privacyKey(password: password, engineId: Self.engineId, authentication: authentication, privacy: privacy)
        XCTAssertEqual(Data(key), expectedHex.hexstream!, file: file, line: line)
        XCTAssertEqual(key.count, privacy.keyLength, file: file, line: line)
    }

    /// Decrypts the scopedPDU of a net-snmp request (SHA-224 auth) with our key and checks it is the
    /// expected plaintext: SEQUENCE { contextEngineID, contextName, GetRequest }. The other
    /// extension scheme's key (`wrongPrivacy`, when the schemes give different keys) must not produce that.
    private func assertDecrypts(_ packetHex: String, password: String, privacy: SnmpV3Privacy, wrongPrivacy: SnmpV3Privacy?, file: StaticString = #filePath, line: UInt = #line) throws {
        let packet = packetHex.hexstream!
        guard case .sequence(let message) = try AsnValue(data: packet), message.count == 4,
              case .octetString(let securityParametersData) = message[2],
              case .octetString(let encrypted) = message[3],
              case .sequence(let usm) = try AsnValue(data: securityParametersData), usm.count == 6,
              case .integer(let boots) = usm[1], case .integer(let time) = usm[2],
              case .octetString(let mac) = usm[4], case .octetString(let salt) = usm[5] else {
            return XCTFail("unexpected packet layout", file: file, line: line)
        }
        let iv = Int(boots).bigEndianData + Int(time).bigEndianData + salt
        XCTAssertEqual(iv.count, 16, file: file, line: line)

        let key = try SnmpV3Message.privacyKey(password: password, engineId: Self.engineId, authentication: .sha224, privacy: privacy)
        let plaintext = try AES(key: key, blockMode: CFB(iv: [UInt8](iv)), padding: .noPadding).decrypt([UInt8](encrypted))
        // SwiftSnmpKit only parses response PDUs, so check the bytes: 30 len, 04 11 <engineID>,
        // 04 00 (empty contextName), a0 (GetRequest), and that the lengths add up.
        let bytes = Data(plaintext)
        XCTAssertEqual(bytes.first, 0x30, file: file, line: line)
        XCTAssertEqual(Int(bytes[1]), bytes.count - 2, "scopedPDU length", file: file, line: line)
        let expectedPrefix = Data([0x04, UInt8(Self.engineId.count)]) + Self.engineId + Data([0x04, 0x00, 0xa0])
        XCTAssertEqual(bytes.dropFirst(2).prefix(expectedPrefix.count), expectedPrefix, file: file, line: line)

        // The packet is also signed with SHA-224 by net-snmp; check that MAC too.
        var blanked = packet
        blanked.replaceSubrange(try XCTUnwrap(packet.range(of: mac), file: file, line: line), with: Data(count: mac.count))
        let computedMac = try SnmpV3Message.authenticationParameters(messageData: blanked, password: "sha224password", engineId: Self.engineId, authentication: .sha224)
        XCTAssertEqual(computedMac, mac, file: file, line: line)

        guard let wrongPrivacy = wrongPrivacy else { return }
        let wrongKey = try SnmpV3Message.privacyKey(password: password, engineId: Self.engineId, authentication: .sha224, privacy: wrongPrivacy)
        let garbage = try AES(key: wrongKey, blockMode: CFB(iv: [UInt8](iv)), padding: .noPadding).decrypt([UInt8](encrypted))
        XCTAssertNotEqual(Data(garbage).dropFirst(2).prefix(expectedPrefix.count), expectedPrefix, "\(wrongPrivacy) should not decrypt a \(privacy) packet", file: file, line: line)
    }
}
