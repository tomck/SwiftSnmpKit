//
//  SnmpV3Keys.swift
//
//  USM key derivation and HMAC for every authentication protocol,
//  replacing the per-hash copies that used to live in SnmpV3Message.
//

import Foundation
import Crypto
import CryptoSwift

extension SnmpV3Authentication {
    /// One-shot hash for this protocol, or nil for `.noAuth` / `.yes`.
    internal func digest(_ data: Data) -> Data? {
        switch self {
        case .md5:
            return Data(Insecure.MD5.hash(data: data))
        case .sha1:
            return Data(Insecure.SHA1.hash(data: data))
        case .sha224:
            // swift-crypto has no SHA-224, so this one comes from CryptoSwift.
            return Data(SHA2(variant: .sha224).calculate(for: [UInt8](data)))
        case .sha256:
            return Data(SHA256.hash(data: data))
        case .sha384:
            return Data(SHA384.hash(data: data))
        case .sha512:
            return Data(SHA512.hash(data: data))
        case .noAuth, .yes:
            return nil
        }
    }

    /// Hash block size in bytes (the HMAC pad length).
    internal var blockSize: Int {
        switch self {
        case .sha384, .sha512:
            return 128
        default:
            return 64
        }
    }

    /// Length of the localized key: the full digest (RFC 3414 A.2, RFC 7860 section 9.3).
    internal var keyLength: Int {
        switch self {
        case .md5: return 16
        case .sha1: return 20
        case .sha224: return 28
        case .sha256: return 32
        case .sha384: return 48
        case .sha512: return 64
        case .noAuth, .yes: return 0
        }
    }

    /// Length of msgAuthenticationParameters: the truncated HMAC
    /// (RFC 3414 section 6.3.1 / 7.3.1, RFC 7860 section 4.2.1).
    internal var macLength: Int {
        switch self {
        case .md5, .sha1: return 12
        case .sha224: return 16
        case .sha256: return 24
        case .sha384: return 32
        case .sha512: return 48
        case .noAuth, .yes: return 0
        }
    }
}

extension SnmpV3Message {
    /// RFC 3414 section 11.2: a USM password must be at least 8 octets.
    internal static let minimumPasswordLength = 8

    /// Password-to-key followed by key localization (RFC 3414 appendix A.2, RFC 7860 section 9.3):
    /// Ku = H(1 MiB of the repeated password), Kul = H(Ku || engineID || Ku).
    ///
    /// - Throws: `SnmpError.passwordTooShort` for passwords under 8 octets,
    ///   `SnmpError.unsupportedType` for `.noAuth` / `.yes`.
    internal static func passwordToKey(password: String, engineId: Data, authentication: SnmpV3Authentication) throws -> Data {
        return try passwordToKey(passwordData: Data(password.utf8), engineId: engineId, authentication: authentication)
    }

    /// Same as `passwordToKey(password:engineId:authentication:)` for a password given as raw bytes.
    /// Reeder key extension uses this, with an earlier localized key as the "password".
    internal static func passwordToKey(passwordData: Data, engineId: Data, authentication: SnmpV3Authentication) throws -> Data {
        guard passwordData.count >= minimumPasswordLength else {
            throw SnmpError.passwordTooShort
        }
        let megabyte = 1_048_576
        var stretched = Data(capacity: megabyte + passwordData.count)
        while stretched.count < megabyte {
            stretched.append(passwordData)
        }
        guard let ku = authentication.digest(stretched.prefix(megabyte)),
              let kul = authentication.digest(ku + engineId + ku) else {
            throw SnmpError.unsupportedType
        }
        return kul
    }

    /// HMAC over the whole message (with zeroed msgAuthenticationParameters), truncated to the
    /// protocol's MAC length (RFC 3414 section 6.3.1, RFC 7860 section 4.2.1).
    internal static func authenticationParameters(messageData: Data, authKey: Data, authentication: SnmpV3Authentication) -> Data? {
        let blockSize = authentication.blockSize
        // Keys longer than a block would be hashed first (RFC 2104); USM keys never are.
        guard authKey.count <= blockSize else { return nil }
        let paddedKey = authKey + Data(count: blockSize - authKey.count)
        let innerPad = Data(paddedKey.map { $0 ^ 0x36 })
        let outerPad = Data(paddedKey.map { $0 ^ 0x5c })
        guard let inner = authentication.digest(innerPad + messageData),
              let outer = authentication.digest(outerPad + inner) else {
            return nil
        }
        return outer.prefix(authentication.macLength)
    }

    /// Convenience used by tests and callers holding a password: localizes the key, then signs.
    internal static func authenticationParameters(messageData: Data, password: String, engineId: Data, authentication: SnmpV3Authentication) throws -> Data {
        let key = try passwordToKey(password: password, engineId: engineId, authentication: authentication)
        guard let mac = authenticationParameters(messageData: messageData, authKey: key, authentication: authentication) else {
            throw SnmpError.unsupportedType
        }
        return mac
    }
}
