//
//  SnmpV3Privacy.swift
//

import Foundation

/// SNMPv3 USM privacy (encryption) protocol, used when a privacy password is given.
///
/// Every case is AES in 128-bit CFB mode with the RFC 3826 IV
/// (engineBoots ‖ engineTime ‖ 8-byte salt); only the key length differs.
/// The key starts as the privacy password localized with the user's
/// *authentication* hash (RFC 3414 A.2).
///
/// Only AES-128 has an RFC. For AES-192 and AES-256 the localized key is often
/// shorter than the AES key, and vendors extend it in one of two incompatible ways.
/// Pick the one the agent was configured with; the wrong one fails to decrypt.
/// The two only differ when the authentication hash is shorter than the AES key:
/// AES-192 with MD5 or SHA-1, and AES-256 with MD5, SHA-1 or SHA-224. Otherwise no
/// extension happens and both give the same key.
///
/// | Case                | net-snmp name | Key extension                         | Protocol OID               |
/// |---------------------|---------------|---------------------------------------|----------------------------|
/// | `.aes128`           | `AES`         | none (RFC 3826)                       | 1.3.6.1.6.3.10.1.2.4       |
/// | `.aes192Blumenthal` | `AES192`      | draft-blumenthal-aes-usm-04           | 1.3.6.1.4.1.14832.1.3      |
/// | `.aes256Blumenthal` | `AES256`      | draft-blumenthal-aes-usm-04           | 1.3.6.1.4.1.14832.1.4      |
/// | `.aes192Reeder`     | `AES192C`     | Reeder / Cisco (draft-reeder-snmpv3-usm-3desede) | 1.3.6.1.4.1.9.12.6.1.1 |
/// | `.aes256Reeder`     | `AES256C`     | Reeder / Cisco (draft-reeder-snmpv3-usm-3desede) | 1.3.6.1.4.1.9.12.6.1.2 |
public enum SnmpV3Privacy: CaseIterable {
    /// AES-128-CFB (RFC 3826): the first 16 bytes of the localized key. net-snmp: `AES`.
    case aes128
    /// AES-192-CFB with the key extended per draft-blumenthal-aes-usm-04:
    /// repeat `Kul = Kul ‖ H(Kul)` until long enough. net-snmp: `AES192`.
    case aes192Blumenthal
    /// AES-256-CFB with the key extended per draft-blumenthal-aes-usm-04:
    /// repeat `Kul = Kul ‖ H(Kul)` until long enough. net-snmp: `AES256`.
    case aes256Blumenthal
    /// AES-192-CFB with the key extended the Reeder / Cisco way:
    /// repeat `Kul = Kul ‖ localize(passwordToKey(Kul))`. net-snmp: `AES192C`.
    case aes192Reeder
    /// AES-256-CFB with the key extended the Reeder / Cisco way:
    /// repeat `Kul = Kul ‖ localize(passwordToKey(Kul))`. net-snmp: `AES256C`.
    case aes256Reeder

    /// AES key length in bytes.
    public var keyLength: Int {
        switch self {
        case .aes128: return 16
        case .aes192Blumenthal, .aes192Reeder: return 24
        case .aes256Blumenthal, .aes256Reeder: return 32
        }
    }
}
