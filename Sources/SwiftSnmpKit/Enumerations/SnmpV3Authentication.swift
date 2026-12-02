//
//  File.swift
//  
//
//  Created by Darrell Root on 7/20/22.
//

import Foundation

/// SNMPv3 USM authentication protocol.
///
/// The SHA-2 cases are the HMAC-SHA-2 protocols of RFC 7860. Each uses the full digest
/// as the localized key and sends a truncated HMAC:
///
/// | Case      | RFC 7860 name                  | Key bytes | MAC bytes |
/// |-----------|--------------------------------|-----------|-----------|
/// | `.sha224` | usmHMAC128SHA224AuthProtocol   | 28        | 16        |
/// | `.sha256` | usmHMAC192SHA256AuthProtocol   | 32        | 24        |
/// | `.sha384` | usmHMAC256SHA384AuthProtocol   | 48        | 32        |
/// | `.sha512` | usmHMAC384SHA512AuthProtocol   | 64        | 48        |
///
/// `.sha1` is usmHMACSHAAuthProtocol (RFC 3414): 20-byte key, 12-byte MAC.
public enum SnmpV3Authentication {
    case noAuth
    case md5  // never successfully tested
    case sha1
    /// HMAC-SHA-224 with a 16-byte MAC (RFC 7860). net-snmp calls it `SHA-224`.
    case sha224
    case sha256
    /// HMAC-SHA-384 with a 32-byte MAC (RFC 7860). net-snmp calls it `SHA-384`.
    case sha384
    case sha512
    case yes // for inbound replies where we don't know the type of authentication
}
