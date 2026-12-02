//
//  File.swift
//  
//
//  Created by Darrell Root on 7/15/22.
//

import Foundation
import Crypto
import CryptoSwift

/// Structure for a SNMPv3 Message.
public struct SnmpV3Message: CustomDebugStringConvertible {
    
    /// SNMP version.  .v3  for this structure.
    public private(set) var version: SnmpVersion = .v3
    /// SNMPv3 message ID
    internal var messageId: Int32
    /// SNMPv3 reply maxSize.  SwiftSnmpKit does not
    /// support fragmented SNMP replies
    internal var maxSize = 1400
    /// SNMPv3 authentication password, or nil if authentication disabled
    internal var authPassword: String?
    /// SNMPv3 privacy password, or nil if encryption disabled
    internal var privPassword: String?
    ///  Used for the "salt" sent with private SNMP messages
    internal var privParameters: Data
    ///  Localized authentication key, computed once in init (nil without authentication)
    internal private(set) var authKey: Data?
    ///  SNMPv3 privacy protocol, used when privPassword is set
    internal var privacy: SnmpV3Privacy = .aes128
    ///  The AES key for `privacy` (the priv password localized with the authentication
    ///  hash, extended if needed), computed once in init. Nil without privacy.
    internal private(set) var privKey: [UInt8]?
    /// see https://www.ietf.org/rfc/rfc3826.txt section 3.1.2.1
    internal var privInitializationVector: Data {
        return self.engineBoots.bigEndianData + self.engineTime.bigEndianData + self.privParameters
    }
    /// True on requests.  False on replies.
    private var reportable = true
    ///  TODO: This should be calcualated from the existence of a privacy password
    private var encrypted: Bool
    internal var authenticated: Bool {
        if self.authenticationType == .noAuth {
            return false
        } else {
            return true
        }
    }
    internal var authenticationType: SnmpV3Authentication
    private var flagsOctet: UInt8 { // octet string with 1 octet
        var flagOctet: UInt8 = 0
        if reportable {
            flagOctet += 4
        }
        if encrypted {
            flagOctet += 2
        }
        if authenticated {
            flagOctet += 1
        }
        return flagOctet
    }
    private var flagsAsn: AsnValue {
        return AsnValue.init(octetStringData: Data([flagsOctet]))
    }
    private var messageSecurityModel: UInt8 = 3

    internal private(set) var engineId: Data // example: 80000009034c710c19e30d
    private var engineIdAsn: AsnValue {
        return AsnValue(octetStringData: engineId)
    }
    internal var engineBoots: Int
    private var engineBootsAsn: AsnValue {
        return AsnValue.integer(Int64(engineBoots))
    }
    internal var engineTime: Int
    private var engineTimeAsn: AsnValue {
        return AsnValue.integer(Int64(engineTime))
    }

    private var userName: String
    private var userNameAsn: AsnValue {
        return AsnValue(octetString: userName)
    }
    //Message authentication paramters 12 octets when used
    /*private var authenticationParametersAsn = AsnValue(octetStringData: Data([0,0,0,0,0,0,0,0,0,0,0,0]))*/
    private var privacyParametersAsn: AsnValue {
        return AsnValue(octetStringData: self.privParameters)
    }
    private var contextName: String = ""
    private var contextNameAsn: AsnValue {
        return AsnValue.init(octetString: contextName)
    }
    internal var snmpPdu: SnmpPdu
    
    /// Description suitable for debugging.
    public var debugDescription: String {
        var result = "\(self.version) \(self.engineId) \(self.snmpPdu.pduType) requestId:\(self.messageId) errorStatus:\(self.snmpPdu.errorStatus) errorIndex:\(self.snmpPdu.errorIndex)\n"
        for variableBinding in self.snmpPdu.variableBindings {
            result += "  \(variableBinding)\n"
        }
        return result
    }
    
    /// Initializer for creating a SNMPv3 message for transmission
    /// - Parameters:
    ///   - engineId: SNMP agent engineID
    ///   - userName: SNMP agent username
    ///   - type: SNMP message type
    ///   - variableBindings: Array of variable bindings to request
    ///   - authenticationType: SNMP authentication type
    ///   - authPassword: SNMP authentication password in String format, or nil if disabled
    ///   - privPassword: SNMP privacy password in String format, or nil if disabled
    ///   - privacy: SNMP privacy protocol, used when privPassword is set
    ///   - engineBoots: SNMP agent EngineBoots
    ///   - engineTime: SNMP agent Engine boot time in seconds
    internal init?(engineId: String, userName: String, type: SnmpPduType, variableBindings: [SnmpVariableBinding], authenticationType: SnmpV3Authentication = .noAuth, authPassword: String? = nil, privPassword: String? = nil, privacy: SnmpV3Privacy = .aes128, engineBoots: Int, engineTime: Int) {
        let messageId = Int32.random(in: 0...Int32.max)
        self.messageId = messageId
        self.authenticationType = authenticationType
        guard let engineIdData = engineId.hexstream else {
            SnmpError.log("EngineID is not hexadecimal")
            return nil
        }
        self.engineId = engineIdData
        self.engineBoots = engineBoots
        self.engineTime = engineTime
        self.userName = userName
        // for now we are setting the requestID to be the same as the snmpv3 messageid
        let snmpPdu = SnmpPdu(type: type, requestId: messageId, variableBindings: variableBindings)
        self.snmpPdu = snmpPdu
        
        self.authPassword = authPassword
        if authPassword == nil && authenticationType != .noAuth {
            SnmpError.log("password must not be nil when using authentication")
            return nil
        }
        self.privPassword = privPassword
        self.privacy = privacy
        if privPassword != nil && authenticationType == .noAuth {
            SnmpError.log("SNMP privacy mode requires authentication")
            return nil
        }
        if privPassword == nil {
            self.encrypted = false
            self.privParameters = Data()
        } else {
            self.encrypted = true
            var privData = Data(count: 8)
            for position in 0..<8 {
                privData[position] = UInt8.random(in: 0...255)
            }
            self.privParameters = privData
        }
        // Localize the keys once here: it hashes a megabyte per password, and the
        // ASN properties below are read more than once per message.
        do {
            if let authPassword = authPassword, authenticationType != .noAuth {
                guard authenticationType != .yes else {
                    SnmpError.log(".yes is only valid for received messages")
                    return nil
                }
                self.authKey = try SnmpV3Message.passwordToKey(password: authPassword, engineId: engineIdData, authentication: authenticationType)
            }
            if let privPassword = privPassword {
                self.privKey = try SnmpV3Message.privacyKey(password: privPassword, engineId: engineIdData, authentication: authenticationType, privacy: privacy)
            }
        } catch SnmpError.passwordTooShort {
            SnmpError.log("SNMPv3 passwords must be at least \(SnmpV3Message.minimumPasswordLength) octets")
            return nil
        } catch {
            SnmpError.log("Unable to localize SNMPv3 keys: \(error)")
            return nil
        }
    }
    
    /// Outputs the ASN.1 encoding for the security parameters field
    private var usmSecurityParametersAsn: AsnValue {
        let unsigned = AsnValue.sequence([engineIdAsn,engineBootsAsn,engineTimeAsn,userNameAsn,blankAuthenticationParametersAsn,privacyParametersAsn])
        switch self.authenticationType {
        case .noAuth:
            return unsigned
        case .yes:
            SnmpError.log(".yes is invalid for generating authentication, trying to continue")
            return unsigned
        case .md5:
            fatalError("not implemented")
        case .sha1, .sha224, .sha256, .sha384, .sha512:
            guard let authKey = authKey,
                  let authData = SnmpV3Message.authenticationParameters(messageData: asnBlankAuth.asnData, authKey: authKey, authentication: authenticationType) else {
                SnmpError.log("Unable to generate authentication data without a key")
                return unsigned
            }
            let authenticationParameters = AsnValue(octetStringData: authData)
            return AsnValue.sequence([engineIdAsn,engineBootsAsn,engineTimeAsn,userNameAsn,authenticationParameters,privacyParametersAsn])
        }
    }

    /// Creates SNMPv3 message data structure from the data encapsulated inside a UDP SNMP reply.
    ///
    /// Takes data from a SNMP reply and uses it to create a SNMP message data structure.  Returns nil if the data cannot form a complete SNMP reply data structure.
    /// This initializer is not designed for creating a SNMP message for transmission.
    /// - Parameter data: The network contents of a UDP reply, with the IP and UDP headers already stripped off.
    public init?(data: Data) {
        guard let outerSequence = try? AsnValue(data: data) else {
            SnmpError.log("Outer ASN is not a sequence")
            return nil
        }
        guard case .sequence(let contents) = outerSequence else {
            SnmpError.log("Unable to extract AsnValues")
            return nil
        }
        guard contents.count == 4 else {
            SnmpError.log("Expected 4 contents in SNMPv3, found \(contents.count)")
            return nil
        }
        guard case .integer(let snmpVersionInteger) = contents[0] else {
            SnmpError.log("Expected AsnInteger, got \(contents[0])")
            return nil
        }
        guard let snmpVersion = SnmpVersion(rawValue: Int(snmpVersionInteger)) else {
            SnmpError.log("Received invalid SNMP Version \(snmpVersionInteger)")
            return nil
        }
        self.version = snmpVersion
        
        guard case .sequence(let msgGlobalData) = contents[1] else {
            SnmpError.log("Expected message global data, got \(contents[1])")
            return nil
        }
        guard msgGlobalData.count == 4 else {
            SnmpError.log("Expected message global data count, got \(msgGlobalData)")
            return nil
        }
        guard case .integer(let msgId) = msgGlobalData[0] else {
            SnmpError.log("Expected messageId integer \(msgGlobalData[0])")
            return nil
        }
        self.messageId = Int32(msgId)
        guard case .integer(let maxSize) = msgGlobalData[1] else {
            SnmpError.log("Expected messageId integer got \(msgGlobalData[1])")
            return nil
        }
        self.maxSize = Int(maxSize)
        guard case .octetString(let flags) = msgGlobalData[2] else {
            SnmpError.log("Expected messageId octetString got \(msgGlobalData[2])")
            return nil
        }
        guard flags.count == 1 else {
            SnmpError.log("Expected 1 byte of messageFlags  got \(flags)")
            return nil
        }
        let flagsInt = UInt8(flags[flags.startIndex])
        if ((flagsInt & 0b00000100) > 0) {
            self.reportable = true
        } else {
            self.reportable = false
        }
        if ((flagsInt & 0b00000010) > 0) {
            self.encrypted = true
        } else {
            self.encrypted = false
        }
        if ((flagsInt & 0b00000001) > 0) {
            self.authenticationType = .yes
        } else {
            self.authenticationType = .noAuth
        }
        guard case .integer(let messageSecurityModel) = msgGlobalData[3] else {
            SnmpError.log("Expected messageSecurityModel integer got \(msgGlobalData[3])")
            return nil
        }
        guard messageSecurityModel < 256 && messageSecurityModel >= 0 else {
            SnmpError.log("Invalid messageSecurityModel \(messageSecurityModel)")
            return nil
        }
        self.messageSecurityModel = UInt8(messageSecurityModel)
        
        guard case .octetString(let securityParametersData) = contents[2] else {
            SnmpError.log("Expected octetString got \(contents[2])")
            return nil
        }
        guard case .sequence(let securityParameters) = try? AsnValue(data: securityParametersData) else {
            SnmpError.log("Expected security parametrs sequence got \(securityParametersData)")
            return nil
        }
        guard case .octetString(let engineIdOctets) = securityParameters[0] else {
            SnmpError.log("Expected security parametrs octetString got \(securityParameters[0])")
            return nil
        }
        self.engineId = engineIdOctets
        guard case .integer(let engineBoots) = securityParameters[1] else {
            SnmpError.log("Expected engineBoots Integer got \(securityParameters[1])")
            return nil
        }
        self.engineBoots = Int(engineBoots)
        guard case .integer(let engineTime) = securityParameters[2] else {
            SnmpError.log("Expected engineTime Integer got \(securityParameters[2])")
            return nil
        }
        self.engineTime = Int(engineTime)
        guard case .octetString(let usernameData) = securityParameters[3] else {
            SnmpError.log("Expected username octetString got \(securityParameters[3])")
            return nil
        }
        // utf8 string decoding should never fail
        self.userName = String(data: usernameData, encoding: .utf8)!
        guard case .octetString(let msgAuthenticationParametersData) = securityParameters[4] else {
            SnmpError.log("Expected msgAuthenticationParametersData octetString got \(securityParameters[4])")
            return nil
        }
        guard case .octetString(let msgPrivacyParametersData) = securityParameters[5] else {
            SnmpError.log("Expected msgPrivacyParametersData octetString got \(securityParameters[5])")
            return nil
        }
        self.privParameters = msgPrivacyParametersData
        let msgDataSequence: AsnValue
        if case .octetString(let encryptedContents) = contents[3] {
            let engineBootsData = Int(engineBoots).bigEndianData
            let engineTimeData = Int(engineTime).bigEndianData
            let privInitializationVector = engineBootsData + engineTimeData + msgPrivacyParametersData
            guard privInitializationVector.count == 16 else {
                SnmpError.log("Invalid initialization vector \(data)")
                return nil
            }
            guard let localizedKey = SnmpSender.shared?.localizedKeys[messageId] else {
                SnmpError.log("Unable to find decryption key for messageId \(messageId)")
                return nil
            }
            SnmpSender.shared?.localizedKeys[messageId] = nil
            let msgDataTemp: Data // should be in do but leaving it out here for debugging access
            do {
                let aes = try AES(key: localizedKey, blockMode: CFB(iv: [UInt8](privInitializationVector)), padding: .noPadding)
                let msgUInt = try aes.decrypt([UInt8](encryptedContents))
                msgDataTemp = Data(msgUInt)
                msgDataSequence = try AsnValue(data: msgDataTemp)
            } catch (let error) {
                SnmpError.log("SNMPv3 decryption error: \(error)")
                return nil
            }
        } else {
            msgDataSequence = contents[3]
        }
        guard case .sequence(let msgData) = msgDataSequence else { // was contents[3]
            SnmpError.log("Expected msgData sequence or encrypted octetData got \(contents[3])")
            return nil
        }
        guard msgData.count == 3 else {
            SnmpError.log("Expected msgData sequence size 2 got \(msgData.count)")
            return nil
        }
        guard case .octetString(let engineId2Data) = msgData[0] else {
            SnmpError.log("Expected engineId2 octetString 2 got \(msgData[0])")
            return nil
        }
        guard engineId2Data == engineIdOctets else {
            SnmpError.log("engineIds do not match! \(engineId2Data) \(engineIdOctets)")
            return nil
        }
        guard case .octetString(let contextNameData) = msgData[1] else {
            SnmpError.log("contextName expected octetString got \(msgData[1])")
            return nil
        }
        switch msgData[2] {
        case .snmpResponse(let response):
            self.snmpPdu = response
        case .snmpReport(let report):
            self.snmpPdu = report
        
        default:
            SnmpError.log("Expected SNMP response or report PDU, got \(msgData[2])")
            return nil
        }
        return
    }
}
extension SnmpV3Message: AsnData {
    internal var asn: AsnValue {
        let result = AsnValue.sequence([version.asn,msgGlobalAsn,msgSecurityParametersAsn,scopedPduAsn])
        return result
    }
    internal var asnData: Data {
        return asn.asnData
    }
    private var msgGlobalAsn: AsnValue {
        let messageIdAsn = AsnValue.integer(Int64(messageId))
        let maxSizeAsn = AsnValue.integer(Int64(maxSize))
        let securityModelAsn = AsnValue.integer(Int64(messageSecurityModel))
        let msgGlobalAsn = AsnValue.sequence([messageIdAsn,maxSizeAsn,flagsAsn,securityModelAsn])
        return msgGlobalAsn
    }
    private var scopedPduAsn: AsnValue {
        if privPassword == nil {
            return AsnValue.sequence([engineIdAsn,contextNameAsn,snmpPdu.asn])
        } else {
            // we need to encrypt
            let scopedPduData = AsnValue.sequence([engineIdAsn,contextNameAsn,snmpPdu.asn]).asnData
            do {
                guard let key = privKey else {
                    fatalError("privKey is set in init whenever privPassword is")
                }
                let aes = try AES(key: key, blockMode: CFB(iv: [UInt8](privInitializationVector)), padding: .noPadding)
                let encryptedPdu = try aes.encrypt([UInt8](scopedPduData))
                let result = AsnValue.init(octetStringData: Data(encryptedPdu))
                SnmpSender.shared?.localizedKeys[self.messageId] = key
                return result
            } catch(let error) {
                SnmpError.log("Failed to encrypt data: \(error)")
                fatalError("this is bad")
            }
        }
    }
    private var msgSecurityParametersAsn: AsnValue { return AsnValue(octetStringData: usmSecurityParametersAsn.asnData)
    }
}
/*This extension is for returning our ASN with the authentication parameters set to 12 octets of 0, so authentication can be calculated*/
extension SnmpV3Message {
    internal var asnBlankAuth: AsnValue {
        let result = AsnValue.sequence([version.asn,msgGlobalAsn,msgSecurityParametersAsnBlankAuth,scopedPduAsn])
        return result
    }
    private var msgSecurityParametersAsnBlankAuth: AsnValue { return AsnValue(octetStringData: usmSecurityParametersAsnBlankAuth.asnData)
    }
    private var usmSecurityParametersAsnBlankAuth: AsnValue {
        return AsnValue.sequence([engineIdAsn,engineBootsAsn,engineTimeAsn,userNameAsn,blankAuthenticationParametersAsn,privacyParametersAsn])
    }
    private var blankAuthenticationParametersAsn: AsnValue {
        // see https://datatracker.ietf.org/doc/html/rfc7860#section-4.2.1
        return AsnValue(octetStringData: Data(count: authenticationType.macLength))
    }
}
