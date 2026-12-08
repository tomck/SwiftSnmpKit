//
//  SnmpChannelTests.swift
//

import XCTest
import NIOCore
import NIOEmbedded
@testable import SwiftSnmpKit

/// Offline tests for how the shared UDP channel reacts to errors.
class SnmpChannelTests: XCTestCase {

    func testIcmpStyleErrorsAreRecoverable() {
        for code in [ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, EHOSTDOWN] {
            XCTAssertTrue(isRecoverableTransportError(IOError(errnoCode: code, reason: "test")), "errno \(code)")
        }
    }

    func testOtherErrorsAreNotRecoverable() {
        XCTAssertFalse(isRecoverableTransportError(ChannelError.ioOnClosedChannel))
        XCTAssertFalse(isRecoverableTransportError(IOError(errnoCode: EBADF, reason: "test")))
    }

    /// An ICMP error about one agent must not close the shared socket, whichever errno it is.
    func testEveryRecoverableReadErrorKeepsChannelOpen() throws {
        for code in [ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, EHOSTDOWN, ENETDOWN, ECONNRESET] {
            let channel = EmbeddedChannel(handler: SnmpReceiver())
            // An EmbeddedChannel is not active until connected, so connect it first.
            try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 9)).wait()
            XCTAssertTrue(channel.isActive, "precondition: active before errno \(code)")
            channel.pipeline.fireErrorCaught(IOError(errnoCode: code, reason: "test"))
            XCTAssertTrue(channel.isActive, "errno \(code) closed the channel")
            _ = try channel.finish()
        }
    }

    /// Any other read error still closes the channel, so the next request rebinds it.
    func testFatalReadErrorClosesChannel() throws {
        let channel = EmbeddedChannel(handler: SnmpReceiver())
        try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 9)).wait()
        channel.pipeline.fireErrorCaught(IOError(errnoCode: EBADF, reason: "test"))
        XCTAssertFalse(channel.isActive)
        _ = try? channel.finish()
    }
}
