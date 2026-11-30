// LinuxServiceDiscoveryAdvertiseTests.swift
// Copyright 2026 Monagle Pty Ltd

import Testing
import Foundation
import MDNSCore
@testable import MDNSLinux

/// `LinuxServiceDiscovery` as an advertiser, driven through the internal
/// sender seam: no socket is bound and the announcement is captured.
@Suite("LinuxServiceDiscovery — advertising", .timeLimit(.minutes(1)))
struct LinuxServiceDiscoveryAdvertiseTests {

    @Test("An announcement names the instance in the local domain")
    func announcementUsesLocalDomain() async throws {
        let (sent, sink) = AsyncStream.makeStream(of: DNSMessage.self)
        let discovery = LinuxServiceDiscovery(sender: { sink.yield($0) })
        let service = ServiceRecord(name: "Gateway", serviceType: ServiceType("_acumen._tcp"),
                                    host: "", port: 9443, txtRecords: ["state": "unclaimed"])
        try await discovery.advertise(service: service)
        var messages = sent.makeAsyncIterator()
        let announcement = try #require(await messages.next())
        await discovery.stopAdvertising()

        let ptr = try #require(announcement.answers.first { $0.type == .ptr })
        #expect(ptr.name == "_acumen._tcp.local")
        guard case .ptr(let domain) = ptr.rdata else { Issue.record("PTR without a domain"); return }
        #expect(domain == "Gateway._acumen._tcp.local")

        let srv = try #require(announcement.answers.first { $0.type == .srv })
        #expect(srv.name == "Gateway._acumen._tcp.local")
        let txt = try #require(announcement.answers.first { $0.type == .txt })
        #expect(txt.name == "Gateway._acumen._tcp.local")
    }
}
