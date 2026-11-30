// AdShield iOS Local VPN Firewall (NEPacketTunnelProvider)
//
// Captures system-wide IPv4 & IPv6 DNS traffic across all iOS apps on a lightweight local TUN
// interface (10.111.222.1/24 -> 10.111.222.2, fd66::1/126 -> fd66::2) without routing non-DNS
// traffic through the tunnel. Powered by the Rust `adshield-ffi` static library.

import Foundation
import NetworkExtension
import UserNotifications

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let appGroupId = "group.com.adshield.app"
    private static let statusNotificationId = "adshield.status"
    private static let tunnelIPv4 = "10.111.222.1"
    private static let tunnelIPv4Mask = "255.255.255.0"
    private static let fakeDnsIPv4 = "10.111.222.2"
    private static let tunnelIPv6 = "fd66::1"
    private static let fakeDnsIPv6 = "fd66::2"
    private static let maxConcurrentQueries = 16
    private static let maxReplyBytes = 65_535

    private let stateLock = NSLock()
    private var engineHandle: OpaquePointer?
    private var isStopping = false

    private let packetQueue = DispatchQueue(
        label: "com.adshield.tunnel.packets",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let reloadQueue = DispatchQueue(label: "com.adshield.tunnel.reload", qos: .utility)
    private let writeQueue = DispatchQueue(label: "com.adshield.tunnel.write", qos: .userInitiated)
    private let inflightGroup = DispatchGroup()
    private let concurrencyGate = DispatchSemaphore(value: maxConcurrentQueries)

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        stateLock.lock()
        isStopping = false
        stateLock.unlock()

        let sharedDir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId)
        guard sharedDir != nil else {
            completionHandler(CocoaError(.fileReadNoPermission))
            return
        }
        let hasManifest = sharedDir.map {
            FileManager.default.fileExists(
                atPath: $0.appendingPathComponent("active-lists.json").path
            )
        } ?? false

        // Disable export metadata retention and in-memory query logging inside the headless
        // tunnel extension to stay comfortably within iOS's strict 15 MiB memory ceiling and
        // never buffer queried domains in RAM, while propagating persisted `upstream_id` and
        // optional `custom_sdns_stamp` at initial engine creation.
        let initConfigJson = Self.buildInitConfigJson(sharedDir: sharedDir, hasManifest: hasManifest)

        let handle: OpaquePointer? = initConfigJson.withCString { cstr in
            adshield_engine_new(cstr)
        }

        guard let engine = handle else {
            completionHandler(
                NSError(
                    domain: "com.adshield.tunnel",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Failed to initialize Rust AdShield engine"]
                )
            )
            return
        }

        // Single-pass transactional load of resolver-config.json, user-rules.txt,
        // active-lists.json, and sanitized subscriptions/<safe_id>.txt BEFORE publishing
        // `engineHandle` so a concurrent `stopTunnel` can never free `engine` mid-reload.
        if let dir = sharedDir, hasManifest, reloadEngine(engine: engine, fromDir: dir) != ADSHIELD_OK {
            adshield_engine_free(engine)
            completionHandler(CocoaError(.fileReadCorruptFile))
            return
        }

        var abortedBeforePublish = false
        stateLock.lock()
        if isStopping {
            abortedBeforePublish = true
        } else {
            engineHandle = engine
        }
        stateLock.unlock()

        if abortedBeforePublish {
            _ = adshield_engine_shutdown(engine)
            adshield_engine_free(engine)
            completionHandler(
                NSError(
                    domain: "com.adshield.tunnel",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped during engine startup"]
                )
            )
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1500

        let ipv4 = NEIPv4Settings(
            addresses: [Self.tunnelIPv4],
            subnetMasks: [Self.tunnelIPv4Mask]
        )
        // Route ONLY DNS packets destined for our local virtual DNS IPs into the tunnel.
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: Self.fakeDnsIPv4, subnetMask: "255.255.255.255")
        ]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: [Self.tunnelIPv6],
            networkPrefixLengths: [126]
        )
        ipv6.includedRoutes = [
            NEIPv6Route(destinationAddress: Self.fakeDnsIPv6, networkPrefixLength: 128)
        ]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: [Self.fakeDnsIPv4, Self.fakeDnsIPv6])
        dns.matchDomains = [""] // Intercept DNS queries for all domains system-wide.
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else {
                completionHandler(error)
                return
            }
            if let error {
                self.stopAndFreeEngine {
                    completionHandler(error)
                }
                return
            }
            completionHandler(nil)
            if !self.stopping() {
                self.syncSilentStatusNotification(in: sharedDir)
                self.readPacketsLoop()
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        clearSilentStatusNotification()
        stopAndFreeEngine(completion: completionHandler)
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let cmd = String(data: messageData, encoding: .utf8) else {
            completionHandler?(nil)
            return
        }

        if cmd == "reload" {
            // Atomically verify running state and enter `inflightGroup` under `stateLock`
            // so `stopTunnel` can never free `engine` while a reload is queued or active.
            guard let engine = beginInflightEngineWork() else {
                completionHandler?(nil)
                return
            }
            // Serialize hot-reloads on `reloadQueue` so rapid UI updates never race.
            let group = inflightGroup
            reloadQueue.async { [weak self] in
                defer { group.leave() }
                guard let self, !self.stopping() else {
                    completionHandler?(nil)
                    return
                }
                guard let dir = FileManager.default.containerURL(
                    forSecurityApplicationGroupIdentifier: Self.appGroupId
                ) else {
                    completionHandler?(nil)
                    return
                }
                let rc = self.reloadEngine(engine: engine, fromDir: dir)
                if rc == ADSHIELD_OK {
                    self.syncSilentStatusNotification(in: dir)
                }
                let reply = rc == ADSHIELD_OK ? "ok" : "error"
                completionHandler?(reply.data(using: .utf8))
            }
            return
        }

        if cmd == "stats" {
            guard let engine = beginInflightEngineWork() else {
                completionHandler?(nil)
                return
            }
            let group = inflightGroup
            packetQueue.async { [weak self] in
                defer { group.leave() }
                guard let self, !self.stopping() else {
                    completionHandler?(nil)
                    return
                }
                if let ptr = adshield_engine_stats_json(engine) {
                    let json = String(cString: ptr)
                    adshield_string_free(ptr)
                    completionHandler?(json.data(using: .utf8))
                    return
                }
                completionHandler?(nil)
            }
            return
        }

        completionHandler?(nil)
    }

    private func readPacketsLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, !self.stopping() else { return }

            // Immediately re-arm packet reading so slow upstream lookups never stall other apps.
            self.readPacketsLoop()

            let group = self.inflightGroup
            let gate = self.concurrencyGate
            for (index, packet) in packets.enumerated() {
                let proto = protocols[index]
                // Gate concurrency BEFORE dispatching onto concurrent `packetQueue` so packet
                // bursts cannot spawn unbounded GCD worker threads past iOS's 15 MiB ceiling.
                guard gate.wait(timeout: .now()) == .success else {
                    continue
                }
                guard let engine = self.beginInflightEngineWork() else {
                    gate.signal()
                    break
                }
                self.packetQueue.async { [weak self] in
                    defer {
                        gate.signal()
                        group.leave()
                    }
                    guard let self, !self.stopping() else { return }
                    if let reply = self.processPacket(engine: engine, packet: packet) {
                        self.writeQueue.async { [weak self] in
                            guard let self, !self.stopping() else { return }
                            self.packetFlow.writePackets([reply], withProtocols: [proto])
                        }
                    }
                }
            }
        }
    }

    private func processPacket(engine: OpaquePointer, packet: Data) -> Data? {
        var outBuf = [UInt8](repeating: 0, count: 4096)
        var written: Int = 0

        let callFfi: (inout [UInt8], inout Int) -> Int32 = { buf, outLen in
            packet.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                    return ADSHIELD_ERR_NULL
                }
                return adshield_engine_process_tun_packet(
                    engine,
                    base,
                    packet.count,
                    &buf,
                    buf.count,
                    &outLen
                )
            }
        }

        var rc = callFfi(&outBuf, &written)
        if rc == ADSHIELD_ERR_BUFFER_TOO_SMALL, written > outBuf.count, written <= Self.maxReplyBytes {
            outBuf = [UInt8](repeating: 0, count: written)
            var retryWritten: Int = 0
            rc = callFfi(&outBuf, &retryWritten)
            written = retryWritten
        }

        guard rc == ADSHIELD_OK, written > 0 else {
            return nil
        }
        return Data(bytes: outBuf, count: written)
    }

    private static func buildInitConfigJson(sharedDir: URL?, hasManifest: Bool) -> String {
        var payload: [String: Any] = [
            "preload_defaults": !hasManifest,
            "retain_export_metadata": false,
            "query_logging_enabled": false,
        ]
        if let dir = sharedDir {
            let configURL = dir.appendingPathComponent("resolver-config.json")
            if let data = try? Data(contentsOf: configURL),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            {
                if let enabled = obj["protection_enabled"] as? Bool {
                    payload["protection_enabled"] = enabled
                }
                if let blockMode = obj["block_mode"] as? String {
                    payload["block_mode"] = blockMode
                }
                if let cname = obj["cname_uncloaking"] as? Bool {
                    payload["cname_uncloaking"] = cname
                }
                if let cache = obj["cache_enabled"] as? Bool {
                    payload["cache_enabled"] = cache
                }
                if let upstreamId = obj["upstream_id"] as? String, !upstreamId.isEmpty {
                    payload["upstream_id"] = upstreamId
                }
                if let customStamp = obj["custom_sdns_stamp"] as? String, !customStamp.isEmpty {
                    payload["custom_sdns_stamp"] = customStamp
                }
            }
        }
        guard let encoded = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: encoded, encoding: .utf8)
        else {
            return #"{"preload_defaults":false,"retain_export_metadata":false,"query_logging_enabled":false}"#
        }
        return json
    }

    private func reloadEngine(engine: OpaquePointer, fromDir dir: URL) -> Int32 {
        dir.path.withCString { dirPtr in
            adshield_engine_reload_from_dir(engine, dirPtr)
        }
    }

    private func stopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isStopping
    }

    /// Atomically checks `!isStopping`, reads `engineHandle`, and calls `inflightGroup.enter()`
    /// while holding `stateLock` so `stopAndFreeEngine` can never race with handle acquisition.
    private func beginInflightEngineWork() -> OpaquePointer? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !isStopping, let engine = engineHandle else { return nil }
        inflightGroup.enter()
        return engine
    }

    private func stopAndFreeEngine(completion: @escaping () -> Void) {
        stateLock.lock()
        isStopping = true
        let handle = engineHandle
        stateLock.unlock()

        // Immediately cancel all in-flight Rust upstream DNS futures so `inflightGroup`
        // drains in milliseconds instead of risking iOS's 5-second stopTunnel timeout.
        if let engine = handle {
            _ = adshield_engine_shutdown(engine)
        }

        // Wait for all in-flight DNS lookups and serialized reloads to exit before freeing.
        inflightGroup.notify(queue: writeQueue) { [weak self] in
            self?.drainAndCleanupEngine()
            completion()
        }
    }

    private func shouldShowStatusNotification(in dir: URL?) -> Bool {
        guard let dir else { return false }
        let configURL = dir.appendingPathComponent("resolver-config.json")
        guard let data = try? Data(contentsOf: configURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return false
        }
        return (obj["show_status_notification"] as? Bool) ?? false
    }

    private func syncSilentStatusNotification(in dir: URL?) {
        guard shouldShowStatusNotification(in: dir) else {
            clearSilentStatusNotification()
            return
        }
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let authorized = settings.authorizationStatus == .authorized
                || settings.authorizationStatus == .provisional
            guard authorized else { return }

            let content = UNMutableNotificationContent()
            content.title = "AdShield"
            content.body = "Local encrypted DNS privacy protection is active."
            content.sound = nil
            if #available(iOS 15.0, *) {
                content.interruptionLevel = .passive
                content.relevanceScore = 0.2
            }

            let request = UNNotificationRequest(
                identifier: Self.statusNotificationId,
                content: content,
                trigger: nil
            )
            center.add(request, withCompletionHandler: nil)
        }
    }

    private func clearSilentStatusNotification() {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.statusNotificationId])
        center.removeDeliveredNotifications(withIdentifiers: [Self.statusNotificationId])
    }

    private func drainAndCleanupEngine() {
        stateLock.lock()
        isStopping = true
        let handle = engineHandle
        engineHandle = nil
        stateLock.unlock()

        if let engine = handle {
            _ = adshield_engine_shutdown(engine)
            adshield_engine_free(engine)
        }
    }
}
