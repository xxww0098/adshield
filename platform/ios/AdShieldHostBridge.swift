// AdShield iOS Host Bridge for NSH (`NshAppView` host channel handlers).
//
// Connects `host_call("vpn.setEnabled", ...)`, `host_post("vpn.syncConfig", ...)`,
// `host_post("vpn.updateStatus", ...)`, `host_call("vpn.clearData", ...)`, and
// `host_post("safari.syncRules", ...)` from the Rust NSH UI to Apple's
// NetworkExtension, SafariServices, and UserNotifications frameworks.

import Foundation
import NetworkExtension
import SafariServices
import UIKit
import UserNotifications

final class AdShieldHostBridge {
    static let appGroupId = "group.com.adshield.app"
    static let tunnelBundleId = "com.adshield.app.tunnel"
    static let safariBlockerBundleId = "com.adshield.app.safari-blocker"
    static let statusNotificationId = "adshield.status"

    private static let protectedWriteOptions: Data.WritingOptions = [
        .atomic,
        .completeFileProtectionUntilFirstUserAuthentication,
    ]

    static let shared = AdShieldHostBridge()
    let commands = TunnelCommands()
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    var request: UInt64? = 0
    private var deliveryTask: UIBackgroundTaskIdentifier = .invalid
    private var deliveryDeadline: DispatchWorkItem?

    // Let the VPN fetch a pending revision when the user switches apps during setup or editing.
    @MainActor func setDeliveryWindow(_ pending: Bool) {
        if !pending {
            deliveryDeadline?.cancel()
            deliveryDeadline = nil
            if deliveryTask != .invalid {
                UIApplication.shared.endBackgroundTask(deliveryTask)
                deliveryTask = .invalid
            }
            return
        }
        guard deliveryTask == .invalid else { return }
        deliveryTask = UIApplication.shared.beginBackgroundTask(withName: "Deliver local rules") { [weak self] in
            DispatchQueue.main.async { self?.setDeliveryWindow(false) }
        }
        guard deliveryTask != .invalid else { return }
        let deadline = DispatchWorkItem { [weak self] in self?.setDeliveryWindow(false) }
        deliveryDeadline = deadline
        DispatchQueue.main.asyncAfter(deadline: .now() + 24, execute: deadline)
    }

    private func observe(_ manager: NETunnelProviderManager?) {
        if self.manager === manager { return }
        if let observer { NotificationCenter.default.removeObserver(observer) }
        self.manager = manager
        observer = nil
        guard let connection = manager?.connection else { return }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: connection, queue: .main) { [weak self] _ in
            guard let self, let request = self.request, connection === self.manager?.connection else { return }
            adshield_ios_vpn_status(request, Self.statusCode(connection.status))
        }
    }

    private static func statusCode(_ status: NEVPNStatus) -> UInt8 {
        switch status {
        case .connected: return 1
        case .connecting, .reasserting: return 2
        case .disconnecting: return 3
        default: return 0
        }
    }

    var status: UInt8 { Self.statusCode(manager?.connection.status ?? .invalid) }

    func getStatus(completion: @escaping (Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if error == nil { self.observe(Self.tunnelManager(in: managers)) }
            completion(error)
        }
    }

    private let stateLock = NSLock()
    private var silentBackgroundEnabled = false
    private var showStatusNotification = false

    /// Starts or stops the local `NEPacketTunnelProvider` VPN configuration.
    ///
    /// When silent background mode is enabled, configures an iOS VPN On-Demand rule so
    /// protection automatically reconnects silently across screen lock and network handoffs.
    /// When the user explicitly pauses protection, On-Demand is disabled before stopping the
    /// tunnel so iOS does not immediately reconnect it.
    func setTunnelEnabled(_ enabled: Bool, current: @escaping () -> Bool, completion: @escaping (Result<Bool, Error>) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            if let error {
                completion(.failure(error))
                return
            }
            guard let self, current() else {
                completion(.failure(CancellationError()))
                return
            }
            let ownManager = Self.tunnelManager(in: managers)
            self.observe(ownManager)

            if !enabled {
                self.clearStatusNotification()
                guard let manager = ownManager else {
                    completion(.success(false))
                    return
                }
                if manager.isOnDemandEnabled {
                    manager.isOnDemandEnabled = false
                    manager.onDemandRules = nil
                    manager.saveToPreferences { error in
                        if let error {
                            completion(.failure(error))
                            return
                        }
                        guard current() else { completion(.failure(CancellationError())); return }
                        manager.connection.stopVPNTunnel()
                        completion(.success(false))
                    }
                } else {
                    manager.connection.stopVPNTunnel()
                    completion(.success(false))
                }
                return
            }

            let silentBackground = self.readSilentBackgroundFlag()
            let manager = ownManager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleId
            proto.serverAddress = "AdShield Local DNS"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "AdShield Local Firewall"
            manager.isEnabled = true
            manager.isOnDemandEnabled = silentBackground
            manager.onDemandRules = silentBackground ? [NEOnDemandRuleConnect()] : nil

            manager.saveToPreferences { saveError in
                if let saveError {
                    completion(.failure(saveError))
                    return
                }
                manager.loadFromPreferences { loadError in
                    if let loadError {
                        completion(.failure(loadError))
                        return
                    }
                    do {
                        guard current() else { throw CancellationError() }
                        self.observe(manager)
                        switch manager.connection.status {
                        case .connected, .connecting, .reasserting: break
                        default: try manager.connection.startVPNTunnel()
                        }
                        completion(.success(true))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    /// Writes updated resolver settings, user rules, and synced subscription payloads into
    /// the shared App Group container and notifies the running tunnel extension to hot-reload.
    func syncTunnelConfig(
        configJson: String,
        userRules: String,
        activeListIds: [String],
        subscriptions: [String: String],
        current: @escaping () -> Bool,
        completion: @escaping (Error?) -> Void
    ) {
        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupId
        ) else {
            completion(Self.missingAppGroupError())
            return
        }

        do {
            try? Self.excludeFromBackup(dir)
            let subsDir = dir.appendingPathComponent("subscriptions", isDirectory: true)
            try FileManager.default.createDirectory(at: subsDir, withIntermediateDirectories: true)
            try Self.excludeFromBackup(subsDir)

            // 1. Write subscription payloads atomically BEFORE updating `active-lists.json`
            //    so the tunnel extension never observes a manifest referencing a missing file.
            var activeFilenames = Set<String>()
            for listId in activeListIds {
                let safeId = Self.sanitizeListId(listId)
                if !safeId.isEmpty {
                    activeFilenames.insert("\(safeId).txt")
                }
            }
            for (listId, body) in subscriptions {
                let safeId = Self.sanitizeListId(listId)
                guard !safeId.isEmpty else { continue }
                let filename = "\(safeId).txt"
                activeFilenames.insert(filename)
                try Self.writeProtectedUTF8(body, to: subsDir.appendingPathComponent(filename))
            }

            // 2. Write resolver config and user rules atomically with file protection.
            guard var resolverConfig = try JSONSerialization.jsonObject(with: Data(configJson.utf8)) as? [String: Any] else {
                throw CocoaError(.coderInvalidValue)
            }
            // The extension only runs while the OS tunnel is active, including on-demand starts.
            resolverConfig["protection_enabled"] = true
            let configData = try JSONSerialization.data(withJSONObject: resolverConfig)
            try Self.writeProtectedData(configData, to: dir.appendingPathComponent("resolver-config.json"))
            try Self.writeProtectedUTF8(userRules, to: dir.appendingPathComponent("user-rules.txt"))

            // 3. Commit `active-lists.json` last so `adshield_engine_reload_from_dir` sees
            //    a consistent directory snapshot.
            let manifestData = try JSONEncoder().encode(activeListIds)
            try Self.writeProtectedData(manifestData, to: dir.appendingPathComponent("active-lists.json"))

            // 4. Prune orphaned `.txt` subscription files no longer referenced.
            if let existing = try? FileManager.default.contentsOfDirectory(atPath: subsDir.path) {
                for file in existing where file.hasSuffix(".txt") && !activeFilenames.contains(file) {
                    try? FileManager.default.removeItem(at: subsDir.appendingPathComponent(file))
                }
            }
        } catch {
            completion(error)
            return
        }

        // Extract optional background behavior preferences from `resolver-config.json`.
        let preferences = (try? JSONSerialization.jsonObject(with: Data(configJson.utf8))) as? [String: Any]
        if let obj = preferences {
            stateLock.lock()
            if let silent = obj["silent_background"] as? Bool {
                silentBackgroundEnabled = silent
            }
            if let showStatus = obj["show_status_notification"] as? Bool {
                showStatusNotification = showStatus
            }
            stateLock.unlock()
        }

        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(error)
                return
            }
            guard let manager = Self.tunnelManager(in: managers), manager.isEnabled,
                  let session = manager.connection as? NETunnelProviderSession,
                  session.status == .connected else {
                completion(nil)
                return
            }
            func reload(_ error: Error?) {
                if let error {
                    completion(error)
                    return
                }
                do {
                    try session.sendProviderMessage(Data("reload".utf8), responseHandler: nil)
                    completion(nil)
                } catch {
                    completion(error)
                }
            }
            // Only an explicit change to the background switch may re-arm this connected tunnel.
            if current(), preferences?["update_on_demand"] as? Bool == true,
               preferences?["protection_enabled"] as? Bool == true,
               let silent = preferences?["silent_background"] as? Bool,
               manager.isOnDemandEnabled != silent {
                manager.isOnDemandEnabled = silent
                manager.onDemandRules = silent ? [NEOnDemandRuleConnect()] : nil
                manager.saveToPreferences(completionHandler: reload)
            } else {
                reload(nil)
            }
        }
    }

    /// Handles `vpn.updateStatus` host messages to update or clear AdShield's silent
    /// Lock Screen & Notification Center status card (iOS 15+ passive interruption level).
    func updateStatusNotification(
        active: Bool,
        show: Bool,
        silentBackground: Bool? = nil,
        title: String,
        body: String
    ) {
        stateLock.lock()
        showStatusNotification = show
        if let silentBackground {
            silentBackgroundEnabled = silentBackground
        }
        stateLock.unlock()

        guard active && show else {
            clearStatusNotification()
            return
        }

        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let authorized = settings.authorizationStatus == .authorized
                || settings.authorizationStatus == .provisional
            guard authorized else { return }

            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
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

    /// Removes the silent Lock Screen / Notification Center status notification.
    func clearStatusNotification() {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [Self.statusNotificationId])
        center.removeDeliveredNotifications(withIdentifiers: [Self.statusNotificationId])
    }

    /// Handles `vpn.clearData` host messages by removing cached tunnel config, subscription
    /// lists, user rules, and Safari content blocker files from the shared App Group container,
    /// and clearing any delivered or pending status notifications.
    func clearTunnelData(completion: @escaping (Error?) -> Void) {
        stateLock.lock()
        showStatusNotification = false
        stateLock.unlock()
        clearStatusNotification()

        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupId
        ) else {
            completion(Self.missingAppGroupError())
            return
        }

        let itemsToRemove = [
            dir.appendingPathComponent("subscriptions", isDirectory: true),
            dir.appendingPathComponent("resolver-config.json"),
            dir.appendingPathComponent("user-rules.txt"),
            dir.appendingPathComponent("active-lists.json"),
            dir.appendingPathComponent("safari-blocker-rules.json"),
        ]

        let fm = FileManager.default
        do {
            for item in itemsToRemove where fm.fileExists(atPath: item.path) {
                try fm.removeItem(at: item)
            }
            completion(nil)
        } catch {
            completion(error)
        }
    }

    private static func tunnelManager(in managers: [NETunnelProviderManager]?) -> NETunnelProviderManager? {
        managers?.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelBundleId
        }
    }

    private func readSilentBackgroundFlag() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return silentBackgroundEnabled
    }

    /// Writes compiled Safari Content Blocker JSON to the shared App Group and reloads Safari.
    func syncSafariRules(json: String, completion: @escaping (Error?) -> Void) {
        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupId
        ) else {
            completion(Self.missingAppGroupError())
            return
        }

        let fileURL = dir.appendingPathComponent("safari-blocker-rules.json")
        do {
            try? Self.excludeFromBackup(dir)
            try Self.writeProtectedUTF8(json, to: fileURL)
            SFContentBlockerManager.reloadContentBlocker(
                withIdentifier: Self.safariBlockerBundleId,
                completionHandler: completion
            )
        } catch {
            completion(error)
        }
    }

    private static func excludeFromBackup(_ url: URL) throws {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try mutableURL.setResourceValues(values)
    }

    private static func writeProtectedUTF8(_ text: String, to url: URL) throws {
        try writeProtectedData(Data(text.utf8), to: url)
    }

    private static func writeProtectedData(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: protectedWriteOptions)
        try excludeFromBackup(url)
    }

    /// Sanitizes a subscription `listId` to `[A-Za-z0-9_-]` matching Rust `adshield-ffi`
    /// and Kotlin `AdShieldHostBridge`.
    static func sanitizeListId(_ listId: String) -> String {
        String(listId.unicodeScalars.map { scalar in
            let v = scalar.value
            let isSafe = (v >= 0x30 && v <= 0x39)
                || (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || v == 0x2D
                || v == 0x5F
            return isSafe ? Character(scalar) : "_"
        })
    }

    private static func missingAppGroupError() -> NSError {
        NSError(
            domain: "com.adshield.host",
            code: 2,
            userInfo: [
                NSLocalizedDescriptionKey:
                    "App Group container \(appGroupId) unavailable (check signing entitlements)"
            ]
        )
    }
}

typealias HostReply = @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>, Bool) -> Void

@_cdecl("adshield_ios_dispatch")
func adshield_ios_dispatch(_ method: UnsafePointer<CChar>, _ json: UnsafePointer<CChar>,
                          _ context: UnsafeMutableRawPointer?, _ callback: @escaping HostReply) {
    let name = String(cString: method)
    // Copy the temporary Rust buffers before handing work to the main queue.
    let data = Data(bytes: json, count: strlen(json))
    DispatchQueue.main.async {
        func fail(_ error: Error) {
            error.localizedDescription.withCString { callback(context, $0, true) }
        }
        do {
            guard let args = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw CocoaError(.coderInvalidValue)
            }
            let bridge = AdShieldHostBridge.shared
            if name == "rules.deliveryWindow" {
                bridge.setDeliveryWindow(args["pending"] as? Bool == true)
                "{}".withCString { callback(context, $0, false) }
                return
            }
            let toggle = name == "vpn.setEnabled"
            // Detach events from an earlier VPN command as soon as a new intention arrives.
            if toggle { bridge.request = nil }
            let request = (args["request"] as? NSNumber)?.uint64Value ?? 0
            bridge.commands.enqueue(superseding: toggle) { current, done in
                func finish(_ result: [String: Any] = [:], _ error: Error? = nil) {
                    defer { DispatchQueue.main.async { done() } }
                    if let error { fail(error); return }
                    do {
                        let data = try JSONSerialization.data(withJSONObject: result)
                        String(decoding: data, as: UTF8.self).withCString { callback(context, $0, false) }
                    } catch { fail(error) }
                }
                func status(_ enabled: Bool? = nil, _ error: Error? = nil) {
                    let state = bridge.status
                    var result: [String: Any] = ["active": state == 1, "pending": state == 2 || state == 3]
                    if let enabled {
                        result["enabled"] = enabled
                        result["pending"] = enabled ? state != 1 : state != 0
                    }
                    finish(result, error)
                }
                switch name {
                case "vpn.getStatus":
                    bridge.getStatus { status(nil, $0) }
                case "vpn.setEnabled":
                    guard let enabled = args["enabled"] as? Bool, current() else { finish([:], CancellationError()); return }
                    bridge.setTunnelEnabled(enabled, current: current) { result in
                        if current() { bridge.request = request }
                        switch result {
                        case .success: status(enabled)
                        case .failure(let error): finish([:], error)
                        }
                    }
                case "vpn.syncConfig":
                    guard let config = args["config"] as? [String: Any], let body = try? JSONSerialization.data(withJSONObject: config),
                          let rules = args["userRules"] as? String, let ids = args["activeListIds"] as? [String],
                          let subs = args["subscriptions"] as? [String: String] else { finish([:], CocoaError(.coderInvalidValue)); return }
                    bridge.syncTunnelConfig(configJson: String(decoding: body, as: UTF8.self), userRules: rules,
                                            activeListIds: ids, subscriptions: subs, current: current) { finish([:], $0) }
                case "vpn.clearData": bridge.clearTunnelData { finish([:], $0) }
                case "vpn.updateStatus":
                    bridge.updateStatusNotification(active: args["active"] as? Bool == true,
                        show: args["showStatusNotification"] as? Bool == true, silentBackground: args["silentBackground"] as? Bool,
                        title: args["title"] as? String ?? "", body: args["body"] as? String ?? "")
                    finish()
                case "safari.syncRules":
                    guard let rules = args["rulesJson"] as? String else { finish([:], CocoaError(.coderInvalidValue)); return }
                    // Safari reloads independently of VPN preferences.
                    bridge.syncSafariRules(json: rules) { error in
                        if let error { fail(error) } else { "{}".withCString { callback(context, $0, false) } }
                    }
                    done()
                default: finish([:], CocoaError(.featureUnsupported))
                }
            }
        } catch { fail(error) }
    }
}
