// AdShield iOS Host Bridge for NSH (`NshAppView` host channel handlers).
//
// Connects `host_call("vpn.setEnabled", ...)`, `host_post("vpn.syncConfig", ...)`,
// `host_post("vpn.updateStatus", ...)`, and `host_post("safari.syncRules", ...)` from
// the Rust NSH UI to Apple's NetworkExtension, SafariServices, and UserNotifications frameworks.

import Foundation
import NetworkExtension
import SafariServices
import UserNotifications

final class AdShieldHostBridge {
    static let appGroupId = "group.com.adshield.app"
    static let tunnelBundleId = "com.adshield.app.tunnel"
    static let safariBlockerBundleId = "com.adshield.app.safari-blocker"
    static let statusNotificationId = "adshield.status"

    private let stateLock = NSLock()
    private var silentBackgroundEnabled = true
    private var showStatusNotification = true

    /// Starts or stops the local `NEPacketTunnelProvider` VPN configuration.
    ///
    /// When silent background mode is enabled, configures an iOS VPN On-Demand rule so
    /// protection automatically reconnects silently across screen lock and network handoffs.
    /// When the user explicitly pauses protection, On-Demand is disabled before stopping the
    /// tunnel so iOS does not immediately reconnect it.
    func setTunnelEnabled(_ enabled: Bool, completion: @escaping (Result<Bool, Error>) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            if let error {
                completion(.failure(error))
                return
            }
            guard let self else {
                completion(.success(enabled))
                return
            }

            if !enabled {
                self.clearStatusNotification()
                guard let manager = managers?.first else {
                    completion(.success(false))
                    return
                }
                if manager.isOnDemandEnabled {
                    manager.isOnDemandEnabled = false
                    manager.onDemandRules = nil
                    manager.saveToPreferences { _ in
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
            let manager = managers?.first ?? NETunnelProviderManager()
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
                        try manager.connection.startVPNTunnel()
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
        completion: @escaping (Error?) -> Void
    ) {
        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupId
        ) else {
            completion(Self.missingAppGroupError())
            return
        }

        do {
            let subsDir = dir.appendingPathComponent("subscriptions", isDirectory: true)
            try FileManager.default.createDirectory(at: subsDir, withIntermediateDirectories: true)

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
                try body.write(
                    to: subsDir.appendingPathComponent(filename),
                    atomically: true,
                    encoding: .utf8
                )
            }

            // 2. Write resolver config and user rules atomically.
            try configJson.write(
                to: dir.appendingPathComponent("resolver-config.json"),
                atomically: true,
                encoding: .utf8
            )
            try userRules.write(
                to: dir.appendingPathComponent("user-rules.txt"),
                atomically: true,
                encoding: .utf8
            )

            // 3. Commit `active-lists.json` last so `adshield_engine_reload_from_dir` sees
            //    a consistent directory snapshot.
            let manifestData = try JSONEncoder().encode(activeListIds)
            try manifestData.write(to: dir.appendingPathComponent("active-lists.json"), options: .atomic)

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
        if let data = configJson.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        {
            stateLock.lock()
            if let silent = obj["silent_background"] as? Bool {
                silentBackgroundEnabled = silent
            }
            if let showStatus = obj["show_status_notification"] as? Bool {
                showStatusNotification = showStatus
            }
            stateLock.unlock()
        }

        let silentBackground = readSilentBackgroundFlag()

        // Notify the running NEPacketTunnelProvider (if connected) to hot-reload in memory
        // and keep iOS VPN On-Demand synchronized with the user's silent background toggle.
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(error)
                return
            }
            if let manager = managers?.first,
               manager.isEnabled,
               manager.isOnDemandEnabled != silentBackground
            {
                manager.isOnDemandEnabled = silentBackground
                manager.onDemandRules = silentBackground ? [NEOnDemandRuleConnect()] : nil
                manager.saveToPreferences { _ in }
            }
            if let session = managers?.first?.connection as? NETunnelProviderSession,
               session.status == .connected,
               let msg = "reload".data(using: .utf8)
            {
                do {
                    try session.sendProviderMessage(msg) { _ in
                        completion(nil)
                    }
                    return
                } catch {
                    completion(error)
                    return
                }
            }
            completion(nil)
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
            try json.write(to: fileURL, atomically: true, encoding: .utf8)
            SFContentBlockerManager.reloadContentBlocker(
                withIdentifier: Self.safariBlockerBundleId,
                completionHandler: completion
            )
        } catch {
            completion(error)
        }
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
