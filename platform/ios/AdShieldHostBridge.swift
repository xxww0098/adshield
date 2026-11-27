// AdShield iOS Host Bridge for NSH (`NshAppView` host channel handlers).
//
// Connects `host_call("vpn.setEnabled", ...)`, `host_post("vpn.syncConfig", ...)`,
// and `host_post("safari.syncRules", ...)` from the Rust NSH UI to Apple's
// NetworkExtension and SafariServices frameworks.

import Foundation
import NetworkExtension
import SafariServices

final class AdShieldHostBridge {
    static let appGroupId = "group.com.adshield.app"
    static let tunnelBundleId = "com.adshield.app.tunnel"
    static let safariBlockerBundleId = "com.adshield.app.safari-blocker"

    /// Starts or stops the local `NEPacketTunnelProvider` VPN configuration.
    func setTunnelEnabled(_ enabled: Bool, completion: @escaping (Result<Bool, Error>) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(.failure(error))
                return
            }

            if !enabled {
                // Stop an existing tunnel directly without saving a brand new VPN configuration
                // (avoiding an unexpected iOS "Add VPN Configuration" prompt when disabling).
                managers?.first?.connection.stopVPNTunnel()
                completion(.success(false))
                return
            }

            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleId
            proto.serverAddress = "AdShield Local DNS"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "AdShield Local Firewall"
            manager.isEnabled = true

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

        // Notify the running NEPacketTunnelProvider (if connected) to hot-reload in memory.
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                completion(error)
                return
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
