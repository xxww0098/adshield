// AdShield Safari Web Extension native message handler.
//
// Communicates directly through the shared App Group container / SysExt XPC channel
// with zero standalone `adguard_service` background daemon and zero page-injected tokens.

import Foundation
import SafariServices
import Security
import os.log

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private static let logger = OSLog(
        subsystem: "com.adshield.app.safari-extension",
        category: "SafariWebExtensionHandler"
    )
    /// Resolves the macOS App Group identifier matching `SafariExtension.entitlements`
    /// (`$(TeamIdentifierPrefix)com.adshield.app`) via `Info.plist` or runtime `SecCodeCopySelf`
    /// Team ID lookup — never hardcoding iOS-style `"group.com.adshield.app"`.
    private static let appGroupIdentifier: String = resolveAppGroupIdentifier()

    private static func resolveAppGroupIdentifier() -> String {
        if let configured = Bundle.main.object(forInfoDictionaryKey: "AdShieldAppGroupIdentifier") as? String,
           !configured.isEmpty,
           !configured.contains("$(")
        {
            return configured
        }
        var selfCode: SecCode?
        if SecCodeCopySelf(SecCSFlags(), &selfCode) == errSecSuccess,
           let code = selfCode
        {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess,
               let sCode = staticCode
            {
                var infoCF: CFDictionary?
                let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
                if SecCodeCopySigningInformation(sCode, flags, &infoCF) == errSecSuccess,
                   let info = infoCF as? [String: Any],
                   let teamId = info[kSecCodeInfoTeamIdentifier as String] as? String,
                   !teamId.isEmpty
                {
                    return "\(teamId).com.adshield.app"
                }
            }
        }
        return "com.adshield.app"
    }

    func beginRequest(with context: NSExtensionContext) {
        let request = context.inputItems.first as? NSExtensionItem
        let message: Any?
        if #available(macOS 11.0, iOS 15.0, *) {
            message = request?.userInfo?[SFExtensionMessageKey]
        } else {
            message = request?.userInfo?["message"]
        }

        let payload = (message as? [String: Any]) ?? [:]
        let reply = handleExtensionMessage(payload)

        let response = NSExtensionItem()
        if #available(macOS 11.0, iOS 15.0, *) {
            response.userInfo = [SFExtensionMessageKey: reply]
        } else {
            response.userInfo = ["message": reply]
        }
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }

    private func handleExtensionMessage(_ payload: [String: Any]) -> [String: Any] {
        guard let reqType = payload["type"] as? String else {
            return [
                "type": "error",
                "code": "invalid_request",
                "message": "Missing request type",
            ]
        }

        os_log("Received Safari assistant command: %{public}@", log: Self.logger, type: .debug, reqType)

        switch reqType {
        case "handshake":
            return [
                "type": "handshake_ack",
                "protocol_major": 1,
                "protocol_minor": 0,
                "host_version": "0.0.3",
            ]
        case "get_status":
            let defaults = UserDefaults(suiteName: Self.appGroupIdentifier)
            let running = defaults?.bool(forKey: "protection_enabled") ?? false
            let mitmActive = defaults?.bool(forKey: "https_mitm_active") ?? false
            return [
                "type": "status",
                "status": [
                    "running": running,
                    "https_mitm_active": mitmActive,
                    "tier": "macos-netext-tier1",
                ],
            ]
        case "toggle_site_allowlist":
            guard let domain = payload["domain"] as? String,
                  !domain.isEmpty,
                  !domain.contains("\n"),
                  !domain.contains("\r")
            else {
                return ["type": "error", "code": "invalid_domain", "message": "Invalid domain"]
            }
            let allow = (payload["allow"] as? Bool) ?? true
            let rule = "@@||\(domain.lowercased())^$document"
            enqueueAppGroupRuleAction(rule: rule, add: allow)
            return ["type": "rule_updated", "rule": rule, "added": allow]
        case "add_user_rule":
            guard let rule = payload["rule"] as? String,
                  !rule.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !rule.contains("\n"),
                  !rule.contains("\r"),
                  rule.utf8.count <= 4096
            else {
                return ["type": "error", "code": "invalid_rule", "message": "Invalid rule"]
            }
            let clean = rule.trimmingCharacters(in: .whitespacesAndNewlines)
            enqueueAppGroupRuleAction(rule: clean, add: true)
            return ["type": "rule_updated", "rule": clean, "added": true]
        case "pause_protection", "resume_protection":
            let enabled = (reqType == "resume_protection")
            let defaults = UserDefaults(suiteName: Self.appGroupIdentifier)
            defaults?.set(enabled, forKey: "pending_protection_toggle")
            return ["type": "protection_state", "enabled": enabled]
        default:
            return [
                "type": "error",
                "code": "unsupported_command",
                "message": "Unsupported Safari assistant command",
            ]
        }
    }

    private func enqueueAppGroupRuleAction(rule: String, add: Bool) {
        guard let defaults = UserDefaults(suiteName: Self.appGroupIdentifier) else {
            return
        }
        var pending = defaults.array(forKey: "pending_safari_rules") as? [[String: Any]] ?? []
        pending.append(["rule": rule, "add": add])
        defaults.set(pending, forKey: "pending_safari_rules")
    }
}
