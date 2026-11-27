// AdShield Safari Content Blocker Extension
//
// Reads compiled Safari WebKit JSON rules written by the main NSH + Rust app into the
// shared App Group container (`group.com.adshield.app`) and serves them to Safari.

import Foundation

final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    private static let appGroupId = "group.com.adshield.app"
    private static let sharedRulesFilename = "safari-blocker-rules.json"

    func beginRequest(with context: NSExtensionContext) {
        let rulesURL = sharedRulesURL() ?? Bundle.main.url(
            forResource: "blockerList",
            withExtension: "json"
        )

        guard let url = rulesURL, let attachment = NSItemProvider(contentsOf: url) else {
            context.completeRequest(returningItems: nil, completionHandler: nil)
            return
        }

        let item = NSExtensionItem()
        item.attachments = [attachment]
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }

    private func sharedRulesURL() -> URL? {
        guard let dir = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupId
        ) else {
            return nil
        }
        let candidate = dir.appendingPathComponent(Self.sharedRulesFilename)
        return FileManager.default.fileExists(atPath: candidate.path) ? candidate : nil
    }
}
