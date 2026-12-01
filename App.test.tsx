// End-to-end headless NSH UI tests for AdShield covering iOS, Android, macOS, Windows,
// Linux, and Web viewports, pure BYOL (Bring Your Own List) HTTPS URL subscriptions with
// zero built-in blocklists, Smart GitHub mirror acceleration, Guideline 5.4 privacy disclosure
// & consent gating, in-memory query logging control, deep-link confirmation modals,
// Safari rule synchronization, the native host bridge, and the desktop proxy.
import { describe, expect, open, test } from "nsh/test";

type OpenedApp = Awaited<ReturnType<typeof open>>;

function iosVpnHandlers(active = false) {
  return {
    "vpn.getStatus": () => ({ active }),
    "vpn.setEnabled": (data: unknown) => {
      active = (data as { enabled: boolean }).enabled;
      return { ok: true, enabled: active, active };
    },
  };
}

/** Accepts the explicit Guideline 5.4 privacy & data-handling disclosure and enables protection. */
async function acceptConsentAndEnable(app: OpenedApp) {
  await app.press("label:Toggle Protection");
  await app.waitUntil(() => app.layout("id:privacy-consent-modal") !== null);
  await app.press("label:Agree & Enable");
  await app.waitUntil(() => app.layout("id:privacy-consent-modal") === null);
}

/** Opens the Filters -> Lists "Add Filter List URL" modal (the add form is a dialog now). */
async function openAddListModal(app: OpenedApp) {
  await app.press("label:Add Filter List");
  await app.waitUntil(() => app.layout("id:add-filter-list-modal") !== null);
}

/**
 * Asserts a card's action row is flush with the card's trailing edge: only the card padding
 * sits between the rightmost button and the border. A wrapped action row keeps that alignment
 * (a plain `justify-between` row would fall back to the card's left edge instead).
 */
function expectActionsFlushRight(app: OpenedApp, cardId: string, buttonLabel: string) {
  const card = app.layout(cardId);
  const button = app.layout(buttonLabel);
  expect(card).not.toBeNull();
  expect(button).not.toBeNull();
  expect(button!.x + button!.width).toBeGreaterThan(card!.x + card!.width - 24);
}

/** Adds a custom rule via Filters -> Custom Rules and returns to Protection. */
async function addCustomRule(app: OpenedApp, rule: string) {
  await app.press("label:Filters");
  await app.press("Custom Rules");
  await app.clear("label:Custom Rule Input");
  await app.type("label:Custom Rule Input", rule);
  await app.press("label:Add Custom Rule");
  await app.press("label:Protection");
}

describe("AdShield Cross-Platform Privacy & DNS Firewall", () => {
  test("iPhone (iOS): boots with 0 built-in rules, shows BYOL CTA, gates activation on Privacy Disclosure consent, auto-syncs HTTPS URL source, and respects pause/resume", async () => {
    const app = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      width: 390,
      height: 844,
      safeArea: { top: 47, bottom: 34 },
      network: {
        "https://filters.example.test/privacy-pack.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: [
            "! User BYOL RFC-2606 Test List",
            "||tracker-test.example.invalid^",
            "||cname-tracker.example.invalid^",
            "||threat-test.example.invalid^$important",
            "||tracker-path.example.invalid/telemetry/",
          ].join("\n"),
        },
        "https://*": {
          status: 503,
          body: "",
        },
      },
    });

    const initial = app.texts();
    expect(app.layout("label:Quick toggle appearance")).toBeNull();
    expect(initial).not.toContain("iOS");
    expect(initial).toContain("Protection Paused");
    expect(initial).toContain("Protection overview");
    expect(initial).toContain("Encrypted DNS & CNAME Protection");
    expect(initial).toContain("Filter Lists & Local Files");
    expect(initial).toContain("Custom Allow & Block Rules");
    // Rule inspector header renders collapsed by default (inputs hidden until toggled open)
    expect(initial).toContain("Rule inspector");
    expect(app.layout("label:Test Domain Input")).toBeNull();
    expect(app.layout("label:Check Domain")).toBeNull();
    expect(app.layout("id:privacy-consent-modal")).toBeNull();
    // Fresh boot shows Quick setup onboarding card first (before the empty-rules BYOL CTA banner)
    expect(initial).toContain("Quick setup");
    expect(app.layout("id:getting-started-card")).not.toBeNull();
    expect(app.layout("id:no-rules-cta-banner")).toBeNull();

    // Dismissing Quick setup reveals the explicit BYOL CTA banner when 0 rules are loaded
    await app.press("label:Dismiss Quick Setup");
    expect(app.layout("id:getting-started-card")).toBeNull();
    expect(app.layout("id:no-rules-cta-banner")).not.toBeNull();

    // The empty-rules banner now offers only the starter pack: the URL CTA is gone, and
    // Filters -> Lists (with its elevated URL card) is reached from the navigation instead.
    expect(app.layout("label:Add Rule Source URL")).toBeNull();
    await app.press("label:Filters");
    expect(app.layout("id:add-filter-source-card")).not.toBeNull();
    expect(app.layout("id:filters-empty-state")).not.toBeNull();

    // At iPhone width both card action rows wrap below their copy, and a wrapped row that is
    // merely `justify-between` sits at the card's left edge (the mobile regression this guards).
    expectActionsFlushRight(app, "id:add-filter-source-card", "label:Add Filter List");
    expectActionsFlushRight(app, "id:filters-empty-state", "label:Open Custom Rules Tab");

    // Return to Protection: tapping Toggle Protection before consent opens Privacy Disclosure modal
    await app.press("label:Protection");
    await app.press("label:Toggle Protection");
    expect(app.layout("id:privacy-consent-modal")).not.toBeNull();
    expect(app.texts()).toContain("Privacy & Local Data Handling");
    expect(app.texts()).toContain("Protection Paused");

    // Cancelling consent dismisses the modal and leaves protection paused
    await app.press("label:Cancel Privacy Consent");
    expect(app.layout("id:privacy-consent-modal")).toBeNull();
    expect(app.texts()).toContain("Protection Paused");

    // Agree & Enable accepts consent, persists it, and activates encrypted DNS (with 0 filter rules)
    await acceptConsentAndEnable(app);
    expect(app.texts()).toContain("Protection Active");
    expect(app.storage().adshield_state_v1).toContain('"privacy_consent_accepted":true');

    // With 0 built-in rules, every domain is ALLOWED until the user adds a URL source or custom rule
    await app.press("label:Toggle Rule Diagnostics");
    expect(app.layout("label:Test Domain Input")).not.toBeNull();
    expect(app.layout("label:Check Domain")).not.toBeNull();
    await app.press("label:Quick test tracker-test.example.invalid");
    expect(app.texts()).toContain("tracker-test.example.invalid");
    expect(app.texts()).toContain("ALLOWED");

    // Add a user HTTPS URL source (leaving optional name blank) -> auto-syncs & applies live!
    // The form is a modal now, so the list view stays scannable until it is opened.
    await app.press("label:Filters");
    expect(app.layout("id:add-filter-list-modal")).toBeNull();
    await openAddListModal(app);
    await app.type(
      "label:Subscription URL Input",
      "https://filters.example.test/privacy-pack.txt"
    );
    await app.press("label:Add Custom Subscription");
    // A committed subscription dismisses the modal and surfaces the syncing row.
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("filters.example.test · privacy-pack"))
    );
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Synced filters.example.test · privacy-pack"))
    );
    expect(app.layout("id:filters-empty-state")).toBeNull();

    // Return to Protection: 0-rules CTA is gone and all synced rules filter immediately
    await app.press("label:Protection");
    expect(app.layout("id:no-rules-cta-banner")).toBeNull();

    await app.press("label:Quick test tracker-test.example.invalid");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Quick test cname-tracker.example.invalid");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Quick test threat-test.example.invalid");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Quick test example.com");
    expect(app.texts()).toContain("ALLOWED");

    // Shared-host HTTP path rule blocks telemetry path while allowing normal path
    await app.type(
      "label:Test Domain Input",
      "https://tracker-path.example.invalid/telemetry/beacon.js"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.clear("label:Test Domain Input");
    await app.type(
      "label:Test Domain Input",
      "https://tracker-path.example.invalid/docs/guide.html"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("ALLOWED");

    // Pause protection -> previously blocked indicator is now allowed (no repeat consent modal)
    await app.press("label:Toggle Protection");
    expect(app.layout("id:privacy-consent-modal")).toBeNull();
    expect(app.texts()).toContain("Protection Paused");
    await app.press("label:Quick test tracker-test.example.invalid");
    expect(app.texts()).toContain("ALLOWED");

    // Resume protection -> blocked again immediately
    await app.press("label:Toggle Protection");
    expect(app.texts()).toContain("Protection Active");
    await app.press("label:Quick test tracker-test.example.invalid");
    expect(app.texts()).toContain("BLOCKED");
  });

  test("Activity log filtering, $important one-tap Allowlist, In-Memory Activity Log pause, and Privacy & Legal card", async () => {
    const app = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      network: {
        "https://filters.example.test/security.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "||threat-test.example.invalid^$important\n||tracker-test.example.invalid^\n",
        },
        "https://*": { status: 503, body: "" },
      },
    });
    await acceptConsentAndEnable(app);

    // Subscribe to HTTPS rule source (auto-syncs immediately) via the add-list modal
    await app.press("label:Filters");
    await openAddListModal(app);
    await app.type("label:Subscription URL Input", "https://filters.example.test/security.txt");
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    await app.waitUntil(() => app.texts().some((t) => t.includes("Synced")));
    await app.press("label:Protection");

    await app.press("label:Toggle Rule Diagnostics");
    await app.press("label:Quick test threat-test.example.invalid");
    expect(app.texts()).toContain("BLOCKED");
    await app.press("label:Quick test example.com");
    expect(app.texts()).toContain("ALLOWED");

    // Navigate to Activity tab and filter to Blocked only
    await app.press("label:Activity");
    expect(app.texts()).toContain("Activity Log");
    expect(app.texts()).toContain("threat-test.example.invalid");
    expect(app.texts()).toContain("example.com");

    await app.press("label:Filter log Blocked");
    expect(app.texts()).toContain("threat-test.example.invalid");
    expect(app.texts()).not.toContain("example.com");

    // One-tap Allow on a `$important` rule creates `@@||...^$important`
    await app.press("label:Allow threat-test.example.invalid");
    expect(app.texts().join("\n")).toContain("Allowed threat-test.example.invalid");
    expect(app.texts()).toContain("Undo");

    await app.press("label:Filters");
    await app.press("Custom Rules");
    expect(app.texts().join("\n")).toContain("@@||threat-test.example.invalid^$important");

    await app.press("label:Protection");
    await app.press("label:Quick test threat-test.example.invalid");
    expect(app.texts()).toContain("ALLOWED");

    // Settings exposes Privacy & Open-Source Licenses card, disclosure review, and In-Memory Activity Log toggle
    await app.press("label:Settings");
    expect(app.layout("id:privacy-legal-card")).not.toBeNull();
    expect(app.texts()).toContain("Privacy & Open-Source Licenses");
    expect(app.texts()).toContain("Apache-2.0");
    expect(app.texts().join("\n")).toContain("THIRD_PARTY_LICENSES.md");
    // Updates card is hidden on iOS / non-updater builds
    expect(app.texts()).not.toContain("Check for Updates");

    // Reviewing Privacy Disclosure after acceptance shows a read-only Close button
    await app.press("label:Review Privacy Disclosure");
    expect(app.layout("id:privacy-consent-modal")).not.toBeNull();
    await app.press("label:Close Privacy Disclosure");
    expect(app.layout("id:privacy-consent-modal")).toBeNull();

    // Viewing Open-Source Notices opens the scrollable in-app NOTICE viewer modal
    await app.press("label:View Open-Source Notices");
    expect(app.layout("id:open-source-notices-modal")).not.toBeNull();
    expect(app.texts()).toContain("Open-Source Licenses & Notices");
    expect(app.texts().join("\n")).toContain("THIRD-PARTY COMPONENT NOTICES");
    await app.press("label:Close Open-Source Notices");
    expect(app.layout("id:open-source-notices-modal")).toBeNull();

    // Disable In-Memory Activity Log -> IMMEDIATELY clears buffered domains from RAM & shows paused banner
    await app.press("label:Toggle In-Memory Activity Log");
    expect(app.storage().adshield_state_v1).toContain('"query_logging_enabled":false');

    await app.press("label:Activity");
    expect(app.layout("id:logging-paused-banner")).not.toBeNull();
    expect(app.texts()).toContain("Activity Log is paused");
    expect(app.texts()).not.toContain("threat-test.example.invalid");

    await app.press("label:Protection");
    await app.press("label:Quick test tracker-test.example.invalid");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Activity");
    expect(app.texts()).not.toContain("tracker-test.example.invalid");

    // Re-enable logging directly from the Activity paused banner
    await app.press("label:Enable Activity Logging");
    expect(app.layout("id:logging-paused-banner")).toBeNull();
  });

  test("Filters: zero bundled presets, elevated HTTPS-only URL source with auto-derived name, immediate sync, captive-portal error retention, and persistence", async () => {
    const app = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      width: 320,
      height: 568,
      network: {
        "https://filters.example.test/privacy.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "! Remote privacy update\n||fresh-remote-tracker.example.invalid^\n",
        },
        "https://portal.example.test/captive.txt": {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: "<!DOCTYPE html><html><body>Captive Portal Sign In</body></html>",
        },
        "https://*": {
          status: 503,
          body: "",
        },
      },
    });
    await acceptConsentAndEnable(app);

    // Switch to Filters: empty state + the compact "Add Filter List URL" entry card
    // (zero built-in presets; the URL form itself only appears inside the modal)
    await app.press("label:Filters");
    expect(app.layout("id:add-filter-source-card")).not.toBeNull();
    expect(app.layout("id:filters-empty-state")).not.toBeNull();
    // iPhone SE width: both action rows wrap, and both stay right-aligned on their new line.
    expectActionsFlushRight(app, "id:add-filter-source-card", "label:Add Filter List");
    expectActionsFlushRight(app, "id:filters-empty-state", "label:Open Custom Rules Tab");
    expect(app.layout("id:add-filter-list-modal")).toBeNull();
    expect(app.layout("label:Subscription URL Input")).toBeNull();
    expect(app.texts()).not.toContain("Core Privacy & Tracker Shield");

    // Refreshing with 0 remote URLs shows helpful guidance toast with zero network calls
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("No HTTPS filter list URLs added yet"))
    );

    // Cancel leaves the list untouched and closes the modal
    await openAddListModal(app);
    await app.press("label:Cancel Add Filter List");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);

    // Reject plaintext http:// immediately, keeping the modal open with an inline error
    await openAddListModal(app);
    await app.type("label:Subscription URL Input", "http://insecure.example.test/list.txt");
    await app.press("label:Add Custom Subscription");
    expect(app.texts().join("\n")).toContain("https://");
    expect(app.layout("id:add-filter-list-modal")).not.toBeNull();

    // Add valid https:// URL with BLANK optional name -> auto-derives name and syncs live immediately!
    await app.clear("label:Subscription URL Input");
    await app.type("label:Subscription URL Input", "https://filters.example.test/privacy.txt");
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("filters.example.test · privacy"))
    );
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Synced filters.example.test · privacy"))
    );

    // Add captive portal URL -> fails validation cleanly, keeps row for Retry/Remove, shows error
    await openAddListModal(app);
    await app.type("label:Subscription Name Input", "Captive Feed");
    await app.type("label:Subscription URL Input", "https://portal.example.test/captive.txt");
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Added Captive Feed, but sync failed"))
    );
    expect(app.texts()).toContain("Captive Feed");

    // Two non-ASCII custom subscriptions keep unique IDs
    await openAddListModal(app);
    await app.type("label:Subscription Name Input", "中文隐私列表");
    await app.type("label:Subscription URL Input", "https://filters.example.test/cn-privacy.txt");
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    await openAddListModal(app);
    await app.type("label:Subscription Name Input", "安全防护列表");
    await app.type("label:Subscription URL Input", "https://filters.example.test/cn-security.txt");
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() => app.layout("id:add-filter-list-modal") === null);
    expect(app.texts()).toContain("中文隐私列表");
    expect(app.texts()).toContain("安全防护列表");

    // Verify synced HTTPS feed blocks on Protection without losing rules after captive-portal error
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "sub.fresh-remote-tracker.example.invalid");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    // Restart preserves all user-added URL sources without triggering unsolicited startup fetches
    const saved = app.storage();
    const restarted = await open(".", { platform: "ios", storage: saved });
    await restarted.press("label:Filters");
    expect(restarted.texts()).toContain("filters.example.test · privacy");
    expect(restarted.texts()).toContain("中文隐私列表");
    expect(restarted.texts()).toContain("安全防护列表");
    expect(restarted.texts()).toContain("URL");
  });

  test("Android Rules opens the recommended catalog on demand", async () => {
    const app = await open(".", { platform: "android", width: 390, height: 844 });
    await app.press("label:Filters");
    const entry = "label:Subscribe recommended rec-hagezi-light";
    const starter = app.layout("label:Subscribe Recommended Starter Pack");
    const toggle = app.layout("label:Toggle Recommended Catalog");
    expect(starter).not.toBeNull();
    // The catalog toggle is the header's rightmost action, after the starter pack CTA.
    expect(toggle!.x).toBeGreaterThan(starter!.x);
    const card = app.layout("id:recommended-catalog-card")!;
    expect(card.x + card.width - (toggle!.x + toggle!.width)).toBeLessThanOrEqual(20);
    expect(app.layout(entry)).toBeNull();
    await app.press("label:Toggle Recommended Catalog");
    expect(app.layout(entry)).not.toBeNull();
    await app.press("label:Toggle Recommended Catalog");
    expect(app.layout(entry)).toBeNull();
  });

  const desktopLists = ["AdGuard URL Tracking Filter", "EasyPrivacy"];
  const chineseList = "Anti-AD (CN DNS)";
  for (const [platform, width, locale, button, extraLists] of [
    ["android", 1024, "zh-CN", "一键订阅", [chineseList]],
    ["ios", 390, "en-US", "One-Click Subscribe", []],
    ["macos", 390, "zh-TW", "一鍵訂閱", [chineseList, ...desktopLists]],
    ["windows", 1024, "ja-JP", "ワンクリックで追加", desktopLists],
    ["linux", 1024, "ko-KR", "원클릭 구독", desktopLists],
    ["web", 1024, "en-US", "One-Click Subscribe", []],
  ] as const) {
    test(`Recommended starter pack uses the ${platform} host`, async () => {
      const app = await open(".", {
        platform, width, height: 844, locale,
        network: { "https://*": { status: 200, body: "||starter.example.test^\n" } },
      });
      await app.press("label:Filters");
      await app.press("label:Subscribe Recommended Starter Pack");
      await app.press("label:Subscribe Recommended Starter Pack");
      const rows = JSON.parse(app.storage().adshield_state_v1).custom_subscriptions;
      expect(rows.map((row: { name: string }) => row.name).sort()).toEqual([
        "HaGeZi Multi LIGHT (DNS)", "HaGeZi Threat Intelligence Mini", ...extraLists,
      ].sort());
      expect(app.texts()).toContain(button);
    });
  }

  test("Android Rules pages through subscriptions and custom rules and handles removing the last page", async () => {
    const custom_subscriptions = Array.from({ length: 13 }, (_, i) => ({
      id: `list-${i}`, name: `List ${i}`, url: `https://example.invalid/${i}.txt`, enabled: true,
    }));
    const user_rules = custom_subscriptions.map((_, i) => `||tracker-${i}.example.invalid^`);
    const app = await open(".", {
      platform: "android", width: 390, height: 620,
      storage: { adshield_state_v1: JSON.stringify({ custom_subscriptions, user_rules }) },
    });
    const prefs = () => JSON.parse(app.storage().adshield_state_v1);

    await app.press("label:Filters");
    expect(app.layout("label:Toggle List 0")).not.toBeNull();
    expect(app.layout("label:Toggle List 6")).toBeNull();
    expect(app.layout("label:Previous Page")).toBeNull();
    await app.press("label:Next Page");
    expect(app.layout("label:Toggle List 0")).toBeNull();
    expect(app.layout("label:Toggle List 6")).not.toBeNull();
    await app.press("label:Next Page");
    expect(app.layout("label:Toggle List 12")).not.toBeNull();
    expect(app.layout("label:Next Page")).toBeNull();
    await app.press("label:Toggle List 12");
    expect(prefs().custom_subscriptions[12].enabled).toBe(false);
    expect(prefs().custom_subscriptions[0].enabled).toBe(true);
    await app.press("label:Remove subscription list-12");
    expect(prefs().custom_subscriptions.map((r: { id: string }) => r.id))
      .toEqual(custom_subscriptions.slice(0, -1).map(r => r.id));
    expect(app.layout("label:Toggle List 6")).not.toBeNull();
    expect(app.layout("label:Next Page")).toBeNull();

    await app.press("label:Protection");
    await app.press("label:Filters");
    expect(app.layout("label:Toggle List 0")).not.toBeNull();
    expect(app.layout("label:Toggle List 6")).toBeNull();
    await app.press("label:Custom Rules");
    expect(app.layout(`label:Remove rule ${user_rules[0]}`)).not.toBeNull();
    await app.press("label:Next Page");
    await app.press("label:Previous Page");
    expect(app.layout(`label:Remove rule ${user_rules[0]}`)).not.toBeNull();
    await app.press("label:Next Page");
    await app.press("label:Next Page");
    await app.press(`label:Remove rule ${user_rules[12]}`);
    expect(prefs().user_rules).toEqual(user_rules.slice(0, -1));
    expect(app.layout(`label:Remove rule ${user_rules[6]}`)).not.toBeNull();
  });

  test("iOS uses confirmed system status after restart, while connecting, and without a host", async () => {
    const storage = { adshield_state_v1: JSON.stringify({ privacy_consent_accepted: true, protection_enabled: true }) };
    const missing = await open(".", { platform: "ios", storage });
    expect(missing.texts()).toContain("Protection Paused");
    await missing.press("label:Toggle Protection");
    await missing.waitUntil(() => missing.texts().some(t => t.includes("Could not confirm the iOS VPN status")));
    expect(missing.texts()).toContain("Protection Paused");

    const app = await open(".", { platform: "ios", storage, host: { handlers: {
      "vpn.getStatus": () => ({ active: false }),
      "vpn.setEnabled": () => ({ ok: true, enabled: true, active: false, pending: true }),
    } } });
    expect(app.texts()).toContain("Protection Paused");
    await app.press("label:Toggle Protection");
    await app.waitUntil(() => app.texts().includes("Connecting VPN…"));
    expect(app.texts()).not.toContain("Protection Active");
    await app.host.send("vpn.status", { active: true });
    expect(app.texts()).toContain("Protection Active");
    await app.host.send("vpn.status", { active: false });
    expect(app.texts()).toContain("Protection Paused");
  });

  for (const platform of ["android", "ios"] as const) {
    test(`Local VPN compatibility on ${platform}: pairs once and pauses without taking the tunnel`, async () => {
      const app = await open(".", {
        platform, width: platform === "android" ? 320 : 390, height: 844,
        host: { handlers: iosVpnHandlers() },
      });
      expect(app.layout("id:vpn-mode-switcher")).toBeNull();
      await app.press("label:Settings");
      expect(app.layout("id:vpn-mode-switcher")).not.toBeNull();
      await app.press("label:Use with my VPN");
      await app.press("label:Agree & Enable");
      await app.waitUntil(() => app.texts().includes("Waiting for the VPN to fetch this revision"));
      await app.press("label:Toggle Compatibility Config Preview");
      await app.waitUntil(() => app.texts().some((t) => t.includes("function main(config)")));
      await app.press("label:Preview YAML Tab");
      await app.waitUntil(() => app.texts().some((t) => t.includes("http://127.0.0.1:")));
      await app.press("label:Toggle Compatibility Config Preview");
      if (platform === "ios") {
        await app.onShare({action: "shared"});
        await app.press("label:Share Clash Mi script");
        await app.waitUntil(() => app.texts().includes("Shared adshield.js"));
        expect(app.shares()[0].files[0]).toMatch(/adshield\.js$/);
      } else {
        await app.press("label:Copy FlClash script");
        expect(app.clipboard()).toContain("function main(config)");
      }
      await app.press("label:Copy Mihomo YAML");
      const setup = app.clipboard()!;
      expect(setup).toContain("http://127.0.0.1:");
      expect(setup).toContain("adshield-user-important-allow,PASS");
      await app.press("label:Protection");
      expect(app.layout("id:vpn-mode-switcher")).toBeNull();
      expect(app.layout("label:Copy Mihomo YAML")).toBeNull();
      expect(app.layout("label:Enable Protection Step")).toBeNull();
      expect(app.layout("id:mobile-background-guide-card")).toBeNull();
      await app.waitUntil(() => app.texts().includes("Waiting for the VPN to fetch this revision"));
      await addCustomRule(app, "||ads.example.test^");
      await app.press("label:Toggle Protection");
      expect(app.texts()).toContain("Paused · the VPN will clear these rules on refresh");
      await app.press("label:Toggle Protection");
      await app.waitUntil(() => app.texts().includes("Waiting for the VPN to fetch this revision"));
      await app.press("label:Settings");
      await app.press("label:Copy Mihomo YAML");
      expect(app.clipboard()).toBe(setup);
      expect(app.host.calls().some((c) => c.name === "vpn.setEnabled")).toBe(false);
      const storage = app.storage();
      const reopened = await open(".", { platform, storage, host: { handlers: iosVpnHandlers() } });
      await reopened.waitUntil(() => reopened.texts().some(t => t.includes("Local rule subscription unavailable")));
      expect(reopened.texts()).not.toContain("Waiting for the VPN to fetch this revision");
      // Release the first test app's listener while keeping its saved pairing in the reopened app.
      app.onDialog((d) => d.buttons.includes("Clear Local Data") ? "Clear Local Data" : null);
      await app.press("label:Clear All Local Data & Logs");
      expect(app.texts()).toContain("Use with my VPN");
      await app.press("label:Protection");
      expect(app.layout("id:vpn-mode-switcher")).toBeNull();
      await reopened.press("label:Retry VPN compatibility");
      await reopened.waitUntil(() => reopened.texts().includes("Waiting for the VPN to fetch this revision"));
      await reopened.press("label:Settings");
      await reopened.press("label:Copy Mihomo YAML");
      expect(reopened.clipboard()).toBe(setup);
      await reopened.press("label:Use local VPN mode");
      await reopened.press("label:Protection");
      expect(reopened.texts()).toContain("Protection Paused");
      expect(reopened.host.calls().some((c) => c.name === "vpn.setEnabled")).toBe(false);
    });

    test(`VPN coexistence on ${platform}: syncs rule edits on a paused phone without requesting a tunnel`, async () => {
      const width = platform === "android" ? 320 : 390;
      const app = await open(".", {
        platform, width, height: 844,
        storage: platform === "android" ? {
          adshield_state_v1: JSON.stringify({ privacy_consent_accepted: true, protection_enabled: true }),
        } : {},
        host: { handlers: { "vpn.syncConfig": () => ({}), "vpn.setEnabled": () => ({}) } },
      });
      expect(app.texts()).toContain("Protection Paused");
      await addCustomRule(app, "||tracker.example.test^");
      await addCustomRule(app, "@@||allowed.tracker.example.test^");
      await addCustomRule(app, "##.sponsor");
      expect(app.texts()).toContain("Protection Paused");
      const configs = app.host.posts().filter((post) => post.name === "vpn.syncConfig");
      expect(configs.length).toBeGreaterThan(0);
      const synced = configs.at(-1)!.data as { userRules: string };
      expect(synced.userRules.split("\n")).toContain("||tracker.example.test^");
      for (const post of configs) {
        const { config } = post.data as { config: { update_on_demand: boolean; silent_background: boolean } };
        expect(config.update_on_demand).toBe(false);
        expect(config.silent_background).toBe(platform === "android");
      }
      if (platform === "ios") {
        await app.press("label:Settings");
        await app.press("label:Toggle Silent Background Mode");
        const latest = app.host.posts().filter((post) => post.name === "vpn.syncConfig").at(-1);
        const { config } = latest!.data as { config: Record<string, boolean> };
        expect(config.update_on_demand).toBe(true);
        expect(config.silent_background).toBe(true);
        expect(config.protection_enabled).toBe(false);
      } else {
        await app.press("label:Protection");
        await app.host.send("vpn.status", { active: true });
        await app.host.send("vpn.status", { active: false });
        expect(app.texts()).toContain("Protection Paused");
      }
      expect(app.host.calls().some((call) => call.name === "vpn.setEnabled")).toBe(false);
    });
  }

  test("a refused clipboard write preserves the clipboard and shows the write error", async () => {
    const app = await open("./tests/fixtures/clipboard-denied/App.tsx", {
      platform: "android", clipboard: "existing",
    });
    await app.press("label:Settings");
    await app.press("label:Use with my VPN");
    await app.press("label:Agree & Enable");
    await app.waitUntil(() => app.layout("label:Copy Mihomo YAML") !== null);
    await app.press("label:Copy Mihomo YAML");
    await app.waitUntil(() => app.texts().includes("Could not write to the clipboard"));
    expect(app.clipboard()).toBe("existing");
    expect(app.texts()).not.toContain("Copied");
  });

  test("Filters offer only subscriptions and custom rules on every platform", async () => {
    for (const platform of ["macos", "windows", "linux", "web", "ios", "android"] as const) {
      const app = await open(".", { platform });
      await app.press("label:Filters");
      expect(app.layout("label:Lists")).not.toBeNull();
      expect(app.layout("label:Custom Rules")).not.toBeNull();
      expect(app.layout("label:Export")).toBeNull();
      await app.press("label:Custom Rules");
      expect(app.layout("label:Custom Rule Input")).not.toBeNull();
      if (platform === "ios") {
        await app.press("label:Protection");
        await app.press("label:Open iOS Background Setup");
        expect(app.layout("label:Toggle Silent Background Mode")).not.toBeNull();
        expect(app.layout("label:Open Safari JSON Export")).toBeNull();
        expect(app.layout("label:Open iOS DNS Profile Export")).toBeNull();
      }
    }
  });

  test("Filters: validates cosmetic, allow and wildcard rules and rejects invalid patterns", async () => {
    const app = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      width: 390,
      height: 844,
    });
    await acceptConsentAndEnable(app);

    await app.press("label:Filters");
    await app.press("Custom Rules");
    await app.type("label:Custom Rule Input", "/([broken/");
    await app.press("label:Add Custom Rule");
    expect(app.texts().join("\n")).toContain("Rule rejected");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "||invalid..domain!!");
    await app.press("label:Add Custom Rule");
    expect(app.texts().join("\n")).toContain("Enter a valid domain");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "##.sponsored-slot");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("COSMETIC");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "DOMAIN-SUFFIX,ok.example.test,ALLOW");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("ALLOW");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "*.custom-wild.test");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("*.custom-wild.test");

    // Verify wildcard custom rule blocks on Protection
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "api.custom-wild.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");
  });

  test("Android installed app picker saves and syncs only new selections", async () => {
    const pkg = "com.example.picked";
    const replies = [null, pkg, pkg];
    const app = await open(".", {
      platform: "android", width: 390, height: 700, locale: "en-US",
      storage: { adshield_state_v1: JSON.stringify({ bypassed_apps: [] }) },
      host: { handlers: {
        "vpn.setBypassApps": () => ({ ok: true }),
        "vpn.pickBypassApp": () => {
          if (!replies.length) throw new Error("Picker unavailable");
          return replies.shift() ?? null;
        },
      } },
    });
    await app.press("label:Settings");
    const pick = () => app.press("label:Choose an installed app");
    const syncs = () => app.host.posts().filter((p) => p.name === "vpn.setBypassApps");
    await app.waitUntil(() => syncs().length > 0);
    const initial = syncs().length;

    await pick();
    expect(syncs().length).toBe(initial);
    await pick();
    await app.waitUntil(() => syncs().length === initial + 1);
    expect(app.texts()).toContain(pkg);
    expect(syncs().at(-1)?.data).toEqual({ packages: [pkg] });
    expect(JSON.parse(app.storage().adshield_state_v1).bypassed_apps).toEqual([pkg]);
    await pick();
    await app.waitUntil(() => app.texts().includes(`${pkg} is already in excluded apps`));
    await pick();
    await app.waitUntil(() => app.texts().some((t) => t.includes("Enter its package name manually")));
    expect(syncs().length).toBe(initial + 1);
    await app.type("label:Bypass App Package Input", "com.example.manual");
    await app.press("label:Add Bypassed App");
    await app.waitUntil(() => syncs().length === initial + 2);
    expect(syncs().at(-1)?.data).toEqual({ packages: [pkg, "com.example.manual"] });
  });

  test("Android: auto-selects AliDNS DoH for zh-CN, manages split-tunnel bypass, 5-mode GitHub mirror acceleration (Smart/jsDelivr/GHProxy/Custom/Direct), UDP proxy, and Clear All Data", async () => {
    const app = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "zh-CN",
      network: {
        "https://ghfast.top/https://raw.githubusercontent.com/example-org/privacy-lists/main/list.txt":
          {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: "! GHProxy accelerated list\n||ghproxy-synced-tracker.example.invalid^\n",
          },
        "https://fastly.jsdelivr.net/gh/example-org/privacy-lists@main/list.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "! jsDelivr accelerated list\n||jsdelivr-synced-tracker.example.invalid^\n",
        },
        "https://mirror.example.test/https://raw.githubusercontent.com/example-org/privacy-lists/main/list.txt":
          {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: "! Custom HTTPS mirror list\n||custom-mirror-tracker.example.invalid^\n",
          },
        "https://*": {
          status: 503,
          body: "",
        },
      },
      host: {
        handlers: {
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "vpn.clearData": () => ({ ok: true }),
          "vpn.updateStatus": () => ({ ok: true }),
        },
      },
    });

    // Fresh zh-CN Android boot auto-selects AliDNS DoH for direct mainland China connectivity
    await app.press("label:Settings");
    expect(app.texts()).toContain("AliDNS DoH (CN)");
    expect(app.layout("label:Check for Updates")).not.toBeNull();
    expect(app.texts()).toContain("检查更新");

    // Add an excluded Android package
    expect(app.layout("label:从已安装应用选择")).not.toBeNull();
    await app.type("label:Bypass App Package Input", "com.example.bank");
    await app.press("label:Add Bypassed App");
    expect(app.texts()).toContain("com.example.bank");

    // Expand Advanced Settings: select Quad9 DoH, NXDOMAIN, verify restored 5-mode Smart (Auto) default
    await app.press("label:Toggle Advanced Settings");
    expect(app.texts()).toContain("AliDNS DoH (CN)");
    await app.press("label:Select upstream Quad9 Security DoH");
    await app.press("label:NXDOMAIN");
    expect(app.accessibility("label:GitHub mirror Auto")?.selected).toBe(true);
    expect(app.accessibility("label:GitHub mirror jsDelivr")).not.toBeNull();
    expect(app.accessibility("label:GitHub mirror GHProxy")).not.toBeNull();
    expect(app.accessibility("label:GitHub mirror Custom")).not.toBeNull();
    expect(app.accessibility("label:GitHub mirror Direct")).not.toBeNull();

    // Starting Local UDP DNS Proxy before privacy consent opens Privacy Disclosure modal first
    await app.press("label:Toggle Local DNS Proxy");
    expect(app.layout("id:privacy-consent-modal")).not.toBeNull();
    await app.press("label:Agree & Enable");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("127.0.0.1:"))
    );
    await app.press("label:Toggle Local DNS Proxy");
    await app.waitUntil(() => app.texts().some((t) => t.includes("已停止")));

    // Add a user GitHub HTTPS subscription -> Smart Auto mode immediately syncs via ghfast.top!
    await app.press("label:Filters");
    await openAddListModal(app);
    await app.type("label:Subscription Name Input", "Example GitHub List");
    await app.type(
      "label:Subscription URL Input",
      "https://raw.githubusercontent.com/example-org/privacy-lists/main/list.txt"
    );
    await app.press("label:Add Custom Subscription");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("ghfast.top"))
    );

    // Switch GitHub mirror mode to jsDelivr and refresh -> syncs via fastly.jsdelivr.net
    await app.press("label:Settings");
    await app.press("label:GitHub mirror jsDelivr");
    await app.press("label:Filters");
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("fastly.jsdelivr.net"))
    );

    // Configure Custom HTTPS mirror prefix and refresh -> syncs via mirror.example.test
    await app.press("label:Settings");
    await app.type("label:Custom GitHub Mirror Input", "https://mirror.example.test/");
    await app.press("label:Save Custom GitHub Mirror");
    await app.press("label:GitHub mirror Custom");
    await app.press("label:Filters");
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("mirror.example.test"))
    );

    // Clear All Local Data & Logs triggers AlertDialog and posts `vpn.clearData` to native host
    await app.press("label:Settings");
    app.onDialog(
      (d) => d.buttons.find((b) => b.includes("清除")) ?? d.buttons[d.buttons.length - 1]
    );
    const postsBeforeClear = app.host.posts().length;
    await app.press("label:Clear All Local Data & Logs");
    await app.waitUntil(() =>
      app.host
        .posts()
        .slice(postsBeforeClear)
        .some((p) => p.name === "vpn.clearData")
    );

    // Persist & verify restart retains Quad9 DoH, NXDOMAIN, bypass app, and custom mirror
    const saved = app.storage();
    expect(saved.adshield_state_v1).toContain("quad9-doh");
    expect(saved.adshield_state_v1).toContain("NxDomain");
    expect(saved.adshield_state_v1).toContain("com.example.bank");
    expect(saved.adshield_state_v1).toContain("mirror.example.test");

    const restarted = await open(".", {
      platform: "android",
      locale: "zh-CN",
      storage: saved,
    });
    await restarted.press("label:Settings");
    expect(restarted.texts()).toContain("com.example.bank");
  });

  test("Native host bridge: consent-gated VPN toggles, host rejections, Safari sync, query_logging_enabled config, and Reset Defaults", async () => {
    let toggleMode: "allow" | "reject-json" | "reject-throw" | "mismatch-enabled" = "allow";
    const iosApp = await open(".", {
      platform: "ios",
      host: {
        handlers: {
          "vpn.getStatus": () => ({ active: false }),
          "vpn.setEnabled": async (data: unknown) => {
            if (toggleMode === "reject-json") {
              toggleMode = "allow";
              return { ok: false, error: "VPN permission denied by user" };
            }
            if (toggleMode === "reject-throw") {
              toggleMode = "allow";
              throw new Error("NEVPNErrorDomain permission cancelled");
            }
            if (toggleMode === "mismatch-enabled") {
              toggleMode = "allow";
              return { ok: true, enabled: false, reason: "System VPN disabled by MDM profile" };
            }
            return { ok: true, active: (data as { enabled: boolean }).enabled };
          },
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "vpn.clearData": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });

    // 1. Boot posts safari.syncRules, vpn.syncConfig (with protection_enabled: false & headless iOS query_logging_enabled: false), and vpn.setBypassApps
    await iosApp.waitUntil(() => iosApp.host.posts().length >= 3);
    const bootSync = iosApp.host.posts().find((p) => p.name === "vpn.syncConfig");
    const bootCfg = (
      bootSync?.data as {
        config?: {
          protection_enabled?: boolean;
          query_logging_enabled?: boolean;
          show_status_notification?: boolean;
        };
        activeListIds?: string[];
      }
    );
    expect(bootCfg?.config?.protection_enabled).toBe(false);
    expect(bootCfg?.config?.query_logging_enabled).toBe(false);
    expect(bootCfg?.config?.show_status_notification).toBe(false);
    expect(bootCfg?.activeListIds).toEqual([]);

    // 2. Accept consent & enable -> calls `vpn.setEnabled({ enabled: true })`
    await acceptConsentAndEnable(iosApp);
    await iosApp.waitUntil(() => iosApp.host.calls().filter((c) => c.name === "vpn.setEnabled").length >= 1);
    expect(iosApp.host.calls().filter((c) => c.name === "vpn.setEnabled")[0]).toEqual({
      name: "vpn.setEnabled",
      data: { enabled: true },
    });

    // Pause -> calls `vpn.setEnabled({ enabled: false })`
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() => iosApp.host.calls().filter((c) => c.name === "vpn.setEnabled").length >= 2);
    expect(iosApp.host.calls().filter((c) => c.name === "vpn.setEnabled")[1]).toEqual({
      name: "vpn.setEnabled",
      data: { enabled: false },
    });

    // 3. Explicit `{ ok: false }`, thrown Promise, and mismatched `enabled` all revert cleanly
    toggleMode = "reject-json";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("VPN permission denied by user"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    toggleMode = "reject-throw";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("NEVPNErrorDomain permission cancelled"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    toggleMode = "mismatch-enabled";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("System VPN disabled by MDM profile"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    // 4. Adding a user custom rule syncs Safari JSON AND `vpn.syncConfig`
    const postsBeforeRule = iosApp.host.posts().length;
    await iosApp.press("label:Filters");
    await iosApp.press("Custom Rules");
    await iosApp.type("label:Custom Rule Input", "||tracker-test.example.invalid^");
    await iosApp.press("label:Add Custom Rule");
    await iosApp.waitUntil(() => iosApp.host.posts().length >= postsBeforeRule + 2);
    const rulePosts = iosApp.host.posts().slice(postsBeforeRule);
    expect(rulePosts.some((p) => p.name === "safari.syncRules")).toBe(true);
    const vpnSyncPost = rulePosts.find((p) => p.name === "vpn.syncConfig");
    expect((vpnSyncPost?.data as { userRules?: string }).userRules).toContain(
      "||tracker-test.example.invalid^"
    );

    // 5. Host-pushed `vpn.status` event updates UI and live resolver
    await iosApp.press("label:Protection");
    await iosApp.host.send("vpn.status", { active: true });
    expect(iosApp.texts()).toContain("Protection Active");
    await iosApp.press("label:Toggle Rule Diagnostics");
    await iosApp.press("label:Quick test tracker-test.example.invalid");
    expect(iosApp.texts()).toContain("BLOCKED");

    // 5b. Clear Query Log clears logs WITHOUT stopping active VPN or posting `vpn.clearData`
    const callsBeforeLogClear = iosApp.host.calls().length;
    const postsBeforeLogClear = iosApp.host.posts().length;
    await iosApp.press("label:Activity");
    iosApp.onDialog((d) =>
      d.buttons.includes("Clear Log & Stats") ? "Clear Log & Stats" : null
    );
    await iosApp.press("label:Clear Query Log");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("Cleared query log and counters"))
    );
    expect(iosApp.host.calls().slice(callsBeforeLogClear)).toEqual([]);
    expect(
      iosApp.host
        .posts()
        .slice(postsBeforeLogClear)
        .some((p) => p.name === "vpn.clearData")
    ).toBe(false);

    // 5c. Clear All Local Data stops active tunnel (`vpn.setEnabled(false)`) BEFORE posting `vpn.clearData`
    await iosApp.press("label:Settings");
    iosApp.onDialog((d) =>
      d.buttons.includes("Clear Local Data") ? "Clear Local Data" : null
    );
    const callsBeforeWipe = iosApp.host.calls().length;
    const postsBeforeWipe = iosApp.host.posts().length;
    await iosApp.press("label:Clear All Local Data & Logs");
    await iosApp.waitUntil(() =>
      iosApp.host
        .posts()
        .slice(postsBeforeWipe)
        .some((p) => p.name === "vpn.clearData")
    );
    expect(iosApp.host.calls().slice(callsBeforeWipe)).toContainEqual({
      name: "vpn.setEnabled",
      data: { enabled: false },
    });

    // 6. Reset Defaults stops tunnel (`vpn.setEnabled(false)`), clears data via `vpn.clearData`,
    //    and NEVER re-creates mobile config/Safari/bypass files afterward!
    iosApp.onDialog((d) =>
      d.buttons.includes("Reset All Settings") ? "Reset All Settings" : null
    );
    const callsBeforeReset = iosApp.host.calls().length;
    const postsBeforeReset = iosApp.host.posts().length;
    await iosApp.press("label:Reset All Settings");
    await iosApp.waitUntil(() =>
      iosApp.host
        .posts()
        .slice(postsBeforeReset)
        .some((p) => p.name === "vpn.clearData")
    );
    expect(iosApp.host.calls().slice(callsBeforeReset)).toContainEqual({
      name: "vpn.setEnabled",
      data: { enabled: false },
    });
    const resetPosts = iosApp.host.posts().slice(postsBeforeReset);
    expect(resetPosts.some((p) => p.name === "vpn.syncConfig")).toBe(false);
    expect(resetPosts.some((p) => p.name === "safari.syncRules")).toBe(false);
    expect(resetPosts.some((p) => p.name === "vpn.setBypassApps")).toBe(false);
    expect(iosApp.storage().adshield_state_v1).toContain('"privacy_consent_accepted":false');
  });

  test("Deep links: pure tab navigation opens directly, while mutating/sensitive adshield:// actions require explicit confirmation modal", async () => {
    const app = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      width: 390,
      height: 844,
      network: {
        "https://filters.example.test/deeplink.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "! Deep-link synced feed\n||tracker-test.example.invalid^\n",
        },
        "https://*": { status: 503, body: "" },
      },
    });
    await acceptConsentAndEnable(app);

    // 1. Pure tab navigation works immediately with no confirmation modal
    await app.openWithUrl("adshield://settings");
    await app.waitUntil(() => app.texts().includes("Appearance & theme"));
    expect(app.layout("id:deep-link-confirm-modal")).toBeNull();

    // 2. `adshield://pause` shows confirmation modal and does NOT pause if cancelled
    await app.openWithUrl("adshield://pause");
    await app.waitUntil(() => app.layout("id:deep-link-confirm-modal") !== null);
    expect(app.texts()).toContain("Confirm External Link Action");
    await app.press("label:Cancel Deep Link");
    expect(app.layout("id:deep-link-confirm-modal")).toBeNull();
    await app.press("label:Protection");
    expect(app.texts()).toContain("Protection Active");

    // Confirming `adshield://pause` executes cleanly
    await app.openWithUrl("adshield://pause");
    await app.waitUntil(() => app.layout("id:deep-link-confirm-modal") !== null);
    await app.press("label:Confirm Deep Link");
    await app.waitUntil(() => app.texts().includes("Protection Paused"));

    // Confirming `adshield://resume` re-enables protection
    await app.openWithUrl("adshield://resume");
    await app.waitUntil(() => app.layout("id:deep-link-confirm-modal") !== null);
    await app.press("label:Confirm Deep Link");
    await app.waitUntil(() => app.texts().includes("Protection Active"));

    // 3. `adshield://add-list` rejects plaintext http:// immediately, and confirms https:// before adding & auto-syncing
    await app.openWithUrl(
      "adshield://add-list?name=PlainHttp&url=http://insecure.example.test/list.txt"
    );
    await app.waitUntil(() => app.texts().join("\n").includes("https://"));
    expect(app.layout("id:deep-link-confirm-modal")).toBeNull();

    await app.openWithUrl(
      "adshield://add-list?name=DeepLinkList&url=https://filters.example.test/deeplink.txt"
    );
    await app.waitUntil(() => app.layout("id:deep-link-confirm-modal") !== null);
    expect(app.texts()).toContain("DeepLinkList");
    expect(app.texts()).toContain("https://filters.example.test/deeplink.txt");
    await app.press("label:Confirm Deep Link");
    await app.waitUntil(() => app.texts().some((t) => t.includes("Synced DeepLinkList")));

    // 4. `adshield://check?domain=...` displays the exact domain in confirmation modal before inspecting against synced list
    await app.openWithUrl("adshield://check?domain=tracker-test.example.invalid");
    await app.waitUntil(() => app.layout("id:deep-link-confirm-modal") !== null);
    expect(app.texts()).toContain("tracker-test.example.invalid");
    await app.press("label:Confirm Deep Link");
    await app.waitUntil(() => app.texts().includes("BLOCKED"));
  });

  test("VPN coexistence: a failed macOS activation pauses protection and Retry respects the current proxy", async () => {
    const mac = await open(".", { platform: "macos", width: 1040, height: 720 });
    await mac.fake("system_proxy", "failNextEnable", ["PAC is active"]);
    await acceptConsentAndEnable(mac);
    await mac.waitUntil(() => mac.texts().some((t) => t.includes("PAC is active")));
    expect(mac.texts()).toContain("Protection Paused");
    await mac.fake("system_proxy", "setInitialUpstream", [{ host: "127.0.0.1", port: 7891 }]);
    await mac.press("label:Retry");
    await mac.waitUntil(() => mac.texts().includes("System proxy 127.0.0.1:7891"));
    expect(mac.texts()).toContain("Local Proxy Ready");
    await mac.press("label:Toggle Protection");
    const state = await mac.fake("system_proxy", "state") as {
      activePort: number | null; externalUpstream: string | null; restoreCount: number;
    };
    expect(state.activePort).toBeNull();
    expect(state.externalUpstream).toBe("127.0.0.1:7891");
    expect(state.restoreCount).toBe(0);
  });

  test("macOS restore failure keeps the local proxy online and lets the user retry pausing", async () => {
    const mac = await open(".", { platform: "macos", width: 1040, height: 720 });
    await acceptConsentAndEnable(mac);
    await mac.waitUntil(() => mac.texts().some((t) => t.endsWith(" · filtering live")));
    await addCustomRule(mac, "||tracker-test.example.invalid^");
    const before = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      restoreCount: number;
    };
    expect(before.activePort).not.toBeNull();

    await mac.fake("system_proxy", "failNextRestore", [
      "Cannot commit and apply macOS proxy settings",
    ]);
    await mac.press("id:hero-shield-toggle");
    await mac.waitUntil(() =>
      mac.texts().some((t) => t.includes("Cannot commit and apply macOS proxy settings"))
    );
    expect(mac.texts()).toContain("Protection Active");
    const responseText = (await mac.fake("system_proxy", "probeConnect", [
      "tracker-test.example.invalid:443",
    ])) as string;
    expect(responseText).toContain("403 Forbidden");

    await mac.press("label:Retry");
    await mac.waitUntil(() =>
      mac.texts().some((t) => t.includes("Proxy filtering is paused."))
    );
    expect(mac.texts()).toContain("Protection Paused");
    const after = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      restoreCount: number;
    };
    expect(after.activePort).toBeNull();
    expect(after.restoreCount).toBeGreaterThanOrEqual(1);
  });

  test("macOS updates the dashboard when another VPN takes over a running system proxy", async () => {
    for (const trigger of ["network", "foreground", "home"]) {
      const app = await open(".", { platform: "macos", width: 1040, height: 720 });
      await app.fake("system_proxy", "setInitialUpstream", [null, false]);
      await acceptConsentAndEnable(app);
      await app.waitUntil(() => app.texts().some(t => t.endsWith(" · filtering live")));
      if (trigger === "foreground") await app.setLifecycle("background");
      if (trigger === "home") await app.press("label:Settings");
      await app.fake("system_proxy", "setInitialUpstream", [
        { host: "127.0.0.1", port: 7892 }, trigger === "network",
      ]);
      if (trigger === "foreground") await app.setLifecycle("active");
      if (trigger === "home") await app.press("label:Protection");
      await app.waitUntil(() => app.texts().includes("Local Proxy Ready"));
      expect(app.texts().some(t => t.endsWith(" · filtering live"))).toBe(false);
      const state = await app.fake("system_proxy", "state") as {
        activePort: number | null, externalUpstream: string, restoreCount: number,
      };
      expect(state.activePort).toBeNull();
      expect(state.externalUpstream).toBe("127.0.0.1:7892");
      expect(state.restoreCount).toBe(0);
    }
  });

  test("macOS updates upstream forwarding and dashboard when an existing VPN changes port or disconnects", async () => {
    for (const backgrounded of [false, true]) {
      const mac = await open(".", { platform: "macos", width: 1040, height: 720 });
      await mac.fake("system_proxy", "setInitialUpstream", [
        { host: "127.0.0.1", port: 7891, kind: "http" },
        false,
      ]);
      await acceptConsentAndEnable(mac);
      await mac.waitUntil(() =>
        mac.texts().some((t) => t.includes("System proxy 127.0.0.1:7891"))
      );
      expect(mac.texts()).toContain("Local Proxy Ready");

      if (backgrounded) {
        await mac.setLifecycle("background");
      }
      await mac.fake("system_proxy", "setInitialUpstream", [
        { host: "127.0.0.1", port: 7892, kind: "http" },
        true,
      ]);
      await mac.waitUntil(async () => {
        const state = (await mac.fake("system_proxy", "state")) as {
          chainedUpstream: string | null;
        };
        return state.chainedUpstream === "127.0.0.1:7892";
      });
      if (backgrounded) {
        await mac.setLifecycle("active");
      }
      await mac.waitUntil(() =>
        mac.texts().some((t) => t.includes("System proxy 127.0.0.1:7892"))
      );

      await mac.fake("system_proxy", "setInitialUpstream", [null, true]);
      await mac.waitUntil(() =>
        mac.texts().some((t) => t.includes("System proxy unchanged"))
      );
      expect(mac.texts().some((t) => t.includes("127.0.0.1:7892"))).toBe(false);
    }
  });

  test("Desktop (macOS, Windows, Linux) & Web: consent-gated system proxy takeover, proxy chaining, and cross-platform surface adaptation", async () => {
    // 1. macOS desktop: DOES NOT auto-enable system proxy before privacy consent!
    const mac = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "zh-CN",
    });

    const beforeConsentProxy = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      chainedUpstream: string | null;
      restoreCount: number;
    };
    expect(beforeConsentProxy.activePort).toBeNull();
    expect(mac.texts()).toContain("隐私防护已暂停");
    // The sidebar footer status card is gone: no shield summary or hotkey caption beside the nav.
    expect(mac.layout("label:Open Protection Status")).toBeNull();
    expect(mac.texts().some((t) => t.includes("快捷键: ⌘⇧A"))).toBe(false);

    // Accept consent & enable -> desktop system proxy starts automatically
    await acceptConsentAndEnable(mac);
    await mac.waitUntil(() =>
      mac.texts().some((t) => t.includes("已自动接管系统代理"))
    );

    const activeProxy = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      chainedUpstream: string | null;
      restoreCount: number;
    };
    expect(activeProxy.activePort).not.toBeNull();

    // Add a user rule so the live local HTTPS CONNECT proxy blocks tracker-test.example.invalid
    await mac.press("label:Filters");
    await mac.press("自定义规则");
    await mac.type("label:Custom Rule Input", "||tracker-test.example.invalid^");
    await mac.press("label:Add Custom Rule");
    await mac.press("label:Protection");

    // Real HTTPS CONNECT request for user-blocked domain returns 403 Forbidden and streams into Activity
    const responseText = (await mac.fake("system_proxy", "probeConnect", [
      "tracker-test.example.invalid:443",
    ])) as string;
    expect(responseText).toContain("403 Forbidden");
    await mac.waitUntil(() => mac.texts().includes("tracker-test.example.invalid"));
    expect(mac.texts()).toContain("已拦截");

    // Pause restores OS system proxy cleanly
    await mac.press("id:hero-shield-toggle");
    await mac.waitUntil(() =>
      mac.texts().some((t) => t.includes("代理过滤已暂停"))
    );
    const afterPause = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      restoreCount: number;
    };
    expect(afterPause.activePort).toBeNull();
    expect(afterPause.restoreCount).toBeGreaterThanOrEqual(1);

    // A VPN that already owns the system proxy keeps it. Browsers can opt into AdShield.
    await mac.fake("system_proxy", "setInitialUpstream", [
      { host: "127.0.0.1", port: 7890, kind: "http" },
    ]);
    await mac.press("id:hero-shield-toggle");
    await mac.waitUntil(() =>
      mac.texts().some((t) => t.includes("系统代理 127.0.0.1:7890"))
    );
    const chained = (await mac.fake("system_proxy", "state")) as {
      activePort: number | null;
      chainedUpstream: string | null;
    };
    expect(chained.activePort).toBeNull();
    expect(chained.chainedUpstream).toBe("127.0.0.1:7890");
    // The route summary stays on one caption line and the browser address lives in a copy chip,
    // so the overview card never grows the stretched bento row it shares with the queries card.
    const routeLine = mac.layout("text:系统代理 127.0.0.1:7890");
    expect(routeLine).not.toBeNull();
    expect(routeLine!.height).toBeLessThanOrEqual(20);
    await mac.press("label:Copy Browser Proxy Address");
    expect(mac.clipboard()).toMatch(/^127\.0\.0\.1:\d+$/);

    // Settings shows Desktop card, Updates card, Privacy & Legal card, Accent & Theme persistence, and `dig` command
    await mac.press("label:Settings");
    expect(mac.layout("label:Check for Updates")).not.toBeNull();
    expect(mac.layout("label:Open GitHub Releases")).not.toBeNull();
    // Settings stacks one section per row: the device section sits below the appearance card, and
    // both headings share the page's left edge instead of splitting into side-by-side columns.
    const appearanceSection = mac.layout("text:外观与语言");
    const deviceSection = mac.layout("text:本机设置");
    expect(appearanceSection).not.toBeNull();
    expect(deviceSection).not.toBeNull();
    expect(Math.abs(deviceSection!.x - appearanceSection!.x)).toBeLessThanOrEqual(1);
    expect(deviceSection!.y).toBeGreaterThan(appearanceSection!.y + 100);
    // The updater card is the page's last block, below the privacy section.
    const privacySection = mac.layout("text:隐私与法律信息");
    const updatesCard = mac.layout("text:软件版本更新");
    expect(privacySection).not.toBeNull();
    expect(updatesCard).not.toBeNull();
    expect(updatesCard!.y).toBeGreaterThan(privacySection!.y);
    // The desktop card only offers Launch at Login; the global shortcut row is gone.
    expect(mac.shows("text:全局快捷键")).toBe(false);
    await mac.press("label:Accent Emerald");
    await mac.press("label:Theme Dark");
    await mac.press("label:Toggle Advanced Settings");
    expect(mac.texts().some((t) =>
      t.includes("关闭某个应用的开关会放行它的普通连接") &&
      t.includes("53 端口的查询使用独立的排除名单") &&
      t.includes("本地代理模式会过滤所有使用系统代理的应用")
    )).toBe(true);
    await mac.press("label:Copy System DNS Command");
    expect(mac.clipboard() ?? "").toContain("dig @127.0.0.1");
    expect(mac.clipboard() ?? "").toContain("tracker-test.example.invalid");

    // 2. Windows, Linux, and Web (WASM) surfaces
    const winApp = await open(".", { platform: "windows", width: 1040, height: 720 });
    expect(winApp.layout("label:Open Protection Status")).toBeNull();
    await winApp.press("label:Settings");
    expect(winApp.texts()).toContain("Desktop & system tray");
    expect(winApp.layout("label:Check for Updates")).not.toBeNull();
    await winApp.press("label:Toggle Advanced Settings");
    await winApp.press("label:Copy System DNS Command");
    expect(winApp.clipboard() ?? "").toContain("Resolve-DnsName");

    const linuxApp = await open(".", { platform: "linux", width: 1040, height: 720 });
    expect(linuxApp.layout("label:Open Protection Status")).toBeNull();
    await linuxApp.press("label:Settings");
    expect(linuxApp.layout("label:Check for Updates")).not.toBeNull();
    await linuxApp.press("label:Toggle Advanced Settings");
    await linuxApp.press("label:Copy System DNS Command");
    expect(linuxApp.clipboard() ?? "").toContain("resolvectl");

    const webApp = await open(".", { platform: "web", width: 1040, height: 720 });
    expect(webApp.texts()).toContain("Protection Paused");
    await webApp.press("label:Settings");
    expect(webApp.layout("label:Check for Updates")).toBeNull();
    await webApp.press("label:Protection");
    await acceptConsentAndEnable(webApp);
    await addCustomRule(webApp, "||tracker-test.example.invalid^");
    await webApp.press("label:Toggle Rule Diagnostics");
    await webApp.press("label:Quick test tracker-test.example.invalid");
    expect(webApp.texts()).toContain("BLOCKED");
  });

  test("Multi-language UI: auto-detects OS locale across all 5 languages, switches live in Settings, and persists override", async () => {
    const zhApp = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "zh-CN",
    });
    expect(zhApp.texts()).toContain("隐私防护已暂停");
    expect(zhApp.texts()).toContain("规则检测器");

    await acceptConsentAndEnable(zhApp);
    expect(zhApp.texts()).toContain("隐私防护已开启");

    await zhApp.press("label:Settings");
    expect(zhApp.texts()).toContain("界面语言");
    await zhApp.press("label:Language Ja");
    expect(zhApp.texts()).toContain("表示言語");
    expect(zhApp.texts()).toContain("プライバシーとオープンソースライセンス");

    await zhApp.press("label:Protection");
    expect(zhApp.texts()).toContain("プライバシー保護が有効");

    await zhApp.press("label:Settings");
    await zhApp.press("label:Language Ko");
    expect(zhApp.texts()).toContain("언어 설정");
    const saved = zhApp.storage();
    expect(saved.adshield_state_v1).toContain("Ko");

    const restarted = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers(true) },
      locale: "zh-CN",
      storage: saved,
    });
    await restarted.waitUntil(() => restarted.texts().includes("개인정보 보호 활성화"));

    const twApp = await open(".", {
      platform: "ios",
      host: { handlers: iosVpnHandlers() },
      locale: "zh-TW",
    });
    expect(twApp.texts()).toContain("隱私防護已暫停");
  });

  test("Feedback, Toast auto-dismiss, safe-area layout, Motion & Reduced Motion, and Responsive viewports", async () => {
    // 1. Desktop motion, Undo morph, Clear Log AlertDialog, and host reconnect
    const desktop = await open(".", {
      platform: "macos",
      width: 1120,
      height: 760,
      reducedMotion: false,
      clock: {},
      host: {
        handlers: {
          ...iosVpnHandlers(),
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.clearData": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });
    await acceptConsentAndEnable(desktop);

    const beforeBounds = desktop.layout("id:hero-shield-toggle");
    expect(beforeBounds).not.toBeNull();
    await desktop.hover("id:hero-shield-toggle");
    expect(desktop.layout("id:hero-shield-toggle")).toEqual(beforeBounds);

    // Rapid shield toggle interruption settles cleanly
    await desktop.press("id:hero-shield-toggle");
    expect(desktop.texts()).toContain("Protection Paused");
    await desktop.clock!.runFor(80);
    await desktop.press("id:hero-shield-toggle");
    await desktop.clock!.runFor(300);
    expect(desktop.texts()).toContain("Protection Active");
    expect(desktop.layout("id:hero-shield-toggle")).toEqual(beforeBounds);

    // Add a user rule so Action toast Undo reverts one-tap allowlist and morphs to Restored
    await addCustomRule(desktop, "||tracker-test.example.invalid^");
    await desktop.press("label:Toggle Rule Diagnostics");
    await desktop.press("label:Quick test tracker-test.example.invalid");
    expect(desktop.texts()).toContain("BLOCKED");
    await desktop.press("label:Activity");
    await desktop.press("label:Allow tracker-test.example.invalid");
    expect(desktop.texts()).toContain("Allowed tracker-test.example.invalid");
    await desktop.press("Undo");
    expect(desktop.texts()).toContain("Rule change undone");

    // Clear Log requires AlertDialog confirmation
    let dialogAction: "Cancel" | "Clear Log & Stats" = "Cancel";
    desktop.onDialog(() => dialogAction);
    await desktop.press("label:Clear Query Log");
    expect(desktop.texts()).toContain("tracker-test.example.invalid");
    dialogAction = "Clear Log & Stats";
    await desktop.press("label:Clear Query Log");
    await desktop.waitUntil(() =>
      desktop.texts().some((t) => t.includes("Cleared query log and counters"))
    );
    expect(desktop.texts()).not.toContain("tracker-test.example.invalid");

    // Host disconnect triggers Reconnect toast
    await desktop.host.send("vpn.status", { active: false });
    await desktop.waitUntil(() => desktop.texts().includes("Protection disconnected"));
    await desktop.press("Reconnect");
    await desktop.waitUntil(() => !desktop.texts().includes("Protection disconnected"));
    await desktop.press("label:Protection");
    expect(desktop.texts()).toContain("Protection Active");

    // 2. Android safe-area toast placement & auto-dismiss after tab switch
    const android = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "zh-CN",
      safeArea: { top: 48, bottom: 24 },
      clock: {},
    });
    await android.press("label:Activity");
    android.onDialog(
      (d) => d.buttons.find((b) => b.includes("清空")) ?? d.buttons[d.buttons.length - 1]
    );
    await android.press("label:Clear Query Log");
    await android.waitUntil(() =>
      android.texts().some((t) => t.includes("已清空查询日志与统计计数"))
    );
    await android.press("label:Protection");
    const toastBounds = android.layout("id:active-toast");
    expect(toastBounds).not.toBeNull();
    expect(toastBounds!.y).toBeGreaterThanOrEqual(48);
    await android.clock!.runFor(4500);
    expect(android.layout("id:active-toast")).toBeNull();

    // 3. Reduced Motion on compact iPhone + 320px narrow overflow safety
    const narrow = await open(".", {
      platform: "ios",
      width: 320,
      height: 568,
      locale: "ja-JP",
      reducedMotion: true,
      safeArea: { top: 20, bottom: 0 },
      clock: {},
    });
    await acceptConsentAndEnable(narrow);
    await narrow.press("label:Toggle Rule Diagnostics");
    const longDomain =
      "very-long-tracking-subdomain.analytics-telemetry-beacon-metrics.example.com";
    await narrow.type("label:Test Domain Input", longDomain);
    await narrow.press("label:Check Domain");
    await narrow.press("label:Activity");
    const blockBtn = narrow.layout(`label:Block ${longDomain}`);
    expect(blockBtn).not.toBeNull();
    expect(blockBtn!.x + blockBtn!.width).toBeLessThanOrEqual(320);

    // 4. Intermediate 760pt iPad & wide 1440pt Web Bento layout
    const tablet = await open(".", { platform: "ios", width: 760, height: 1024 });
    const tHero = tablet.layout("id:hero-shield-toggle");
    const tWave = tablet.layout("Shield activity");
    expect(tHero).not.toBeNull();
    expect(tWave).not.toBeNull();
    expect(tWave!.y).toBeGreaterThan(tHero!.y + tHero!.height - 10);

    const wide = await open(".", { platform: "web", width: 1440, height: 900 });
    const wHero = wide.layout("id:hero-shield-toggle");
    const wWave = wide.layout("Shield activity");
    expect(wHero).not.toBeNull();
    expect(wWave).not.toBeNull();
    expect(wWave!.x).toBeGreaterThan(wHero!.x + wHero!.width - 10);

    await wide.press("label:Dismiss Quick Setup");
    const heroCard = wide.layout("id:hero-status-card");
    const overviewCard = wide.layout("id:protection-overview-card");
    const queriesCard = wide.layout("id:recent-queries-preview-card");
    expect(heroCard).not.toBeNull();
    expect(overviewCard).not.toBeNull();
    expect(queriesCard).not.toBeNull();
    expect(Math.abs(overviewCard!.x - heroCard!.x)).toBeLessThanOrEqual(1);
    expect(overviewCard!.y).toBeGreaterThan(heroCard!.y + heroCard!.height);
    expect(queriesCard!.x).toBeGreaterThan(overviewCard!.x + overviewCard!.width - 10);
    expect(queriesCard!.width).toBeGreaterThan(overviewCard!.width);
    expect(queriesCard!.height).toBeLessThan(overviewCard!.height);
  });

  test("Mobile background guide, privacy-safe lock-screen status notification (off by default), and Android OEM battery confirmation", async () => {
    // 1. Android: show_status_notification defaults to FALSE; OEM battery confirmation persists
    const android = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "zh-CN",
      host: {
        handlers: {
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "vpn.updateStatus": () => ({ ok: true }),
        },
      },
    });
    expect(android.layout("id:mobile-background-guide-card")).not.toBeNull();
    expect(android.layout("id:android-battery-oem-confirm-row")).toBeNull();

    expect(android.texts()).toContain("设置省电策略");
    await android.press("label:Open App Battery Settings");
    await android.waitUntil(
      () => android.layout("id:android-battery-oem-confirm-row") !== null
    );
    await android.setLifecycle("background");
    await android.setLifecycle("active");
    expect(android.texts()).not.toContain("已确认");

    await android.press("label:Dismiss Background Guide");
    expect(android.layout("id:mobile-background-guide-card")).toBeNull();
    await android.press("label:Settings");
    expect(android.layout("id:mobile-background-settings-card")).not.toBeNull();
    await android.press("label:Open App Battery Settings");
    await android.press("label:Confirm Battery Unrestricted");
    await android.waitUntil(
      () => android.layout("id:android-battery-oem-confirm-row") === null
    );
    expect(android.texts()).toContain("已确认");
    await android.press("label:Reopen Background Guide");
    expect(android.layout("id:mobile-background-guide-card")).not.toBeNull();
    expect(android.texts()).toContain("已确认");

    // 2. iOS: opt into status notification, enable protection, and verify lock-screen payload hides provider & counts
    const ios = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      locale: "en-US",
      host: {
        handlers: {
          ...iosVpnHandlers(),
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "vpn.updateStatus": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });
    await acceptConsentAndEnable(ios);
    await ios.press("label:Settings");
    expect(ios.layout("label:Open App Battery Settings")).toBeNull();
    await ios.press("label:Toggle Lock-Screen Status Display");
    await ios.setLifecycle("background");
    await ios.waitUntil(() =>
      ios.host.posts().some((p) => p.name === "vpn.updateStatus")
    );
    const statusPost = ios.host
      .posts()
      .reverse()
      .find((p) => p.name === "vpn.updateStatus");
    const statusData = statusPost?.data as {
      active?: boolean;
      showStatusNotification?: boolean;
      title?: string;
      body?: string;
    };
    expect(statusData.active).toBe(true);
    expect(statusData.showStatusNotification).toBe(true);
    expect(statusData.title ?? "").toContain("AdShield");
    expect(statusData.title ?? "").not.toContain("Cloudflare");
    expect(statusData.body ?? "").not.toContain("Cloudflare");
    expect(statusData.body ?? "").not.toMatch(/\d+ blocked/i);
  });

  test("Quick setup More Tests (更多检测) and empty Activity orient button expand and scroll Rule Inspector into view", async () => {
    const assertInViewport = (
      box: ReturnType<OpenedApp["layout"]>,
      viewportHeight: number
    ) => {
      expect(box).not.toBeNull();
      expect(box!.hidden).toBe(false);
      expect(box!.clipped).toBe(false);
      expect(box!.y).toBeGreaterThanOrEqual(0);
      expect(box!.y + box!.height).toBeLessThanOrEqual(viewportHeight);
    };

    // 1. macOS Desktop (1040x720, zh-CN): clicking "更多检测" opens & scrolls Rule Inspector into view
    const mac = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "zh-CN",
    });
    await acceptConsentAndEnable(mac);
    await addCustomRule(mac, "||doubleclick.net^");
    await mac.press("label:Test Sample Tracker Domain");
    expect(mac.layout("label:Open Rule Inspector")).not.toBeNull();
    expect(mac.layout("label:Test Domain Input")).toBeNull();

    await mac.press("label:Open Rule Inspector");
    assertInViewport(mac.layout("label:Toggle Rule Diagnostics"), 720);
    assertInViewport(mac.layout("label:Test Domain Input"), 720);

    // Clicking "更多检测" again after scrolling back up re-reveals the open inspector
    await mac.press("label:Open Rule Inspector");
    assertInViewport(mac.layout("label:Test Domain Input"), 720);

    // 2. iOS Mobile (390x844, zh-CN): tapping "更多检测" scrolls far-below Rule Inspector into view
    const ios = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      safeArea: { top: 47, bottom: 34 },
      locale: "zh-CN",
      host: { handlers: iosVpnHandlers() },
    });
    await acceptConsentAndEnable(ios);
    await addCustomRule(ios, "||doubleclick.net^");
    await ios.press("label:Test Sample Tracker Domain");
    expect(ios.layout("label:Open Rule Inspector")).not.toBeNull();
    expect(ios.layout("label:Test Domain Input")).toBeNull();

    await ios.press("label:Open Rule Inspector");
    assertInViewport(ios.layout("label:Toggle Rule Diagnostics"), 844);
    assertInViewport(ios.layout("label:Test Domain Input"), 844);

    // 3. Cross-tab navigation from empty Activity CTA ("Orient From Empty Activity")
    const crossTab = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "en-US",
    });
    await acceptConsentAndEnable(crossTab);
    await crossTab.press("label:Activity");
    await crossTab.press("label:Orient From Empty Activity");
    assertInViewport(crossTab.layout("label:Toggle Rule Diagnostics"), 720);
    assertInViewport(crossTab.layout("label:Test Domain Input"), 720);
  });
});
