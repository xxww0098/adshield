// End-to-end headless NSH mobile UI tests for AdShield covering iPhone (iOS)
// and Android viewports, live Rust filter engine, CNAME/custom rule overrides,
// async remote filter list syncing, exporters, clipboard, storage persistence,
// and live local UDP DNS proxy lifecycle.
import { describe, expect, open, test } from "nsh/test";

describe("AdShield Mobile App (iOS & Android)", () => {
  test("iPhone: boots protected, blocks ads, respects pause/resume, and logs activity", async () => {
    const app = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      safeArea: { top: 47, bottom: 34 },
    });

    const initial = app.texts();
    expect(initial).toContain("AdShield");
    expect(initial).not.toContain("iOS");
    expect(initial).toContain("Protection Active");
    expect(initial).toContain("Auto protection");
    expect(initial).toContain("Web & App Ads");
    // Developer diagnostics stay collapsed by default so Home is simple out of the box
    expect(initial).not.toContain("Rule inspector");
    expect(initial).not.toContain("NEPacketTunnelProvider + Safari Blocker");

    // Expand diagnostics drawer to test live domain blocking
    await app.press("label:Toggle Rule Diagnostics");

    // Quick-test a Google ad domain -> blocked by bundled AdGuard DNS rules
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("BLOCKED");
    expect(app.texts()).toContain("ads.google.com");

    // Quick-test a Chinese mobile ad SDK domain -> blocked by bundled Anti-AD CN rules
    await app.press("label:Quick test pangle-global.com");
    expect(app.texts()).toContain("pangle-global.com");
    expect(app.texts()).toContain("BLOCKED");

    // Quick-test a clean domain -> allowed
    await app.press("label:Quick test example.com");
    expect(app.texts()).toContain("example.com");
    expect(app.texts()).toContain("ALLOWED");

    // Pause protection -> previously blocked ad domain is now allowed
    await app.press("label:Toggle Protection");
    expect(app.texts()).toContain("Protection Paused");

    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("ALLOWED");

    // Resume protection -> blocked again
    await app.press("label:Toggle Protection");
    expect(app.texts()).toContain("Protection Active");
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("BLOCKED");
  });

  test("Activity log filtering and one-tap Allowlist overrides filter engine immediately", async () => {
    const app = await open(".", { platform: "ios" });

    // Trigger one blocked and one allowed lookup via Rule Diagnostics drawer
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "ad.doubleclick.net");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Quick test example.com");
    expect(app.texts()).toContain("ALLOWED");

    // Navigate to Activity tab
    await app.press("label:Activity");
    expect(app.texts()).toContain("Activity Log");
    expect(app.texts()).toContain("ad.doubleclick.net");
    expect(app.texts()).toContain("example.com");

    // Filter to Blocked only -> hides example.com
    await app.press("label:Filter log Blocked");
    expect(app.texts()).toContain("ad.doubleclick.net");
    expect(app.texts()).not.toContain("example.com");

    // One-tap Allow adds @@||ad.doubleclick.net^ to user rules
    await app.press("label:Allow ad.doubleclick.net");
    expect(app.texts().join("\n")).toContain("Allowlisted ad.doubleclick.net");

    // Verify back on Protection that ad.doubleclick.net is now ALLOWED
    await app.press("label:Protection");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("ALLOWED");
  });

  test("Filters: toggles subscriptions, syncs remote lists via fetch, adds custom rules, and exports Safari/iOS/Shadowrocket", async () => {
    const app = await open(".", {
      platform: "ios",
      network: {
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt": {
          status: 200,
          body: "! Remote update\n||fresh-remote-ad.test^\n||doubleclick.net^\n",
        },
        "https://*": {
          status: 503,
          body: "",
        },
      },
    });

    // Before enabling Malware Shield, coinhive.com is not blocked
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "coinhive.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("ALLOWED");

    // Switch to Filters tab and enable HaGeZi Threat Intelligence
    await app.press("label:Filters");
    await app.press("label:Toggle HaGeZi Threat Intelligence");

    // Trigger async remote subscription refresh (uses mocked fetch above)
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Synced 1 list(s)"))
    );

    // Add a custom block rule & test invalid regex rejection
    await app.press("Custom Rules");
    await app.type("label:Custom Rule Input", "/([broken/");
    await app.press("label:Add Custom Rule");
    expect(app.texts().join("\n")).toContain("Rule rejected");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "custom-tracker.invalid");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("||custom-tracker.invalid^");

    // Export Safari JSON, iOS .mobileconfig, and Shadowrocket rules and copy to clipboard
    await app.press("Export");
    await app.press("label:Copy Exported Rules");
    const safariClip = app.clipboard() ?? "";
    expect(safariClip).toContain("url-filter");
    expect(safariClip).not.toContain("([:/]|$)");
    expect(safariClip).not.toContain("graph\\.instagram\\.com");

    await app.press("label:iOS Profile");
    await app.press("label:Copy Exported Rules");
    const profileClip = app.clipboard() ?? "";
    expect(profileClip).toContain("com.apple.dnsSettings.managed");
    expect(profileClip).toContain("2606:4700:4700::1111");

    await app.press("label:Shadowrocket");
    await app.press("label:Copy Exported Rules");
    const srClip = app.clipboard() ?? "";
    expect(srClip).toContain("DOMAIN-SUFFIX,fresh-remote-ad.test,REJECT");
    expect(srClip).toContain("DOMAIN-SUFFIX,custom-tracker.invalid,REJECT");
    expect(srClip).toContain("DOMAIN-SUFFIX,lf3-static.snssdk.com,DIRECT");
    expect(srClip).not.toContain("graph.instagram.com");

    // Verify Malware Shield + remote synced list + custom rule all block on Protection tab
    await app.press("label:Protection");
    await app.press("label:Check Domain"); // still holds coinhive.com
    expect(app.texts()).toContain("BLOCKED");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "sub.fresh-remote-ad.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "api.custom-tracker.invalid");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");
  });

  test("Android: displays VpnService mode, manages split-tunnel bypass, runs live UDP proxy, and persists settings", async () => {
    const app = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
    });

    expect(app.texts()).not.toContain("Android");
    expect(app.texts()).toContain("Auto protection");

    // Open Settings: shows Android excluded apps immediately, hides unrelated iOS card & folds Advanced
    await app.press("label:Settings");
    expect(app.texts()).not.toContain("Android");
    expect(app.texts()).not.toContain("iOS extension & profiles");
    expect(app.texts()).not.toContain("Encrypted upstream DNS");

    // Add an Android banking app to excluded apps
    await app.type("label:Bypass App Package Input", "com.example.bank");
    await app.press("label:Add Bypassed App");
    expect(app.texts()).toContain("com.example.bank");

    // Expand Advanced Settings for upstream DNS, block mode, and local UDP proxy
    await app.press("label:Toggle Advanced Settings");
    await app.press("label:Select upstream AdGuard DNS DoH");
    await app.press("label:NXDOMAIN");

    // Start & stop the real live local UDP DNS proxy
    await app.press("label:Toggle Local DNS Proxy");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Listening live on 127.0.0.1:"))
    );
    await app.press("label:Toggle Local DNS Proxy");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Stopped"))
    );

    // Snapshot storage and restart app to verify full persistence
    const saved = app.storage();
    expect(saved.adshield_state_v1).toContain("adguard-doh");
    expect(saved.adshield_state_v1).toContain("NxDomain");
    expect(saved.adshield_state_v1).toContain("com.example.bank");

    const restarted = await open(".", {
      platform: "android",
      storage: saved,
    });
    await restarted.press("label:Settings");
    expect(restarted.texts()).toContain("com.example.bank");
  });

  test("Native host bridge: syncs initial state, forwards VPN toggles/rejections, Safari sync, Android bypass & reset, and receives host status events", async () => {
    let toggleMode: "allow" | "reject-json" | "reject-throw" | "mismatch-enabled" = "allow";
    const iosApp = await open(".", {
      platform: "ios",
      host: {
        handlers: {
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
            return { ok: true, received: data };
          },
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });

    // 1. Initial sync on boot posts safari.syncRules, vpn.syncConfig, and vpn.setBypassApps
    await iosApp.waitUntil(() => iosApp.host.posts().length >= 3);
    expect(iosApp.host.posts().some((p) => p.name === "safari.syncRules")).toBe(true);
    expect(iosApp.host.posts().some((p) => p.name === "vpn.syncConfig")).toBe(true);
    expect(iosApp.host.posts().some((p) => p.name === "vpn.setBypassApps")).toBe(true);

    const postsBeforeToggle = iosApp.host.posts().length;
    // 2. Toggling protection syncs `vpn.syncConfig` BEFORE calling `vpn.setEnabled`
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() => iosApp.host.calls().length >= 1);
    expect(iosApp.host.calls()[0]).toEqual({
      name: "vpn.setEnabled",
      data: { enabled: false },
    });
    const postAfterToggle = iosApp.host
      .posts()
      .slice(postsBeforeToggle)
      .find((p) => p.name === "vpn.syncConfig");
    expect(postAfterToggle).not.toBeUndefined();
    expect(
      (postAfterToggle?.data as { config?: { protection_enabled?: boolean } })?.config
        ?.protection_enabled
    ).toBe(false);

    // 3a. Explicit `{ ok: false }` host rejection reverts UI & resolver state cleanly
    toggleMode = "reject-json";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("VPN permission denied by user"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    // 3b. Thrown/rejected Promise from native host ALSO reverts cleanly
    toggleMode = "reject-throw";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("NEVPNErrorDomain permission cancelled"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    // 3c. Mismatched `enabled` state returned by native host ALSO reverts cleanly
    toggleMode = "mismatch-enabled";
    await iosApp.press("label:Toggle Protection");
    await iosApp.waitUntil(() =>
      iosApp.texts().some((t) => t.includes("System VPN disabled by MDM profile"))
    );
    expect(iosApp.texts()).toContain("Protection Paused");

    // 4. Toggling a subscription on iOS posts compiled Safari Content Blocker JSON AND `vpn.syncConfig`
    const postsBeforeSub = iosApp.host.posts().length;
    await iosApp.press("label:Filters");
    await iosApp.press("label:Toggle HaGeZi Threat Intelligence");
    await iosApp.waitUntil(() => iosApp.host.posts().length >= postsBeforeSub + 2);
    const subPosts = iosApp.host.posts().slice(postsBeforeSub);
    const safariPost = subPosts.find((p) => p.name === "safari.syncRules");
    expect(safariPost).not.toBeUndefined();
    expect(String((safariPost?.data as { rulesJson?: string }).rulesJson ?? "")).toContain(
      "url-filter"
    );
    const vpnSyncPost = subPosts.find((p) => p.name === "vpn.syncConfig");
    expect(vpnSyncPost).not.toBeUndefined();
    expect(
      (vpnSyncPost?.data as { activeListIds?: string[] }).activeListIds
    ).toContain("malware-shield");

    // 5. Host-pushed `vpn.status` event updates BOTH UI and live DnsResolver config!
    await iosApp.press("label:Protection");
    await iosApp.host.send("vpn.status", { active: true });
    expect(iosApp.texts()).toContain("Protection Active");
    await iosApp.press("label:Toggle Rule Diagnostics");
    await iosApp.press("label:Quick test ads.google.com");
    expect(iosApp.texts()).toContain("BLOCKED");

    // 6. Android host bridge syncs initial bypass apps, updates on add, AND re-syncs on Reset Defaults
    const androidApp = await open(".", {
      platform: "android",
      host: {
        handlers: {
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
        },
      },
    });
    await androidApp.waitUntil(() =>
      androidApp.host.posts().some((p) => p.name === "vpn.setBypassApps")
    );
    const initialBypass = androidApp.host
      .posts()
      .find((p) => p.name === "vpn.setBypassApps");
    expect(
      (initialBypass?.data as { packages?: string[] }).packages
    ).toContain("com.android.vending");

    const postsBeforeAdd = androidApp.host.posts().length;
    await androidApp.press("label:Settings");
    await androidApp.type("label:Bypass App Package Input", "com.mybank.mobile");
    await androidApp.press("label:Add Bypassed App");
    await androidApp.waitUntil(() => androidApp.host.posts().length > postsBeforeAdd);
    const addedBypass = androidApp.host
      .posts()
      .slice(postsBeforeAdd)
      .find((p) => p.name === "vpn.setBypassApps");
    expect(
      (addedBypass?.data as { packages?: string[] }).packages
    ).toContain("com.mybank.mobile");

    // Reset Defaults prompts for confirmation via AlertDialog before pushing default `vpn.setBypassApps`
    androidApp.onDialog((d) => (d.buttons.includes("Reset") ? "Reset" : null));
    const postsBeforeReset = androidApp.host.posts().length;
    await androidApp.press("label:Reset All Settings");
    await androidApp.waitUntil(() =>
      androidApp.host
        .posts()
        .slice(postsBeforeReset)
        .some((p) => p.name === "vpn.setBypassApps")
    );
    const resetBypass = androidApp.host
      .posts()
      .slice(postsBeforeReset)
      .find((p) => p.name === "vpn.setBypassApps");
    const resetPkgs = (resetBypass?.data as { packages?: string[] }).packages ?? [];
    expect(resetPkgs).toContain("com.android.vending");
    expect(resetPkgs).not.toContain("com.mybank.mobile");
  });

  test("Robustness: rejects captive-portal HTML during refresh, labels COSMETIC and Shadowrocket ALLOW rules, and renders cleanly on 320px narrow screen", async () => {
    const app = await open(".", {
      platform: "ios",
      width: 320,
      height: 568,
      network: {
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt": {
          status: 200,
          headers: { "content-type": "text/plain" },
          body: '<!-- Hotel Wi-Fi --><meta http-equiv="refresh" content="0;url=http://portal.hotel.test/login"><div>Sign in</div>',
        },
        "https://*": {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: "<!DOCTYPE html><html><body>Captive Portal Sign In\nwifi.hotel.example\n</body></html>",
        },
      },
    });

    // Refreshing against captive-portal HTTP 200 HTML must reject all HTML responses & retain bundled rules!
    await app.press("label:Filters");
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("using bundled open-source lists"))
    );

    // Custom Rules badges: COSMETIC for CSS rules, ALLOW for Shadowrocket `,ALLOW`
    await app.press("Custom Rules");
    await app.type("label:Custom Rule Input", "##.sponsored-slot");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("COSMETIC");
    expect(app.texts()).toContain("##.sponsored-slot");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "DOMAIN-SUFFIX,ok.example.test,ALLOW");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("ALLOW");
    expect(app.texts()).toContain("DOMAIN-SUFFIX,ok.example.test,ALLOW");

    // Verify bundled AdGuard DNS rules survived captive-portal refresh intact
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("BLOCKED");

    // Navigate Settings on 320px narrow viewport: iOS shows iOS Quick Setup (no Android clutter); Advanced reveals cache stats
    await app.press("label:Settings");
    expect(app.texts()).toContain("Safari JSON");
    expect(app.texts()).not.toContain("iOS 15+");
    expect(app.texts()).not.toContain("com.android.vending");
    await app.press("label:Toggle Advanced Settings");
    expect(app.texts().some((t) => t.startsWith("Cache:"))).toBe(true);
  });

  test("Edge cases: rejects invalid domain names cleanly and resets defaults", async () => {
    const app = await open(".", { platform: "ios" });

    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "not a valid domain!!");
    await app.press("label:Check Domain");
    expect(app.texts().join("\n")).toContain("Invalid domain name");

    await app.press("label:Settings");
    app.onDialog((d) => (d.buttons.includes("Reset") ? "Reset" : null));
    await app.press("label:Reset All Settings");
    await app.waitUntil(() =>
      app.texts().join("\n").includes("Restored default AdShield settings")
    );
  });

  test("Regression: one-tap Allow overrides $important rules, Chinese custom lists keep unique IDs, and malformed explicit rules are rejected", async () => {
    const app = await open(".", { platform: "ios" });

    // 1. Enable HaGeZi Threat Intelligence (`||coinhive.com^$important`), verify block, then one-tap Allow in Activity
    await app.press("label:Filters");
    await app.press("label:Toggle HaGeZi Threat Intelligence");
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "coinhive.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.press("label:Activity");
    await app.press("label:Allow coinhive.com");
    expect(app.texts().join("\n")).toContain("Allowlisted coinhive.com");
    expect(app.texts()).toContain("Undo");

    await app.press("label:Filters");
    await app.press("Custom Rules");
    expect(app.texts().join("\n")).toContain("@@||coinhive.com^$important");

    await app.press("label:Protection");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("ALLOWED");

    // 2. Two non-ASCII (Chinese) custom subscriptions must NOT collide and must persist Custom badge
    await app.press("label:Filters");
    await app.press("Lists");
    await app.press("label:Toggle Custom List Tools");
    await app.type("label:Subscription Name Input", "中文广告规则");
    await app.type("label:Subscription URL Input", "https://example.com/cn-ads.txt");
    await app.press("label:Add Custom Subscription");
    expect(app.texts()).toContain("中文广告规则");

    await app.type("label:Subscription Name Input", "隐私保护列表");
    await app.type("label:Subscription URL Input", "https://example.com/cn-privacy.txt");
    await app.press("label:Add Custom Subscription");
    expect(app.texts()).toContain("隐私保护列表");

    // 3. Malformed explicit rule rejected, valid OISD wildcard rule accepted & actively blocks
    await app.press("Custom Rules");
    await app.type("label:Custom Rule Input", "||invalid..domain!!");
    await app.press("label:Add Custom Rule");
    expect(app.texts().join("\n")).toContain("Enter a valid domain");

    await app.clear("label:Custom Rule Input");
    await app.type("label:Custom Rule Input", "*.custom-wild.test");
    await app.press("label:Add Custom Rule");
    expect(app.texts()).toContain("*.custom-wild.test");

    await app.press("label:Protection");
    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "sub.custom-wild.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    // 4. Restart preserves both Chinese lists with Custom category badge
    const saved = app.storage();
    const restarted = await open(".", { platform: "ios", storage: saved });
    await restarted.press("label:Filters");
    expect(restarted.texts()).toContain("中文广告规则");
    expect(restarted.texts()).toContain("隐私保护列表");
    expect(restarted.texts()).toContain("Custom");
  });

  test("Desktop (macOS): renders FlClash left sidebar, 2-col Bento grid, Desktop integration, and persists Accent & Theme", async () => {
    const app = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
    });

    const initial = app.texts();
    expect(initial).toContain("AdShield");
    expect(initial).not.toContain("macOS");
    expect(initial).toContain("Dashboard");
    expect(initial).toContain("Shield Running");
    expect(initial).toContain("Hotkey: ⌘⇧A");
    expect(initial).toContain("Recent DNS queries");
    expect(initial).toContain("Auto protection");

    // Testing a domain via the diagnostics drawer updates the wide Desktop Recent DNS queries feed live
    await app.press("label:Toggle Rule Diagnostics");
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("ads.google.com");
    expect(app.texts()).toContain("BLOCKED");

    // Filters keeps custom import tucked inside its disclosure drawer, and Export offers Save File + Share
    await app.press("label:Filters");
    await app.press("label:Toggle Custom List Tools");
    expect(app.texts()).toContain("Import File");
    await app.press("Export");
    expect(app.texts()).toContain("Save File");
    expect(app.texts()).toContain("Share");

    // Settings shows Desktop card + Accent picker cleanly (no iOS/Android cards); Advanced reveals DNS mode & CLI command
    await app.press("label:Settings");
    expect(app.texts()).toContain("Desktop & system tray");
    expect(app.texts()).not.toContain("macOS");
    expect(app.texts()).not.toContain("iOS extension & profiles");
    expect(app.texts()).not.toContain("Excluded apps");

    await app.press("label:Accent Emerald");
    await app.press("label:Theme Dark");

    await app.press("label:Toggle Advanced Settings");
    await app.press("label:NXDOMAIN");
    await app.press("label:Copy System DNS Command");
    expect(app.clipboard() ?? "").toContain("dig @127.0.0.1");

    const saved = app.storage();
    expect(saved.adshield_state_v1).toContain("Emerald");
    expect(saved.adshield_state_v1).toContain("Dark");
    expect(saved.adshield_state_v1).toContain("NxDomain");
  });

  test("Cross-platform Desktop & Web: adapts Windows, Linux, and Web (WASM) surfaces cleanly", async () => {
    // Windows desktop surface
    const winApp = await open(".", {
      platform: "windows",
      width: 1040,
      height: 720,
    });
    expect(winApp.texts()).not.toContain("Windows");
    expect(winApp.texts()).toContain("Hotkey: Ctrl+Shift+A");
    await winApp.press("label:Settings");
    expect(winApp.texts()).toContain("Desktop & system tray");
    expect(winApp.texts()).not.toContain("Windows");
    await winApp.press("label:Toggle Advanced Settings");
    await winApp.press("label:Copy System DNS Command");
    expect(winApp.clipboard() ?? "").toContain("Resolve-DnsName");

    // Linux desktop surface
    const linuxApp = await open(".", {
      platform: "linux",
      width: 1040,
      height: 720,
    });
    expect(linuxApp.texts()).not.toContain("Linux");
    expect(linuxApp.texts()).toContain("Hotkey: Ctrl+Shift+A");
    await linuxApp.press("label:Settings");
    expect(linuxApp.texts()).not.toContain("Linux");
    await linuxApp.press("label:Toggle Advanced Settings");
    await linuxApp.press("label:Copy System DNS Command");
    expect(linuxApp.clipboard() ?? "").toContain("resolvectl");

    // Web (WASM) surface
    const webApp = await open(".", {
      platform: "web",
      width: 1040,
      height: 720,
    });
    expect(webApp.texts()).not.toContain("Web");
    expect(webApp.texts()).toContain("Dashboard");
    await webApp.press("label:Toggle Rule Diagnostics");
    await webApp.press("label:Quick test ads.google.com");
    expect(webApp.texts()).toContain("BLOCKED");
  });

  test("Deep links: adshield:// URLs inspect domains, pause/resume protection, and navigate tabs", async () => {
    const app = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
    });

    await app.openWithUrl("adshield://check?domain=ads.google.com");
    await app.waitUntil(() => app.texts().includes("BLOCKED"));
    expect(app.texts()).toContain("ads.google.com");

    await app.openWithUrl("adshield://pause");
    await app.waitUntil(() => app.texts().includes("Protection Paused"));

    await app.openWithUrl("adshield://resume");
    await app.waitUntil(() => app.texts().includes("Protection Active"));

    await app.openWithUrl("adshield://settings");
    await app.waitUntil(() => app.texts().includes("Appearance & theme"));
  });

  test("Multi-language UI: auto-detects OS locale (zh-CN / ja-JP), switches languages live in Settings, and persists preference", async () => {
    // 1. OS locale = zh-CN automatically renders Simplified Chinese across Dashboard & Tabs
    const zhApp = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "zh-CN",
    });
    expect(zhApp.texts()).toContain("仪表盘");
    expect(zhApp.texts()).toContain("广告拦截已开启");
    expect(zhApp.texts()).toContain("拦截统计");
    expect(zhApp.texts()).toContain("网址检测与拦截实测");
    expect(zhApp.texts()).toContain("防护运行中");

    await zhApp.press("label:Toggle Rule Diagnostics");
    await zhApp.press("label:Quick test ads.google.com");
    expect(zhApp.texts()).toContain("已拦截");

    // 2. Switch to Japanese live in Settings -> updates immediately across all screens
    await zhApp.press("label:Settings");
    expect(zhApp.texts()).toContain("界面语言");
    await zhApp.press("label:Language Ja");
    expect(zhApp.texts()).toContain("表示言語");
    expect(zhApp.texts()).toContain("外観とテーマ");

    await zhApp.press("label:Protection");
    expect(zhApp.texts()).toContain("ダッシュボード");
    expect(zhApp.texts()).toContain("広告ブロック有効");

    // 3. Switch to Korean & persist across restart (overrides OS locale zh-CN!)
    await zhApp.press("label:Settings");
    await zhApp.press("label:Language Ko");
    expect(zhApp.texts()).toContain("언어 설정");
    const saved = zhApp.storage();
    expect(saved.adshield_state_v1).toContain("Ko");

    const restarted = await open(".", {
      platform: "ios",
      locale: "zh-CN",
      storage: saved,
    });
    expect(restarted.texts()).toContain("광고 차단 활성화");

    // 4. Traditional Chinese OS auto-detection (zh-TW)
    const twApp = await open(".", {
      platform: "ios",
      locale: "zh-TW",
    });
    expect(twApp.texts()).toContain("廣告封鎖已開啟");
  });

  test("Built-in Video & Hongguo Short Drama Shield: blocks ads offline, preserves playback, inspects shared-host URLs, and passes 11-platform self-test", async () => {
    // 1. Fresh offline boot on iOS (Chinese locale) with zero network downloads
    const app = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      locale: "zh-CN",
    });

    // Expand diagnostics drawer to run built-in Hongguo & video shield checks
    await app.press("label:Toggle Rule Diagnostics");

    // Built-in Hongguo Short Drama quick chip blocks ad creative CDN immediately
    await app.press("label:Quick test p3-ad-sign.byteimg.com");
    expect(app.texts()).toContain("p3-ad-sign.byteimg.com");
    expect(app.texts()).toContain("已拦截");

    // Built-in Hongguo Short Drama playback & core drama APIs MUST remain allowed!
    await app.type("label:Test Domain Input", "v3-novelapp.fqnovelvod.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("v3-novelapp.fqnovelvod.com");
    expect(app.texts()).toContain("已放行");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "reading.snssdk.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("reading.snssdk.com");
    expect(app.texts()).toContain("已放行");

    // Shared-host HTTP URL inspection blocks splash ad path while preserving drama episode API
    await app.clear("label:Test Domain Input");
    await app.type(
      "label:Test Domain Input",
      "https://reading.snssdk.com/api/ad/v1/splash?aid=1967"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("已拦截");

    await app.clear("label:Test Domain Input");
    await app.type(
      "label:Test Domain Input",
      "https://reading.snssdk.com/reading/bookapi/detail/v/?book_id=73001"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("已放行");

    // Run built-in 11-platform Video Shield Audit directly in the Dashboard
    await app.press("label:Run Video Shield Test");
    const joined = app.texts().join("\n");
    expect(joined).toContain("视频平台真实拦截实测");
    expect(joined).toContain("11/11");
    expect(joined).toContain("红果短视频");
    expect(joined).toContain("哔哩哔哩");
    expect(joined).toContain("YouTube");

    // Verify Video & Short-Drama Ad Shield preset is built-in, localized, and active on Filters tab
    await app.press("label:Filters");
    expect(app.texts()).toContain("视频与短剧去广告");
    expect(app.texts()).toContain("视频");

    // Export Shadowrocket & Safari rules and confirm Hongguo ad blocks + playback DIRECT rules are included
    await app.press("规则导出");
    await app.press("label:Copy Exported Rules");
    const safariJson = app.clipboard() ?? "";
    expect(safariJson).toContain("pangolin-sdk-toutiao");
    expect(safariJson).toContain(".ytp-ad-module");

    await app.press("label:Shadowrocket");
    await app.press("label:Copy Exported Rules");
    const sr = app.clipboard() ?? "";
    expect(sr).toContain("DOMAIN-SUFFIX,reading.snssdk.com,DIRECT");
    expect(sr).toContain("DOMAIN-SUFFIX,fqnovelvod.com,DIRECT");
    expect(sr).toContain("DOMAIN-SUFFIX,p3-ad-sign.byteimg.com,REJECT");
    expect(sr).toContain("DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT");
  });

  test("Video Shield robustness: remote refresh augments built-in core without losing Hongguo/Safari rules, CNAME toggle affects audit truthfully, and 320px URL edge cases work", async () => {
    const app = await open(".", {
      platform: "ios",
      width: 320,
      height: 568,
      network: {
        "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt":
          {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: "! AWAvenue Ads Rule\n||remote-awavenue-drama-ad.test^\n||ads3-normal.zijieapi.com^\n",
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
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });

    // 1. Sync remote AWAvenue feed for `video-ads-shield`
    const postsBeforeSync = app.host.posts().length;
    await app.press("label:Filters");
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Synced 1 list(s)"))
    );

    // Verify native VPN tunnel sync received BOTH built-in Hongguo core AND remote AWAvenue rules!
    const syncPost = app.host
      .posts()
      .slice(postsBeforeSync)
      .reverse()
      .find((p) => p.name === "vpn.syncConfig");
    const videoSubPayload = (
      syncPost?.data as { subscriptions?: Record<string, string> }
    )?.subscriptions?.["video-ads-shield"];
    expect(videoSubPayload ?? "").toContain("p3-ad-sign.byteimg.com");
    expect(videoSubPayload ?? "").toContain("remote-awavenue-drama-ad.test");
    expect(videoSubPayload ?? "").toContain("@@||reading.snssdk.com^");

    // 2. Back on Protection (320px narrow screen): both remote AWAvenue rule AND built-in core rules work!
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "remote-awavenue-drama-ad.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "p3-ad-sign.byteimg.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    // Built-in shared-host HTTP path rule survived remote sync!
    await app.clear("label:Test Domain Input");
    await app.type(
      "label:Test Domain Input",
      "https://reading.snssdk.com/api/ad/v1/splash?aid=1967"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    // Adversarial URL inputs: bare URL with `://` in query string is blocked; malformed URLs rejected cleanly
    await app.clear("label:Test Domain Input");
    await app.type(
      "label:Test Domain Input",
      "www.youtube.com/pagead/aclk?adurl=https://shop.example.com/"
    );
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("BLOCKED");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "https:///api/ad/");
    await app.press("label:Check Domain");
    expect(app.texts().join("\n")).toContain("Invalid domain name");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "https://ads.google.com:0/x");
    await app.press("label:Check Domain");
    expect(app.texts().join("\n")).toContain("Invalid domain name");

    // 3. 11/11 Video Shield Audit still passes 100% AFTER remote AWAvenue sync on 320px viewport!
    await app.press("label:Run Video Shield Test");
    expect(app.texts().join("\n")).toContain("11/11");

    // 4. Disabling CNAME Cloaking Uncloaker in Settings -> Advanced must truthfully drop CNAME-cloaked platforms below 11/11!
    await app.press("label:Settings");
    await app.press("label:Toggle Advanced Settings");
    await app.press("label:Toggle CNAME Uncloaking");
    await app.press("label:Protection");
    await app.press("label:Run Video Shield Test");
    expect(app.texts().join("\n")).not.toContain("11/11");

    // Re-enabling CNAME Uncloaker restores 11/11 pass!
    await app.press("label:Settings");
    await app.press("label:Toggle CNAME Uncloaking");
    await app.press("label:Protection");
    await app.press("label:Run Video Shield Test");
    expect(app.texts().join("\n")).toContain("11/11");
  });

  test("GitHub smart acceleration: syncs when direct GitHub is blocked, fails over past captive-portal mirror, and supports custom mirrors & Direct mode", async () => {
    // 1. Simulate mainland China network where direct GitHub (`raw.githubusercontent.com` & `*.github.io`)
    //    is unreachable (503) AND primary mirror (`ghfast.top`) is hijacked by a captive portal (HTML),
    //    while secondary accelerated CDN (`fastly.jsdelivr.net`) serves valid filter lists!
    const app = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      locale: "zh-CN",
      network: {
        "https://ghfast.top/*": {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: "<!DOCTYPE html><html><body>Captive Portal</body></html>",
        },
        "https://fastly.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "! AWAvenue via Fastly jsDelivr\n||fastly-accelerated-drama-ad.test^\n",
        },
        "https://fastly.jsdelivr.net/gh/AdguardTeam/cname-trackers@master/data/combined_original_trackers.txt":
          {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: "! CNAME original trackers via Fastly jsDelivr\n||fastly-cname-tracker.test^\n",
          },
        "https://fastly.jsdelivr.net/gh/adguardteam/AdGuardSDNSFilter@gh-pages/Filters/filter.txt": {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
          body: "! AdGuard DNS via Fastly jsDelivr\n||fastly-adguard-dns-ad.test^\n",
        },
        "https://*": {
          status: 503,
          body: "",
        },
      },
    });

    // GitHub acceleration controls belong in Settings -> Advanced (not Filters)
    await app.press("label:Filters");
    expect(app.texts()).not.toContain("GitHub 订阅加速通道");

    await app.press("label:Settings");
    expect(app.texts()).not.toContain("GitHub 订阅加速通道");
    await app.press("label:Toggle Advanced Settings");
    expect(app.texts()).toContain("GitHub 订阅加速通道");
    expect(app.texts()).toContain("智能加速");

    // Trigger refresh -> fails over past captive-portal `ghfast.top` to `fastly.jsdelivr.net`
    // WITHOUT ever reaching blocked `raw.githubusercontent.com` or `adguardteam.github.io`!
    await app.press("label:Filters");
    await app.press("label:Refresh Filter Lists");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("已同步 3 个列表") && t.includes("3 个加速通道"))
    );
    expect(app.texts().join("\n")).toContain("fastly.jsdelivr.net 加速");

    await app.press("label:Settings");
    expect(app.texts().join("\n")).toContain("优选 · fastly.jsdelivr.net");

    // Verify synced rules from fastly.jsdelivr.net AND built-in Hongguo core both block!
    await app.press("label:Protection");
    await app.press("label:Toggle Rule Diagnostics");
    await app.type("label:Test Domain Input", "fastly-accelerated-drama-ad.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("已拦截");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "fastly-adguard-dns-ad.test");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("已拦截");

    await app.clear("label:Test Domain Input");
    await app.type("label:Test Domain Input", "p3-ad-sign.byteimg.com");
    await app.press("label:Check Domain");
    expect(app.texts()).toContain("已拦截");

    // 2. Configure a custom GitHub mirror prefix in Settings -> Advanced, persist, restart, and verify sync routes through it!
    await app.press("label:Settings");
    await app.type("label:Custom GitHub Mirror Input", "https://my-ghproxy.example.test/");
    await app.press("label:Save Custom GitHub Mirror");
    expect(app.texts().join("\n")).toContain("https://my-ghproxy.example.test");

    const saved = app.storage();
    expect(saved.adshield_state_v1).toContain("my-ghproxy.example.test");

    const restarted = await open(".", {
      platform: "ios",
      locale: "en-US",
      storage: saved,
      network: {
        "https://my-ghproxy.example.test/https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt":
          {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
            body: "! Custom mirror AWAvenue\n||custom-mirror-video-ad.test^\n",
          },
        "https://*": {
          status: 503,
          body: "",
        },
      },
    });

    await restarted.press("label:Filters");
    await restarted.press("label:Refresh Filter Lists");
    await restarted.waitUntil(() =>
      restarted.texts().some((t) => t.includes("Synced 1 list(s) (1 accelerated)"))
    );
    expect(restarted.texts().join("\n")).toContain("via my-ghproxy.example.test");

    await restarted.press("label:Protection");
    await restarted.press("label:Toggle Rule Diagnostics");
    await restarted.type("label:Test Domain Input", "custom-mirror-video-ad.test");
    await restarted.press("label:Check Domain");
    expect(restarted.texts()).toContain("BLOCKED");

    // 3. Switching to Direct mode in Settings -> Advanced updates silently in-place and bypasses mirrors cleanly
    await restarted.press("label:Settings");
    await restarted.press("label:Toggle Advanced Settings");
    await restarted.press("label:GitHub mirror Direct");
    expect(restarted.accessibility("label:GitHub mirror Direct")?.selected).toBe(true);
    expect(restarted.texts().join("\n")).toContain(
      "Downloads directly from GitHub without mirrors"
    );
    await restarted.press("label:Filters");
    await restarted.press("label:Refresh Filter Lists");
    await restarted.waitUntil(() =>
      restarted.texts().some((t) => t.includes("using bundled open-source lists"))
    );
  });

  test("Motion & Reduced Motion: focal shield toggle interruption, hover target stability, lifecycle pause, and gliding tabs settle cleanly", async () => {
    // 1. Normal motion on desktop (macOS 1040x720) with manual clock
    const desktop = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      reducedMotion: false,
      clock: {},
    });

    const beforeBounds = desktop.layout("id:hero-shield-toggle");
    expect(beforeBounds).not.toBeNull();

    // Hovering the hero toggle must NEVER move its outer hit target
    await desktop.hover("id:hero-shield-toggle");
    const hoverBounds = desktop.layout("id:hero-shield-toggle");
    expect(hoverBounds).toEqual(beforeBounds);

    // Rapid repeated shield toggles interrupt cleanly and always settle to the latest intent
    await desktop.press("id:hero-shield-toggle");
    expect(desktop.texts()).toContain("Protection Paused");
    await desktop.clock!.runFor(80);
    await desktop.press("id:hero-shield-toggle");
    expect(desktop.texts()).toContain("Protection Active");
    await desktop.clock!.runFor(60);
    await desktop.press("id:hero-shield-toggle");
    expect(desktop.texts()).toContain("Protection Paused");
    await desktop.press("id:hero-shield-toggle");
    await desktop.clock!.runFor(500);
    expect(desktop.texts()).toContain("Protection Active");
    const afterBounds = desktop.layout("id:hero-shield-toggle");
    expect(afterBounds).toEqual(beforeBounds);

    // Triggering a floating Action toast causes zero layout shift on the hero toggle
    await desktop.press("label:Toggle Rule Diagnostics");
    await desktop.press("label:Quick test ads.google.com");
    await desktop.press("label:Activity");
    await desktop.press("label:Allow ads.google.com");
    expect(desktop.texts()).toContain("Allowlisted ads.google.com");
    await desktop.press("label:Protection");
    expect(desktop.layout("id:hero-shield-toggle")).toEqual(beforeBounds);
    await desktop.press("label:Dismiss");

    // Backgrounding pauses foreground-only ambient dot pulse without disturbing state
    await desktop.setLifecycle("background");
    await desktop.clock!.runFor(1000);
    await desktop.setLifecycle("active");
    expect(desktop.texts()).toContain("Protection Active");

    // Inspecting consecutive domains updates verdict smoothly
    await desktop.press("label:Quick test ads.google.com");
    expect(desktop.texts()).toContain("BLOCKED");
    await desktop.press("label:Quick test example.com");
    expect(desktop.texts()).toContain("ALLOWED");

    // Sidebar tabs & Filters sub-tabs glide cleanly and remain fully interactive
    await desktop.press("label:Filters");
    expect(desktop.accessibility("label:Filters")?.selected).toBe(true);
    await desktop.press("Custom Rules");
    expect(desktop.accessibility("label:Custom Rules")?.selected).toBe(true);
    await desktop.press("Export");
    expect(desktop.accessibility("label:Export")?.selected).toBe(true);

    // Quick appearance toggle & ConnectedButtonGroup selection in Settings remain healthy
    await desktop.press("label:Quick toggle appearance");
    await desktop.press("label:Settings");
    expect(desktop.texts()).toContain("Appearance & theme");
    await desktop.press("label:Toggle Advanced Settings");
    await desktop.press("label:NXDOMAIN");
    expect(desktop.accessibility("label:NXDOMAIN")?.selected).toBe(true);
    expect(desktop.accessibility("label:Null IP (0.0.0.0)")?.selected).toBe(false);

    // 2. Reduced Motion path on compact mobile (iOS 390x844) preserves full state legibility
    const reduced = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      reducedMotion: true,
      clock: {},
    });

    await reduced.press("id:hero-shield-toggle");
    await reduced.clock!.runFor(200);
    expect(reduced.texts()).toContain("Protection Paused");
    await reduced.press("id:hero-shield-toggle");
    await reduced.clock!.runFor(200);
    expect(reduced.texts()).toContain("Protection Active");

    // Compact bottom NavigationDock tab switch + quick verdict under Reduced Motion
    await reduced.press("label:Toggle Rule Diagnostics");
    await reduced.press("label:Quick test p3-ad-sign.byteimg.com");
    expect(reduced.texts()).toContain("BLOCKED");
    await reduced.press("label:Filters");
    expect(reduced.accessibility("label:Filters")?.selected).toBe(true);
    await reduced.press("label:Activity");
    expect(reduced.accessibility("label:Activity")?.selected).toBe(true);
    await reduced.press("label:Settings");
    expect(reduced.accessibility("label:Settings")?.selected).toBe(true);
  });

  test("Layout adaptation: intermediate 760pt avoids column starvation, narrow 320pt prevents long-domain overflow, and notice overlay causes zero shift", async () => {
    // 1. Intermediate 760x1024 iPad tablet: sidebar visible, Protection stays 1-column (Bento requires >=900pt)
    const tablet = await open(".", {
      platform: "ios",
      width: 760,
      height: 1024,
      safeArea: { top: 24, bottom: 20 },
    });
    const heroBounds = tablet.layout("id:hero-shield-toggle");
    const waveCard = tablet.layout("Shield activity");
    expect(heroBounds).not.toBeNull();
    expect(waveCard).not.toBeNull();
    expect(heroBounds!.x + heroBounds!.width).toBeLessThanOrEqual(760);
    // Shield activity stacks below Status hero at 760pt instead of cramming into a 250pt column
    expect(waveCard!.y).toBeGreaterThan(heroBounds!.y + heroBounds!.height - 10);

    // Toggling protection updates silently in-place and causes zero layout shift
    const heroCardBefore = tablet.layout("id:hero-status-card");
    expect(heroCardBefore).not.toBeNull();
    await tablet.press("id:hero-shield-toggle");
    const whileToggledBounds = tablet.layout("id:hero-shield-toggle");
    expect(whileToggledBounds?.y).toBe(heroBounds?.y);
    expect(tablet.layout("id:hero-status-card")).toEqual(heroCardBefore);
    await tablet.press("id:hero-shield-toggle");
    expect(tablet.layout("id:hero-shield-toggle")?.y).toBe(heroBounds?.y);
    expect(tablet.layout("id:hero-status-card")).toEqual(heroCardBefore);

    // Narrow mobile zh-CN: toggling protection keeps hero-status-card height completely unchanged
    const zhMobile = await open(".", {
      platform: "ios",
      width: 360,
      height: 780,
      locale: "zh-CN",
      safeArea: { top: 44, bottom: 34 },
    });
    const zhCardBefore = zhMobile.layout("id:hero-status-card");
    const zhWaveBefore = zhMobile.layout("拦截统计");
    expect(zhCardBefore).not.toBeNull();
    expect(zhWaveBefore).not.toBeNull();
    await zhMobile.press("id:hero-shield-toggle");
    expect(zhMobile.texts()).toContain("广告拦截已暂停");
    expect(zhMobile.layout("id:hero-status-card")).toEqual(zhCardBefore);
    expect(zhMobile.layout("拦截统计")?.y).toBe(zhWaveBefore?.y);
    await zhMobile.press("id:hero-shield-toggle");
    expect(zhMobile.texts()).toContain("广告拦截已开启");
    expect(zhMobile.layout("id:hero-status-card")).toEqual(zhCardBefore);

    // 2. Narrow 320x568 iPhone (Japanese locale + 80-char long domain & rule): zero horizontal overflow
    const narrow = await open(".", {
      platform: "ios",
      width: 320,
      height: 568,
      locale: "ja-JP",
      safeArea: { top: 20, bottom: 0 },
    });
    const themeBtn = narrow.layout("label:Quick toggle appearance");
    await narrow.press("label:Toggle Rule Diagnostics");
    const domainInput = narrow.layout("label:Test Domain Input");
    expect(themeBtn).not.toBeNull();
    expect(domainInput).not.toBeNull();
    expect(themeBtn!.height).toBeGreaterThanOrEqual(40);
    expect(domainInput!.height).toBeGreaterThanOrEqual(44);

    const longDomain = "very-long-tracking-subdomain.analytics-telemetry-beacon-metrics.example.com";
    await narrow.type("label:Test Domain Input", longDomain);
    await narrow.press("label:Check Domain");

    // Activity row action button must remain completely inside the 320pt viewport width
    await narrow.press("label:Activity");
    const blockBtn = narrow.layout(`label:Block ${longDomain}`);
    expect(blockBtn).not.toBeNull();
    expect(blockBtn!.x + blockBtn!.width).toBeLessThanOrEqual(320);

    // Filters -> Custom Rules long rule row Remove button must stay within 320pt
    await narrow.press("label:Filters");
    await narrow.press("label:Custom Rules");
    await narrow.type("label:Custom Rule Input", longDomain);
    await narrow.press("label:Add Custom Rule");
    const removeBtn = narrow.layout(`label:Remove rule ||${longDomain}^`);
    expect(removeBtn).not.toBeNull();
    expect(removeBtn!.x + removeBtn!.width).toBeLessThanOrEqual(320);

    // 3. Wide 1440x900 web desktop: 2-column Bento engages and centers within max_w(1120)
    const wide = await open(".", {
      platform: "web",
      width: 1440,
      height: 900,
    });
    const wideHero = wide.layout("id:hero-shield-toggle");
    const wideWave = wide.layout("Shield activity");
    expect(wideHero).not.toBeNull();
    expect(wideWave).not.toBeNull();
    expect(wideWave!.x).toBeGreaterThan(wideHero!.x + wideHero!.width - 10);
    expect(wideWave!.x + wideWave!.width).toBeLessThanOrEqual(1440);
  });

  test("Feedback architecture: Action toast Undo morphs in-place, Clear Log requires AlertDialog confirm, and host drop shows Reconnect action toast without header bell", async () => {
    const app = await open(".", {
      platform: "macos",
      width: 1120,
      height: 760,
      host: {
        handlers: {
          "vpn.setEnabled": () => ({ ok: true }),
          "vpn.syncConfig": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });

    // Header has no top-right Notifications bell button
    expect(app.layout("label:Notifications")).toBeNull();

    // 1. Trigger Action toast via Allow button -> click Undo -> reverts rule & morphs to Restored
    await app.press("label:Toggle Rule Diagnostics");
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("BLOCKED");
    await app.press("label:Activity");
    await app.press("label:Allow ads.google.com");
    expect(app.texts()).toContain("Allowlisted ads.google.com");
    expect(app.texts()).toContain("Undo");
    await app.press("Undo");
    expect(app.texts()).toContain("Rule change undone");

    await app.press("label:Protection");
    await app.press("label:Quick test ads.google.com");
    expect(app.texts()).toContain("BLOCKED");

    // 2. Clear Log requires AlertDialog confirmation: Cancel keeps entries, Clear removes them
    await app.press("label:Activity");
    let dialogAction: "Cancel" | "Clear" = "Cancel";
    app.onDialog(() => dialogAction);
    await app.press("Clear Log & Stats");
    expect(app.texts()).toContain("ads.google.com");

    dialogAction = "Clear";
    await app.press("Clear Log & Stats");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("Cleared query log and counters"))
    );
    expect(app.texts()).not.toContain("ads.google.com");

    // 3. Unexpected host VPN disconnect surfaces top-center Action toast & Protection inline error banner
    await app.host.send("vpn.status", { active: false });
    await app.waitUntil(() => app.texts().includes("Protection disconnected"));
    expect(app.texts()).toContain("Reconnect");
    expect(app.layout("label:Notifications")).toBeNull();
    await app.press("Reconnect");
    await app.waitUntil(() => app.texts().includes("Shield Running"));
    await app.waitUntil(() => !app.texts().includes("Reconnect"));
    await app.press("label:Protection");
    expect(app.texts()).toContain("Protection Active");
  });

  test("Desktop system proxy takeover: auto-starts live filter proxy, chains FlClash upstream, logs real blocked CONNECT traffic, and restores proxy on pause", async () => {
    const app = await open(".", {
      platform: "macos",
      width: 1040,
      height: 720,
      locale: "zh-CN",
    });

    // 1. Wait for automatic desktop system proxy startup on boot
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("已自动接管系统代理"))
    );

    const initialProxy = (await app.fake("system_proxy", "state")) as {
      activePort: number | null;
      chainedUpstream: string | null;
      restoreCount: number;
    };
    expect(initialProxy.activePort).not.toBeNull();

    // 2. Send a REAL HTTPS CONNECT request for an ad domain directly over TCP to AdShield's live proxy port!
    const responseText = (await app.fake("system_proxy", "probeConnect", [
      "ads.google.com:443",
    ])) as string;
    expect(responseText).toContain("403 Forbidden");

    // 3. Real proxy block automatically streams into Home recent queries & Activity log!
    await app.waitUntil(() => app.texts().includes("ads.google.com"));
    expect(app.texts()).toContain("已拦截");

    await app.press("label:Activity");
    expect(app.texts()).toContain("ads.google.com");
    await app.press("label:Protection");

    // 4. Pause protection -> immediately restores previous OS system proxy
    await app.press("id:hero-shield-toggle");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("已自动还原原有系统代理设置"))
    );
    const afterPause = (await app.fake("system_proxy", "state")) as {
      activePort: number | null;
      restoreCount: number;
    };
    expect(afterPause.activePort).toBeNull();
    expect(afterPause.restoreCount).toBeGreaterThanOrEqual(1);

    // 5. Simulate FlClash running on 127.0.0.1:7890 before resuming -> AdShield chains it cleanly!
    await app.fake("system_proxy", "setInitialUpstream", [
      {
        host: "127.0.0.1",
        port: 7890,
        kind: "http",
      },
    ]);
    await app.press("id:hero-shield-toggle");
    await app.waitUntil(() =>
      app.texts().some((t) => t.includes("串联原代理（127.0.0.1:7890）"))
    );
    const chained = (await app.fake("system_proxy", "state")) as {
      activePort: number | null;
      chainedUpstream: string | null;
    };
    expect(chained.activePort).not.toBeNull();
    expect(chained.chainedUpstream).toBe("127.0.0.1:7890");
  });

  test("Toast auto-dismiss & safe-area layout: survives tab switch and row deletion on Android & iOS without overlapping top header", async () => {
    // 1. Reproduce Screenshot 2 on Android (zh-CN, notch/status bar safeArea top=48):
    //    Confirm "Clear Log & Stats" on Activity -> immediately switch to Protection ->
    //    toast MUST sit below the top header (no overlap with "AdShield") AND auto-close cleanly!
    const android = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "zh-CN",
      safeArea: { top: 48, bottom: 24 },
      clock: {},
    });

    await android.press("label:Toggle Rule Diagnostics");
    await android.press("label:Quick test ads.google.com");

    await android.press("label:Activity");
    android.onDialog((d) => d.buttons.find((b) => b.includes("清空")) ?? d.buttons[d.buttons.length - 1]);
    await android.press("label:Clear Query Log");
    await android.waitUntil(() =>
      android.texts().some((t) => t.includes("已清空查询日志与统计计数"))
    );

    // Switch back to Protection immediately (disposes Activity tab's reactive owner!)
    await android.press("label:Protection");
    expect(android.texts()).toContain("已清空查询日志与统计计数");

    // Verify floating toast sits strictly below the "AdShield" top header (zero overlap!)
    const brandBounds = android.layout("AdShield");
    const toastBounds = android.layout("id:active-toast");
    expect(brandBounds).not.toBeNull();
    expect(toastBounds).not.toBeNull();
    expect(toastBounds!.y).toBeGreaterThanOrEqual(brandBounds!.y + brandBounds!.height);

    // Advance virtual clock past status toast timeout + exit animation -> MUST auto-dismiss!
    await android.clock!.runFor(4500);
    expect(android.texts()).not.toContain("已清空查询日志与统计计数");
    expect(android.layout("id:active-toast")).toBeNull();

    // 2. Verify toast also auto-closes after deleting an `each(...)` custom rule row (whose owner is disposed)
    await android.press("label:Filters");
    await android.press("自定义规则");
    await android.type("label:Custom Rule Input", "toast-row-delete.test");
    await android.press("label:Add Custom Rule");
    expect(android.texts()).toContain("||toast-row-delete.test^");
    await android.press("label:Remove rule ||toast-row-delete.test^");
    expect(android.texts().some((t) => t.includes("已移除规则"))).toBe(true);
    await android.clock!.runFor(6500);
    expect(android.texts().some((t) => t.includes("已移除规则"))).toBe(false);

    // 3. Verify explicit Dismiss button works immediately on Status toasts too
    await android.press("规则导出");
    await android.press("label:Copy Exported Rules");
    expect(android.layout("id:active-toast")).not.toBeNull();
    await android.press("id:toast-dismiss-btn");
    await android.clock!.runFor(350);
    expect(android.layout("id:active-toast")).toBeNull();

    // 4. Repeat toast auto-dismiss & safe-area check on iOS Dynamic Island viewport (top=59)
    const ios = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      locale: "zh-CN",
      safeArea: { top: 59, bottom: 34 },
      clock: {},
    });
    await ios.press("label:Activity");
    ios.onDialog((d) => d.buttons.find((b) => b.includes("清空")) ?? d.buttons[d.buttons.length - 1]);
    await ios.press("label:Clear Query Log");
    await ios.waitUntil(() => ios.texts().some((t) => t.includes("已清空查询日志与统计计数")));
    await ios.press("label:Protection");

    const iosBrand = ios.layout("AdShield");
    const iosToast = ios.layout("id:active-toast");
    expect(iosBrand).not.toBeNull();
    expect(iosToast).not.toBeNull();
    expect(iosToast!.y).toBeGreaterThanOrEqual(iosBrand!.y + iosBrand!.height);

    await ios.clock!.runFor(4500);
    expect(ios.texts()).not.toContain("已清空查询日志与统计计数");
    expect(ios.layout("id:active-toast")).toBeNull();
  });

  test("Mobile silent background & lock-screen (负屏显示) guide: Android & iOS guided setup, Settings persistence, and vpn.updateStatus bridge", async () => {
    // 1. Android phone (zh-CN): displays FlClash-style Home background guide with Android battery whitelist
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
    expect(android.texts()).toContain("后台静默运行与负屏显示引导");
    expect(android.texts()).toContain("通知栏与锁屏负屏显示");
    expect(android.texts()).toContain("忽略电池优化（后台静默保活）");
    expect(android.texts()).not.toContain("系统级静默防护（加密 DNS + Safari）");

    // Verify initial `vpn.syncConfig` carries silent background & status notification flags
    await android.waitUntil(() =>
      android.host.posts().some((p) => p.name === "vpn.syncConfig")
    );
    const androidSync = android.host
      .posts()
      .find((p) => p.name === "vpn.syncConfig");
    const androidCfg = (
      androidSync?.data as {
        config?: { silent_background?: boolean; show_status_notification?: boolean };
      }
    )?.config;
    expect(androidCfg?.silent_background).toBe(true);
    expect(androidCfg?.show_status_notification).toBe(true);

    // Dismissing the Home guide hides it cleanly & can be reopened from Settings
    await android.press("label:Dismiss Background Guide");
    expect(android.layout("id:mobile-background-guide-card")).toBeNull();

    await android.press("label:Settings");
    expect(android.layout("id:mobile-background-settings-card")).not.toBeNull();
    expect(android.texts()).toContain("后台静默运行与负屏显示");
    expect(android.texts()).toContain("忽略电池优化");
    expect(android.texts()).toContain("查看后台引导");

    // Toggle silent background off & lock-screen status off -> persists across restart
    await android.press("label:Toggle Lock-Screen Status Display");
    await android.press("label:Toggle Silent Background Mode");
    const saved = android.storage();
    expect(saved.adshield_state_v1).toContain('"show_status_notification":false');
    expect(saved.adshield_state_v1).toContain('"background_silent_mode":false');
    expect(saved.adshield_state_v1).toContain('"mobile_guide_dismissed":true');

    // Reopen guide from Settings jumps back to Protection with guide visible
    await android.press("label:Reopen Background Guide");
    expect(android.layout("id:mobile-background-guide-card")).not.toBeNull();

    // Restart with saved snapshot preserves toggled-off preferences cleanly
    const androidRestarted = await open(".", {
      platform: "android",
      locale: "zh-CN",
      storage: saved,
    });
    expect(androidRestarted.layout("id:mobile-background-guide-card")).toBeNull();

    // 2. iOS phone (zh-CN): displays iOS silent DNS/Safari step (hiding Android battery step)
    //    and pushes localized `vpn.updateStatus` on boot, toggle, and background transition!
    const ios = await open(".", {
      platform: "ios",
      width: 390,
      height: 844,
      locale: "zh-CN",
      host: {
        handlers: {
          "vpn.setEnabled": () => ({ ok: true }),
          "vpn.syncConfig": () => ({ ok: true }),
          "vpn.setBypassApps": () => ({ ok: true }),
          "vpn.updateStatus": () => ({ ok: true }),
          "safari.syncRules": () => ({ ok: true }),
        },
      },
    });

    expect(ios.layout("id:mobile-background-guide-card")).not.toBeNull();
    expect(ios.texts()).toContain("锁屏与通知中心负屏显示");
    expect(ios.texts()).toContain("系统级静默防护（加密 DNS + Safari）");
    expect(ios.texts()).not.toContain("忽略电池优化（后台静默保活）");

    // Background transition syncs localized lock-screen status via `vpn.updateStatus`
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
      silentBackground?: boolean;
      title?: string;
      body?: string;
    };
    expect(statusData.active).toBe(true);
    expect(statusData.showStatusNotification).toBe(true);
    expect(statusData.silentBackground).toBe(true);
    expect(statusData.title).toContain("AdShield");
    expect(statusData.body).toContain("已拦截");

    await ios.setLifecycle("active");
    // Tapping "去设置" on the iOS silent step navigates directly to Filters -> Export -> iOS Profile
    await ios.press("label:Open iOS Background Setup");
    expect(ios.texts()).toContain("iOS 描述文件");

    // iOS Settings hides Android-only battery whitelist button
    await ios.press("label:Settings");
    expect(ios.layout("id:mobile-background-settings-card")).not.toBeNull();
    expect(ios.texts()).not.toContain("忽略电池优化");
  });

  test("Android China (zh-CN) defaults to AliDNS DoH, offers DNSPod DoH, and blocks real-world Hongguo Pangle & HTTPDNS domains while preserving playback", async () => {
    const zhAndroid = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "zh-CN",
    });

    // Fresh zh-CN boot selects AliDNS DoH (CN) automatically instead of 1.1.1.1
    await zhAndroid.press("label:Settings");
    expect(zhAndroid.texts()).toContain("AliDNS DoH (CN)");

    // Expand Advanced Settings: DNSPod DoH (CN) is available & selectable
    await zhAndroid.press("label:Toggle Advanced Settings");
    expect(zhAndroid.texts()).toContain("DNSPod DoH (CN)");
    await zhAndroid.press("label:Select upstream DNSPod DoH (CN)");
    expect(zhAndroid.storage().adshield_state_v1).toContain("dnspod-doh");

    // Verify enriched Hongguo / Pangle / GroMore / HTTPDNS domains block live while playback stays allowed
    await zhAndroid.press("label:Protection");
    await zhAndroid.press("label:Toggle Rule Diagnostics");

    for (const adDomain of [
      "p4-be-pack-sign.pglstatp-toutiao.com",
      "httpdns.bytedance.com",
      "gromore-lq.snssdk.com",
      "ad.fqnovel.com",
    ]) {
      await zhAndroid.clear("label:Test Domain Input");
      await zhAndroid.type("label:Test Domain Input", adDomain);
      await zhAndroid.press("label:Check Domain");
      expect(zhAndroid.texts()).toContain(adDomain);
      expect(zhAndroid.texts()).toContain("已拦截");
    }

    await zhAndroid.clear("label:Test Domain Input");
    await zhAndroid.type("label:Test Domain Input", "v3-novelapp.fqnovelvod.com");
    await zhAndroid.press("label:Check Domain");
    expect(zhAndroid.texts()).toContain("v3-novelapp.fqnovelvod.com");
    expect(zhAndroid.texts()).toContain("已放行");

    // Non-zh-CN (en-US) fresh Android boot continues defaulting to Cloudflare DoH
    const enAndroid = await open(".", {
      platform: "android",
      width: 412,
      height: 915,
      locale: "en-US",
    });
    await enAndroid.press("label:Settings");
    expect(enAndroid.texts()).toContain("Cloudflare DoH");
  });

  test("Mobile motion & gestures: directional tabs, accordion disclosures, and spring toast stay responsive on Android & iOS", async () => {
    for (const cfg of [
      { platform: "ios" as const, width: 390, height: 844 },
      { platform: "android" as const, width: 412, height: 915 },
    ]) {
      const app = await open(".", {
        platform: cfg.platform,
        width: cfg.width,
        height: cfg.height,
        locale: "zh-CN",
        clock: {},
      });

      // Expand & collapse Home Rule Diagnostics accordion cleanly
      await app.press("label:Toggle Rule Diagnostics");
      expect(app.texts()).toContain("规则检测器");
      await app.press("label:Quick test ads.google.com");
      expect(app.texts()).toContain("已拦截");
      await app.press("label:Toggle Rule Diagnostics");
      expect(app.texts()).not.toContain("规则检测器");

      // Traverse bottom NavigationDock forward & backward (Protection -> Filters -> Activity -> Settings -> Protection)
      await app.press("label:Filters");
      expect(app.texts()).toContain("订阅列表");
      await app.press("自定义规则");
      await app.press("规则导出");
      await app.press("label:Copy Exported Rules");
      expect(app.layout("id:active-toast")).not.toBeNull();
      await app.clock!.runFor(4500);
      expect(app.layout("id:active-toast")).toBeNull();

      await app.press("label:Activity");
      expect(app.texts()).toContain("ads.google.com");

      await app.press("label:Settings");
      await app.press("label:Toggle Advanced Settings");
      expect(app.texts()).toContain("加密上游 DNS");
      await app.press("label:Toggle Advanced Settings");
      expect(app.texts()).not.toContain("加密上游 DNS");

      await app.press("label:Protection");
      expect(app.texts()).toContain("广告拦截已开启");
    }
  });
});
