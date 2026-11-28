// AdShield Safari Web Extension background worker forwarding isolated messages
// to SafariWebExtensionHandler via `browser.runtime.sendNativeMessage`.

const APP_ID = "com.adshield.app";

browser.runtime.onMessage.addListener((message) => {
  return browser.runtime.sendNativeMessage(APP_ID, message);
});
