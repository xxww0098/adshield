// AdShield Browser Assistant — Isolated-world Manifest V3 background service worker.
// Communicates strictly over Native Messaging (`com.adshield.app.nm`) with zero
// page-context token injection and zero remote telemetry.

const NATIVE_HOST_NAME = "com.adshield.app.nm";
const runtimeApi = typeof browser !== "undefined" ? browser : chrome;

let nativePort = null;
const pendingQueue = [];

function ensureNativePort() {
  if (nativePort) {
    return nativePort;
  }
  nativePort = runtimeApi.runtime.connectNative(NATIVE_HOST_NAME);
  nativePort.onMessage.addListener((message) => {
    const next = pendingQueue.shift();
    if (next) {
      next.resolve(message);
    }
  });
  nativePort.onDisconnect.addListener(() => {
    const errMsg =
      (runtimeApi.runtime.lastError && runtimeApi.runtime.lastError.message) ||
      "Native messaging host disconnected";
    nativePort = null;
    while (pendingQueue.length > 0) {
      const item = pendingQueue.shift();
      item.reject(new Error(errMsg));
    }
  });

  // Perform semantic version handshake on connect.
  sendNative({
    type: "handshake",
    extension_version: runtimeApi.runtime.getManifest().version,
    browser: navigator.userAgent.includes("Firefox") ? "firefox" : "chromium",
  }).catch(() => {});

  return nativePort;
}

function sendNative(payload) {
  return new Promise((resolve, reject) => {
    try {
      const port = ensureNativePort();
      pendingQueue.push({ resolve, reject });
      port.postMessage(payload);
    } catch (err) {
      reject(err);
    }
  });
}

async function updateBadgeForStatus() {
  try {
    const resp = await sendNative({ type: "get_status" });
    if (resp && resp.type === "status" && resp.status) {
      const running = Boolean(resp.status.running);
      await runtimeApi.action.setBadgeText({ text: running ? "ON" : "OFF" });
      await runtimeApi.action.setBadgeBackgroundColor({
        color: running ? "#16A34A" : "#6B7280",
      });
    }
  } catch {
    await runtimeApi.action.setBadgeText({ text: "" });
  }
}

runtimeApi.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    sendResponse({ type: "error", code: "invalid_request", message: "Missing request type" });
    return false;
  }

  sendNative(message)
    .then((resp) => {
      if (
        message.type === "pause_protection" ||
        message.type === "resume_protection"
      ) {
        updateBadgeForStatus().catch(() => {});
      }
      sendResponse(resp);
    })
    .catch((err) => {
      sendResponse({
        type: "error",
        code: "host_unreachable",
        message: err instanceof Error ? err.message : String(err),
      });
    });

  return true;
});

runtimeApi.runtime.onStartup?.addListener(() => {
  updateBadgeForStatus().catch(() => {});
});
