const runtimeApi = typeof browser !== "undefined" ? browser : chrome;

const statusBadge = document.getElementById("status-badge");
const siteHostEl = document.getElementById("site-host");
const siteStateEl = document.getElementById("site-state");
const btnAllowlist = document.getElementById("btn-toggle-allowlist");
const btnProtection = document.getElementById("btn-toggle-protection");
const ruleInput = document.getElementById("rule-input");
const btnAddRule = document.getElementById("btn-add-rule");
const feedbackEl = document.getElementById("feedback");
const certInfoEl = document.getElementById("cert-info");

let currentHost = "";
let protectionRunning = false;
let siteAllowlisted = false;

function sendBg(message) {
  return new Promise((resolve) => {
    runtimeApi.runtime.sendMessage(message, (resp) => {
      resolve(resp || { type: "error", message: "No response from background" });
    });
  });
}

async function refreshPopup() {
  const tabs = await runtimeApi.tabs.query({ active: true, currentWindow: true });
  const activeTab = tabs && tabs[0];
  let tabUrl = activeTab && activeTab.url ? activeTab.url : "";
  try {
    const parsed = new URL(tabUrl);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      currentHost = parsed.hostname;
    }
  } catch {
    currentHost = "";
  }
  siteHostEl.textContent = currentHost || "System page";

  const statusResp = await sendBg({ type: "get_status" });
  if (statusResp.type === "status" && statusResp.status) {
    protectionRunning = Boolean(statusResp.status.running);
    statusBadge.textContent = protectionRunning ? "Active" : "Paused";
    statusBadge.classList.toggle("active", protectionRunning);
    btnProtection.textContent = protectionRunning ? "Pause protection" : "Resume protection";
    btnProtection.disabled = false;
  } else {
    statusBadge.textContent = "Offline";
    statusBadge.classList.remove("active");
    siteStateEl.textContent = statusResp.message || "AdShield service unavailable";
    return;
  }

  if (currentHost) {
    btnAllowlist.disabled = false;
    const checkResp = await sendBg({ type: "check_site", url: tabUrl });
    if (checkResp.type === "site_status") {
      siteAllowlisted = !checkResp.filtered && Boolean(checkResp.matched_rule);
      siteStateEl.textContent = siteAllowlisted
        ? `Allowlisted (${checkResp.matched_rule})`
        : checkResp.filtered
          ? "Protected by AdShield"
          : "Not filtered";
      btnAllowlist.textContent = siteAllowlisted ? "Re-enable on site" : "Allowlist site";
    }

    const certResp = await sendBg({ type: "get_original_certificate", host: currentHost });
    if (certResp.type === "original_certificate" && certResp.info) {
      certInfoEl.textContent = certResp.info.mitm_active
        ? `Issuer: ${certResp.info.issuer || "Verified upstream"}`
        : "Layer 1 zero-CA mode (direct upstream TLS).";
    }
  } else {
    siteStateEl.textContent = "Filtering applies to http(s) sites.";
  }
}

btnAllowlist.addEventListener("click", async () => {
  if (!currentHost) return;
  const resp = await sendBg({
    type: "toggle_site_allowlist",
    domain: currentHost,
    allow: !siteAllowlisted,
  });
  feedbackEl.textContent =
    resp.type === "rule_updated"
      ? resp.added
        ? `Allowlisted ${currentHost}`
        : `Removed allowlist for ${currentHost}`
      : resp.message || "Failed to update site allowlist";
  await refreshPopup();
});

btnProtection.addEventListener("click", async () => {
  const resp = await sendBg({
    type: protectionRunning ? "pause_protection" : "resume_protection",
  });
  feedbackEl.textContent =
    resp.type === "protection_state"
      ? resp.enabled
        ? "Protection resumed"
        : "Protection paused"
      : resp.message || "Failed to toggle protection";
  await refreshPopup();
});

btnAddRule.addEventListener("click", async () => {
  const rule = (ruleInput.value || "").trim();
  if (!rule) return;
  const resp = await sendBg({ type: "add_user_rule", rule });
  if (resp.type === "rule_updated") {
    ruleInput.value = "";
    feedbackEl.textContent = `Added rule: ${resp.rule}`;
  } else {
    feedbackEl.textContent = resp.message || "Rule rejected";
  }
});

refreshPopup().catch(() => {});
