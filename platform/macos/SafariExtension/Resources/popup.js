const statusEl = document.getElementById("status");
const allowlistBtn = document.getElementById("allowlist-btn");

async function init() {
  const resp = await browser.runtime.sendMessage({ type: "get_status" });
  if (resp && resp.type === "status" && resp.status) {
    statusEl.textContent = resp.status.running ? "Protection Active" : "Protection Paused";
  } else {
    statusEl.textContent = "AdShield offline";
  }

  allowlistBtn.addEventListener("click", async () => {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const url = tabs[0] && tabs[0].url;
    if (!url) return;
    try {
      const host = new URL(url).hostname;
      const res = await browser.runtime.sendMessage({
        type: "toggle_site_allowlist",
        domain: host,
        allow: true,
      });
      statusEl.textContent =
        res && res.type === "rule_updated" ? `Allowlisted ${host}` : "Update failed";
    } catch {
      statusEl.textContent = "Not a web page";
    }
  });
}

init().catch(() => {});
