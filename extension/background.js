// Service worker: the ONLY place that talks to the network. The page script (content.js) and the chat panel
// never do, so a chat site cannot see your server address or token.
const MAX_CHARS = 8000;
const CHECK_TIMEOUT_MS = 5000;
const CHAT_TIMEOUT_MS = 60000;   // a model can take a while to answer

// Clicking the toolbar icon opens the chat panel.
if (chrome.sidePanel && chrome.sidePanel.setPanelBehavior) {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
}

function allowedUrl(raw) {
  try {
    const u = new URL(raw);
    const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
    return (u.protocol === "https:" || (u.protocol === "http:" && local)) ? u : null;
  } catch (e) {
    return null;
  }
}

// One place that sends a request. Returns { status, json, retryAfter } or { error }.
async function call(path, text, timeoutMs) {
  const { apiUrl, token, enabled } = await chrome.storage.local.get(["apiUrl", "token", "enabled"]);
  if (enabled === false) return { error: "disabled" };
  const base = apiUrl && allowedUrl(apiUrl);
  if (!base || !token) return { error: "not_configured" };
  if (text.length > MAX_CHARS) return { error: "too_long" };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(base.origin + path, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "content-type": "application/json",
        "x-api-key": String(token).trim(),
        // Asks GitHub's port forwarding to skip its browser warning page (harmless elsewhere).
        "X-Tunnel-Skip-AntiPhishing-Page": "true",
      },
      body: JSON.stringify({ prompt: text }),
    });
    let json = null;
    try { json = await res.json(); } catch (e) { /* no body */ }
    return { status: res.status, json, retryAfter: res.headers && res.headers.get ? res.headers.get("retry-after") : null };
  } catch (e) {
    return { error: "unreachable" };
  } finally {
    clearTimeout(timer);
  }
}

async function check(text) {
  const r = await call("/v1/ext/check", text, CHECK_TIMEOUT_MS);
  if (r.error) return r;
  if (r.status === 401) return { error: "bad_token" };
  if (r.status !== 200) return { error: "http_" + r.status };
  return { result: r.json };
}

async function chat(text) {
  const r = await call("/v1/ext/chat", text, CHAT_TIMEOUT_MS);
  if (r.error) return r;
  if (r.status === 200) return { result: r.json };
  if (r.status === 403) return { blocked: r.json && r.json.detail };
  if (r.status === 401) return { error: "bad_token" };
  if (r.status === 429) return { error: "rate_limited", retryAfter: r.retryAfter };
  if (r.status === 502) return { error: "model_error" };
  if (r.status === 503) return { error: "model_unconfigured" };
  return { error: "http_" + r.status };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;            // only our own scripts may ask
  if (!msg || typeof msg.text !== "string") return false;
  if (msg.type === "check") check(msg.text).then(sendResponse);
  else if (msg.type === "chat") chat(msg.text).then(sendResponse);
  else return false;
  return true;                                                  // the answer comes later
});
