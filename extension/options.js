const $ = (id) => document.getElementById(id);

function parse(raw) {
  try {
    const u = new URL(raw.trim());
    const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
    return (u.protocol === "https:" || (u.protocol === "http:" && local)) ? u : null;
  } catch (e) {
    return null;
  }
}

function say(text) { $("status").textContent = text; }

async function load() {
  const s = await chrome.storage.local.get(["apiUrl", "token", "enabled"]);
  $("url").value = s.apiUrl || "";
  $("token").value = s.token || "";
  $("enabled").checked = s.enabled !== false;
}

$("save").addEventListener("click", async () => {
  const u = parse($("url").value);
  if (!u) return say("Enter an https address (or http://localhost).");
  const token = $("token").value.trim();
  if (token.length < 16) return say("The token must be at least 16 characters.");
  // Ask the browser for access to THIS server only (must be triggered by a click, like this one).
  const granted = await chrome.permissions.request({ origins: [u.origin + "/*"] });
  if (!granted) return say("Permission to reach that server was not granted, so nothing was saved.");
  await chrome.storage.local.set({ apiUrl: u.origin, token, enabled: $("enabled").checked });
  say("Saved. Reload your chat tab, then start typing.");
});

$("test").addEventListener("click", async () => {
  say("Testing...");
  const res = await chrome.runtime.sendMessage({ type: "check", text: "Email test@example.com please" });
  if (res && res.result && res.result.action === "redact") return say("Connected. The server works.");
  const messages = { bad_token: "Server reached, but the token was rejected.",
                     unreachable: "Could not reach the server.", not_configured: "Save your settings first." };
  say((res && messages[res.error]) || "Unexpected answer: " + JSON.stringify(res));
});

load();
