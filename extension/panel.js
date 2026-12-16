// The chat panel. It never talks to the network itself: it asks the background worker, which holds the token.
const log = document.getElementById("log");
const draft = document.getElementById("draft");
const send = document.getElementById("send");
const warn = document.getElementById("warn");
const DEBOUNCE_MS = 500;
const MIN_CHARS = 8;

const ERRORS = {
  not_configured: "Not connected yet. Open the extension's options page and enter your server address and token.",
  bad_token: "The server rejected the token. Check the options page.",
  unreachable: "Could not reach your server. Is it running, and is port 8001 Public?",
  too_long: "That message is over 8,000 characters. Please shorten it.",
  rate_limited: "Too many chats in a short time. Please wait a moment.",
  model_error: "The model provider returned an error. Try again later.",
  model_unconfigured: "The server has no model key set (GROQ_API_KEY).",
  disabled: "The extension is switched off in its options.",
};

function add(kind, text, colour) {
  const div = document.createElement("div");
  div.className = "msg " + kind + (colour ? " " + colour : "");
  div.textContent = text;            // textContent only: model replies and user text are never treated as HTML
  log.appendChild(div);
  log.scrollTop = log.scrollHeight;
}

function describe(res) {
  return ERRORS[res.error] || ("Something went wrong (" + res.error + ").");
}

function showWarn(colour, text) {
  warn.className = "warn " + colour;
  warn.textContent = text;
  warn.hidden = false;
}

function warnFrom(res) {
  if (res.error) return showWarn("gray", describe(res));
  const r = res.result;
  if (r.action === "block") return showWarn("red", "Secret found (" + r.kinds.join(", ") + "). Remove it before sending.");
  if (r.action === "redact") return showWarn("yellow", "Personal data found (" + r.kinds.join(", ") + "). It will be hidden: " + (r.preview || ""));
  showWarn("green", "Nothing sensitive found.");
}

let timer = null;
let seq = 0;
draft.addEventListener("input", () => {
  clearTimeout(timer);
  timer = setTimeout(async () => {
    const text = draft.value;
    if (text.trim().length < MIN_CHARS) { seq++; warn.hidden = true; return; }
    const mine = ++seq;
    const res = await chrome.runtime.sendMessage({ type: "check", text });
    if (mine === seq) warnFrom(res);
  }, DEBOUNCE_MS);
});

async function submit() {
  const text = draft.value.trim();
  if (!text || send.disabled) return;
  clearTimeout(timer);
  seq++;
  send.disabled = true;
  try {
    // 1. A fresh check, so we can tell you exactly what will happen. (The server checks again and is the one that enforces.)
    const pre = await chrome.runtime.sendMessage({ type: "check", text });
    if (pre.error) { add("sys", describe(pre), "gray"); return; }
    if (pre.result.action === "block") {
      add("sys", "Not sent: a secret was found (" + pre.result.kinds.join(", ") + "). Remove it and try again.", "red");
      return;                                     // the draft stays in the box so you can edit it
    }
    add("user", text);
    draft.value = "";
    warn.hidden = true;
    if (pre.result.action === "redact") {
      add("sys", "Personal data hidden (" + pre.result.kinds.join(", ") + "). The model saw:\n" + pre.result.preview, "yellow");
    }
    // 2. The real send: firewall, then the model.
    const res = await chrome.runtime.sendMessage({ type: "chat", text });
    if (res.blocked) add("sys", "Blocked: " + (res.blocked.message || "a secret was found."), "red");
    else if (res.error) add("sys", describe(res), "gray");
    else add("bot", res.result.reply);
  } finally {
    send.disabled = false;
    draft.focus();
  }
}

document.getElementById("form").addEventListener("submit", (e) => { e.preventDefault(); submit(); });
draft.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); }
});
document.getElementById("clear").addEventListener("click", () => { log.textContent = ""; warn.hidden = true; });
