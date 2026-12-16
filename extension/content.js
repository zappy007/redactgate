// Runs on the chat sites. Watches the box you type in, asks the background worker to check the draft
// (after you pause typing), and shows a small status pill. It never changes what you typed.
(() => {
  const DEBOUNCE_MS = 700;   // wait for a pause in typing
  const MIN_CHARS = 8;       // do not send tiny fragments
  const PREVIEW_CHARS = 300;

  let timer = null;
  let seq = 0;               // numbers each request so a slow, old answer cannot overwrite a newer one
  let pill = null;

  function editableFrom(node) {
    if (!(node instanceof Element)) return null;
    if (node.matches("textarea")) return node;
    if (node.matches("input[type=text], input[type=search]")) return node;  // never password fields
    return node.closest('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]');
  }

  function readText(el) {
    return (el.value !== undefined ? el.value : el.innerText) || "";
  }

  function ensurePill() {
    if (pill) return pill;
    const host = document.createElement("div");
    host.style.cssText = "all: initial; position: fixed; right: 16px; bottom: 16px; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "open" });
    root.innerHTML = `
      <style>
        .box { font: 13px/1.4 system-ui, sans-serif; max-width: 320px; padding: 10px 12px; border-radius: 10px;
               box-shadow: 0 2px 10px rgba(0,0,0,.25); border: 1px solid; }
        .green  { background: #e8f5e9; color: #1b5e20; border-color: #a5d6a7; }
        .yellow { background: #fff8e1; color: #6d4c00; border-color: #ffd54f; }
        .red    { background: #ffebee; color: #b71c1c; border-color: #ef9a9a; }
        .gray   { background: #f1f3f4; color: #3c4043; border-color: #dadce0; }
        .title { font-weight: 600; }
        .detail { margin-top: 4px; white-space: pre-wrap; word-break: break-word; }
        button { all: unset; float: right; cursor: pointer; padding: 0 4px; font-size: 16px; line-height: 1; }
      </style>
      <div class="box gray" role="status" aria-live="polite" hidden>
        <button aria-label="Hide" title="Hide">×</button>
        <div class="title"></div><div class="detail"></div>
      </div>`;
    const box = root.querySelector(".box");
    root.querySelector("button").addEventListener("click", () => { box.hidden = true; });
    document.documentElement.appendChild(host);
    pill = { host, box, title: root.querySelector(".title"), detail: root.querySelector(".detail") };
    return pill;
  }

  function show(color, title, detail) {
    const p = ensurePill();
    p.box.className = "box " + color;
    p.title.textContent = title;          // textContent, never innerHTML: the text came from the user's draft
    p.detail.textContent = detail || "";
    p.box.hidden = false;
  }

  function hide() {
    if (pill) pill.box.hidden = true;
  }

  const ERRORS = {
    not_configured: "RedactGate is not set up. Open the extension's options to connect it.",
    bad_token: "RedactGate: the token was rejected. Check the options page.",
    unreachable: "RedactGate: could not reach your server (is it running, and is the port Public?).",
    too_long: "RedactGate: message is over 8,000 characters, so it was not checked.",
  };

  function render(response) {
    if (!response || response.error === "disabled") return hide();
    if (response.error) return show("gray", ERRORS[response.error] || "RedactGate: check failed (" + response.error + ")");
    const r = response.result;
    if (r.action === "block") return show("red", "Secret found: remove it before sending", r.kinds.join(", "));
    if (r.action === "redact") {
      const preview = (r.preview || "").slice(0, PREVIEW_CHARS);
      return show("yellow", "Personal data found: " + r.kinds.join(", "), "Would be sent as:\n" + preview);
    }
    show("green", "Nothing sensitive found");
  }

  function schedule(el) {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const text = readText(el);
      if (text.trim().length < MIN_CHARS) { seq++; return hide(); }
      const mine = ++seq;
      chrome.runtime.sendMessage({ type: "check", text }, (response) => {
        if (chrome.runtime.lastError) return;   // e.g. the extension was reloaded
        if (mine === seq) render(response);     // ignore stale answers
      });
    }, DEBOUNCE_MS);
  }

  document.addEventListener("input", (event) => {
    const el = editableFrom(event.target);
    if (el) schedule(el);
  }, true);
})();
