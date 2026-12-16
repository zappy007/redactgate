# RedactGate browser extension (version 0.2)

Two features:

1. **Warning pill on other chat sites.** It warns you before you send personal data or secrets to ChatGPT, Claude, Gemini or Qwen. It cannot stop you.
2. **Protected chat panel (real protection).** Click the extension's toolbar icon and a chat panel opens beside the page. Your messages go to *your* RedactGate server, which hides personal data and blocks secrets, and only then asks the model (Groq). The model never sees the original text. This is the same behaviour as the app's own chat page, inside the browser.

## 1. The warning pill

Pause typing on a supported site and a small pill appears in the corner:

| Pill | Meaning |
|---|---|
| Green: "Nothing sensitive found" | Safe to send |
| Yellow: "Personal data found: EMAIL, PHONE" | Shows what would be sent with those parts hidden |
| Red: "Secret found: remove it before sending" | An API key or similar is in the draft |
| Gray | Setup problem (not connected, wrong token, server unreachable) |

On those sites it **only warns**. It never edits or sends anything for you, and if you press Send anyway the site receives your original text. Supported sites: chatgpt.com, chat.openai.com, claude.ai, gemini.google.com and chat.qwen.ai (the Qwen address is from memory and not checked; if the pill never appears there, tell me the real address, or add it under `matches` in `manifest.json`). To protect other sites too, add their address to that list and reload the extension.

## 2. The protected chat panel

Click the toolbar icon (pin it from the puzzle-piece menu if you can't see it). Type a message: before you send, a coloured line under the box tells you what will happen (nothing found, personal data will be hidden, or a secret must be removed). Secrets are never sent, and your draft stays in the box so you can edit it. Each message is answered on its own, with no memory of earlier messages, exactly like the app's chat page. The chat is not saved anywhere; closing the panel clears it.

## Read this first: what leaves your browser

For the warning pill and the panel's live check, the extension **sends the draft text to the server address you enter**: your own RedactGate server. It does so after you pause for 0.7 s, only when the draft is at least 8 characters, never from password fields, and only on the supported sites. The text travels over HTTPS (in the recommended setup, through GitHub's port forwarding). The server does not store or log it; the checks use the same firewall as the rest of this project.

In the chat panel the message also goes on to the model, but only **after** your server has hidden personal data and blocked secrets. That is a real trade-off: **the draft, including any personal data in it, leaves the browser before you decide to send it to the AI.** Only point the extension at a server you control. A future version could run the detectors inside the browser so nothing leaves it at all (without the semantic layer).

The extension asks for access to *only the server you enter* (the browser shows a prompt), and to the three chat sites above. The token is kept in this browser's local extension storage, not synced to your account.

## Server side: a locked-down app

The main app has `/v1/chat`, which spends your model quota, so its port must stay Private. The extension talks to a separate small app (`app/ext_api.py`) that exposes **only** `POST /v1/ext/check`, `POST /v1/ext/chat` and `/health`, needs a secret token, and refuses to start without one. `/v1/ext/chat` is the only route that calls the model, and it is capped at 20 chats a minute in total (`EXT_CHAT_PER_MIN`), so a leaked token cannot run up your model bill. Only port 8001 is made Public.

```bash
python -c "import secrets; print(secrets.token_hex(16))"   # prints a random token; copy it
export EXTENSION_TOKEN=<paste the token>                   # in the terminal where you start the server
SEMANTIC=1 uvicorn app.ext_api:app --port 8001             # loads the model first, which can take up to a minute
```

In the Codespace **Ports** tab, right-click port **8001**, choose **Port Visibility**, then **Public**. Copy its address (it looks like `https://<name>-8001.app.github.dev`). **Afterwards set it back to Private and stop the server.**

## Install (Chrome, Edge or Brave)

1. Download this `extension` folder to your computer (in the Codespace Explorer, right-click the folder, then Download) and unzip it.
2. Open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked** and choose the folder.
3. Open the extension's **Options** page. Enter the server address and the token, click **Save** (allow the permission prompt), then **Test connection**.
4. Open a supported chat site, reload it, and type `Email asha@example.com or call 98765 43210`. Pause. A yellow pill should appear.

To remove it later, click **Remove** on the extensions page and delete the folder.

## Limits (honest list)

- Not yet tested on the live sites by anyone but the author. Chat sites change their pages often; the extension watches any text box or editable area you type in, so it should keep working, but it may break.
- On other sites it warns only: no one-click redact button. Real protection is the chat panel.
- The panel needs Chrome 114 or newer, or Edge. Firefox is not supported.
- The chat panel uses your Groq quota (the server needs `GROQ_API_KEY`, which your Codespace already has as a secret).
- The panel has no memory between messages, and no formatting (replies are shown as plain text).
- Needs your server running. With a Codespace the address changes if you delete it, and the Codespace stops when idle.
- A Public port can be reached by anyone who has the address; the token is what protects it. Use a long random token and do not share it.
- The cap is for everyone together, so a stranger who somehow had the token could use up your 20 a minute.
- Checks run on the pauses between keystrokes, so a very fast Send can happen before the check returns.
