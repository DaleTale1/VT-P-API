# VirusTotal Key Manager — Chrome Extension

A production-ready **Manifest V3** Chrome extension for securely inputting,
validating, and storing your VirusTotal API key.

---

## Features

| Feature | Detail |
|---|---|
| **Secure storage** | Key stored in `chrome.storage.local` — never leaves the device via sync |
| **Live validation** | Hits `GET /api/v3/users/current` to verify the key is active |
| **Masked display** | Stored key shown as `••••••••••••••••••••••••••••••xyz` |
| **Show / hide toggle** | Reveal the raw key while typing |
| **Two-step clear** | Requires a second click to confirm key deletion |
| **Status indicators** | Spinner, green success, red error, yellow warning states |
| **Format guard** | Rejects non-hex or wrong-length keys before hitting the network |

---

## Loading the Extension in Chrome

1. Open Chrome and navigate to **`chrome://extensions`**
2. Enable **Developer mode** (top-right toggle)
3. Click **"Load unpacked"**
4. Select the folder:
   ```
   C:\Users\user\.gemini\antigravity\scratch\virustotal-key-manager
   ```
5. The **VirusTotal Key Manager** shield icon will appear in your toolbar.

---

## How to Use

1. **Get your API key** at [virustotal.com](https://www.virustotal.com) →
   click your avatar → *API Key*
2. Click the extension icon to open the popup
3. Paste your 64-character hex key into the input field
4. Click **"Test Key"** to verify without saving, OR
5. Click **"Save & Verify"** to validate *then* persist the key
6. The header badge will show **Connected** ✓ once a key is saved
7. To remove the key, click **"Clear Stored Key"** and confirm

---

## File Structure

```
virustotal-key-manager/
├── manifest.json      # MV3 manifest — declares permissions & entry points
├── background.js      # Service worker — all network I/O lives here
├── popup.html         # Extension popup UI
├── popup.js           # UI controller — event handlers, state, message passing
└── icons/
    ├── icon16.png
    ├── icon32.png
    ├── icon48.png
    └── icon128.png
```

---

## Architecture Notes

- **Message passing security**: The popup *never* makes direct `fetch()` calls.
  All network requests go through the background service worker via
  `chrome.runtime.sendMessage`. This allows a tight Content Security Policy.
- **Storage choice**: `chrome.storage.local` (not `.sync`) is used deliberately
  because API keys are sensitive credentials that should not roam across devices.
- **Format validation**: Keys are validated as `/^[a-fA-F0-9]{64}$/` before
  hitting the network, providing instant feedback for obvious typos.
- **Rate-limit awareness**: HTTP 429 responses are surfaced with a friendly
  message rather than being treated as an invalid key.

---

## Permissions Explained

| Permission | Reason |
|---|---|
| `storage` | Persist the API key in `chrome.storage.local` |
| `alarms` | Reserved for future scheduled re-validation |
| `host_permissions: virustotal.com/api/v3/*` | Allows the service worker to fetch from the VT API |
