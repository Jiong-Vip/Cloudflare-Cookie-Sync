<p align="center"><a href="README.md">简体中文</a> | <strong>English</strong></p>

# Cookie Sync

A self-hosted cookie sync solution: a Chrome extension uploads and syncs the
current site's cookies, while a Cloudflare Worker + D1 provides cloud storage
and an admin panel.

## 1. Deploy the backend (Cloudflare Worker)

1. Create a D1 database in Cloudflare.
2. Create a Worker, paste in the contents of `worker.js`, and deploy.
3. In the Worker's bindings, add the D1 database binding; the variable name
   must be `cookie_sync_db`.
4. In the Worker's variables and secrets, add:
   - `UUID` (secret): path prefix; a random UUID is recommended. It is part
     of the access URL.
   - `S_PW` (secret): login password; use a strong one.
   - `URL_302` (variable, optional): redirect target for invalid access;
     defaults to https://www.google.com.
5. Tables and indexes are created automatically on first request
   (`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`); no manual
   SQL needed. `schema.sql` is for reference only.

Admin panel: `https://<your-worker-domain>/<your-UUID>/`

Panel features:
- Live filtering by domain, note, and cookie name.
- Select records with select-all / invert / clear and batch delete
  (with confirmation).
- Add, edit, and delete individual records; values are hidden by default
  and shown on click.
- Dark/light theme toggle, persisted in the browser.

## 2. Install the extension

1. Open `chrome://extensions` and enable Developer mode.
2. Click "Load unpacked" and select the `extension` folder.
3. Click the extension icon, enter the project URL
   (e.g. `https://<your-worker-domain>/<your-UUID>`) and password `S_PW`,
   then click "Test connection and save".

Note: the `extension` folder must contain `icon-16.png`, `icon-48.png`, and
`icon-128.png`, which `manifest.json` references. Chrome will refuse to load
the extension if any is missing.

## 3. Daily use

- Upload current cookies: on a site whose login state you want to save, open
  the popup, enter a note (to distinguish accounts on the same site), and
  click "Upload current cookies". Uploading overwrites the old records under
  that note, then refreshes the cloud list.
- Sync to browser: click "Sync to browser", or the same button on a cloud
  record card. Cookies are written one by one and read back for
  verification; the result shows success count, failure reasons, and
  read-back confirmations.
- On open, the popup automatically fetches cloud records for the current
  domain.
- Advanced settings (collapsed): refresh the domain cache manually, or log
  out (clears only the password, keeps the project URL).

## 4. Cookie writing rules

The extension follows the Chrome extension API requirements:

- HostOnly cookies are written without a `domain` parameter; others with it.
- `__Host-` cookies must be Secure, path `/`, and carry no domain.
- `__Secure-` cookies must be Secure.
- SameSite=None cookies must be Secure.
- Session cookies get no `expirationDate`; expired cookies are skipped and
  counted in the result.
- Writes carry the current tab's `storeId` (multi-container / incognito).
- Every write checks `chrome.runtime.lastError` and the return value, and
  reads back to verify; failures are never reported as success.

## 5. Security notes

- Guard `S_PW` and `UUID`: anyone who has them can read the cloud cookies.
- Cookie values are stored in plaintext in D1; use only your own
  Cloudflare account.
- The extension never logs or displays cookie values; its background
  service only refreshes the domain list periodically.
- The password is kept in `chrome.storage.local`.

## 6. Files

- `worker.js`: Cloudflare Worker backend and admin panel.
- `schema.sql`: database schema reference (tables are auto-created).
- `extension/manifest.json`: extension manifest.
- `extension/popup.html`, `popup.css`, `popup.js`: popup UI and logic.
- `extension/background.js`: background service; refreshes the domain
  cache every 12 hours.

## Contact

Questions and feedback via the Telegram two-way bot: [@Drzo_Talk_Bot](https://t.me/Drzo_Talk_Bot)
(Messages are forwarded to me personally; never send passwords, tokens, or other secrets. Replies are best-effort.)

## Disclaimer

This project is not affiliated with Google or Cloudflare. Cookies are
login credentials: syncing them to the cloud carries inherent risk, and
you are responsible for securing your own Worker, D1 database, and
passwords. Use at your own risk; the author is not liable for account or
data loss.

## License

[MITNC-1.1](LICENSE) (MIT + No Capture License, source-available,
not an OSI open-source license).
