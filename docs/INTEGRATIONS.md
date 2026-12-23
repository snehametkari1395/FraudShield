# Integrations: setup guide

FraudShield works without any of these. Each one switches on when its setup
is done, and Admin → Integrations shows what's ready.

## 1. "Report scam" button in Outlook

Staff open an email, click **Report scam**, and see a plain answer in a side
panel. The email is read, never clicked or changed.

1. In `.env`, set a long random `FRAUDSHIELD_API_KEY` (this is the
   "connection key" staff enter once).
2. Outlook needs an **https** address for the API. For a demo, run a tunnel:
   `cloudflared tunnel --url http://localhost:8000`, then set
   `FRAUDSHIELD_PUBLIC_URL` to the https address it prints and restart the API.
3. Download the manifest from `https://<your-address>/addin/outlook/manifest.xml`
   (or with the button on the Integrations page).
4. In Outlook on the web: **Get Add-ins → My add-ins → Add a custom add-in →
   Add from file**, and choose the manifest. Organisations deploy it to
   everyone through the Microsoft 365 admin centre instead.
5. Open any email → **Report scam** → enter the connection key once.

Files: `integrations/outlook_addin/` (task pane, script, icons, manifest
template) and `app/api/addins.py` (the API side).

## 2. "Report this email" in Gmail

1. Steps 1–2 above (key and https address).
2. Go to <https://script.google.com>, create a project, and copy in
   `integrations/gmail_addon/Code.gs` and `appsscript.json` (turn on
   "Show appsscript.json" in Project Settings). Replace
   `YOUR-FRAUDSHIELD-SERVER.example` with your https address.
3. Project Settings → Script properties: `FRAUDSHIELD_URL` (your https
   address, no trailing slash) and `FRAUDSHIELD_KEY` (the API key).
4. Deploy → Test deployments → Gmail add-on → Install. Open Gmail and an
   email; the FraudShield icon appears in the right side panel.

## 3. Scan my Gmail (personal mode)

People check their **own** inbox. FraudShield asks only to *read* mail, and
email text is checked by FraudShield's code rules, never sent to an AI.
Results stay in personal mode and never reach the organisation's statistics.

1. In <https://console.cloud.google.com>: create a project, enable the **Gmail
   API**, set up the OAuth consent screen (add yourself as a test user), and
   create an OAuth client ID of type **Desktop app**.
2. Download its JSON and save it as `gmail-client.json` in the project folder
   (or set `FRAUDSHIELD_GMAIL_CLIENT_FILE`). It's in `.gitignore`.
3. In FraudShield, switch to **Personal** → **Scan my Gmail** → **Connect
   Gmail**, and allow access in the browser tab that opens.

Tokens are kept per user in `fraudshield-gmail/` (also in `.gitignore`).
"Disconnect Gmail" deletes the token; remove FraudShield under your Google
account's third-party access to revoke it fully.

## 4. Sign in with Google or Microsoft

Uses Streamlit's built-in login. Signing in never creates an account or gives
a role: an Admin links each person's work email under **Users & roles**
(the "Sign-in email" column). Unknown or deactivated emails are refused.
Password sign-in keeps working alongside.

Create `.streamlit/secrets.toml` (it's in `.gitignore`):

```toml
[auth]
redirect_uri = "http://localhost:8501/oauth2callback"
cookie_secret = "a-long-random-string"

[auth.google]
client_id = "...apps.googleusercontent.com"
client_secret = "..."
server_metadata_url = "https://accounts.google.com/.well-known/openid-configuration"

[auth.microsoft]
client_id = "..."
client_secret = "..."
server_metadata_url = "https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration"
```

- Google: OAuth client of type **Web application** with the redirect URI above.
- Microsoft: an app registration in Microsoft Entra ID with a **Web**
  redirect URI and a client secret.

The sign-in provider handles passwords and MFA for these accounts, so
FraudShield's own authenticator code isn't asked for again.

## 5. Public threat feeds

Lists of known scam and malware links. Every checked message is compared with
them: an exact link match adds 60 points, the same website 40, except on
shared sites like Google Docs or GitHub, where only the exact link counts.

- **OpenPhish**: free, no account.
- **URLhaus**: free, but needs an Auth-Key from <https://auth.abuse.ch/>
  (since October 2026) in `URLHAUS_API_KEY`.

Update them with **Update feeds now** on Threat intel → Threat feeds. With the
background worker (Redis + Celery) running, they update every 6 hours.

## 6. Microsoft 365 mailbox scan (organisation)

Checks new inbox mail in staff mailboxes, read-only, and files each result
under the person's department from Microsoft Entra ID.

1. In the Entra admin centre: **App registrations → New registration**
   ("FraudShield mail scan", single tenant, no redirect URI).
2. **API permissions → Add → Microsoft Graph → Application permissions**:
   `Mail.Read` and `User.Read.All`. Press **Grant admin consent**.
3. **Certificates & secrets → New client secret**. Copy the value.
4. In `.env`: `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET`, and
   `M365_MAILBOXES` (comma-separated addresses; empty = every mailbox).
5. Strongly recommended: limit the app to those mailboxes in Exchange too:
   `New-ApplicationAccessPolicy -AppId <client id> -PolicyScopeGroupId
   fraudshield-scan@yourhospital.example -AccessRight RestrictAccess`.
6. Tell staff that incoming mail is checked for scams (works council / data
   protection officer as your rules require).

Run it with **Scan mailboxes now** on Integrations. With the background worker
it runs every 30 minutes. FraudShield never sends, moves or deletes mail.

## 6b. Google Workspace mailbox scan (organisation)

The same as Microsoft 365, for hospitals on Google Workspace. Read-only; each
result is filed under the person's department from the Google directory.

1. In Google Cloud: create a project, enable the **Gmail API** and the
   **Admin SDK API**, then create a **service account** and download its JSON
   key. Name the file so it contains `service-account` (git ignores it).
2. In the Workspace Admin console: **Security → Access and data control → API
   controls → Domain-wide delegation → Add new**. Enter the service account's
   client ID and these two scopes:
   `https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/admin.directory.user.readonly`
3. In `.env`: `GOOGLE_WORKSPACE_SERVICE_ACCOUNT_FILE` (path to the key),
   `GOOGLE_WORKSPACE_ADMIN` (an admin address, used only to read the staff
   list) and `GOOGLE_WORKSPACE_MAILBOXES` (comma-separated; empty = everyone).
4. Tell staff that incoming mail is checked for scams.

Run it with **Scan mailboxes now** on Integrations; with the background worker
it runs every 30 minutes together with Microsoft 365.

## 7. Telegram bot

1. In Telegram, message **@BotFather**, send `/newbot`, copy the token.
2. In `.env`: `TELEGRAM_BOT_TOKEN=<token>`.
3. Start it: `.venv\Scripts\python.exe -m app.telegram_bot`.
4. Each person messages the bot once; it replies with their Telegram ID.
   Add the IDs to `TELEGRAM_ALLOWED_USERS` (comma-separated), restart the bot.

Staff then forward a suspicious message to the bot and get a plain answer.
The report appears under "Reported via Telegram".

## 8. Webhook

Set `FRAUDSHIELD_WEBHOOK_URL` and `FRAUDSHIELD_WEBHOOK_SECRET`. FraudShield
POSTs JSON for `report.flagged` (Malicious or Suspicious, never personal
checks), `incident.created`, and `test` (button on Integrations). Events carry
the verdict, score, scam type, department, sender domain and a shortened
subject, never the email text or links.

Check each call: `X-FraudShield-Signature` is `sha256=` + HMAC-SHA256 of
`<X-FraudShield-Timestamp>.<body>` with your secret. Reject old timestamps.
Failed calls are retried twice.

## 9. Attachment check

Built in; nothing to set up. Attachments in uploaded `.eml` files are read
without opening or running them: Office macros, templates loaded from the
internet, PDF scripts and launch commands, zips containing programs or locked
with a password, HTML login pages and programs named like documents. It is a
static check, not a sandbox.

**Optional: VirusTotal.** With a free key from <https://www.virustotal.com>
in `VIRUSTOTAL_API_KEY`, each attachment's SHA-256 fingerprint (never the file)
is looked up. 3 or more antivirus engines flagging it adds 70 points ("Known
harmful file"); 1–2 adds 25. At most 3 lookups per message; answers are
remembered for an hour (the free key allows about 4 lookups a minute). A new,
never-seen file shows as unknown. Test and evaluation runs never look up.

## What hasn't been tested live

The Gmail scan was run once against a real inbox on 23 December 2026: sign-in, read-only access and
scanning 20 emails worked. It runs only where the browser is on the same computer as FraudShield, so
not on the hosted demo.

The Outlook add-in, Gmail add-on, Microsoft 365 and Google Workspace scans, Telegram bot
and Google/Microsoft sign-in were tested with automated tests and fakes, not
against real Microsoft, Google or Telegram accounts, because that needs your
own accounts and keys. The Outlook panel was also run for real in a browser
against a local server with a pretend Outlook, and the webhook was received
and its signature checked by a local test receiver. OpenPhish was downloaded
for real.
