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

## Not built yet

Telegram bot and outgoing webhook: shown as "Coming soon".

## What hasn't been tested live

The Outlook add-in, the Gmail add-on, Gmail scanning and Google/Microsoft
sign-in were tested with automated tests and fakes, not against real
Microsoft or Google accounts, because that needs your own accounts and keys.
OpenPhish was downloaded for real.
