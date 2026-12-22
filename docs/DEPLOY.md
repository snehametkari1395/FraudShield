# Putting FraudShield online

Two ways to get a link reviewers can open. Both take about 10 minutes and need
your own account. Your API keys go into the host's secret settings, never into
the repository.

## Before you share the link

- **Create your Admin account first.** The first account on an empty database
  becomes Admin; everyone after that starts as Staff. Open the new site and
  sign up straight away, before you send the link to anyone.
- **Set AI limits.** If you add an API key, sign in as Admin and set a daily
  and monthly cost limit under Settings → Limits. The Assistant stops before
  calling a model once a limit is reached.
- **Use the sample data only.** Load it from the Guided tour or the Security
  dashboard. Don't upload real emails, invoices or personal data to a public
  demo.

## Option A: Render (app + PostgreSQL, recommended)

The repository has a blueprint, [render.yaml](../render.yaml). It builds the
Docker image, starts the Streamlit app and creates a PostgreSQL database.

1. Push the repository to GitHub.
2. In Render, choose **New → Blueprint** and pick the repository.
3. Render asks for the values marked `sync: false`: `ANTHROPIC_API_KEY`
   (or `OPENAI_API_KEY`), optionally `LANGSMITH_API_KEY`, and
   `FRAUDSHIELD_PUBLIC_URL` (the site's own address). Leave any you don't have
   empty: everything except the AI features works without them.
4. Wait for the first deploy, open the URL and create your Admin account.

Notes:

- Render's database URL starts with `postgres://`; FraudShield converts it to
  the psycopg driver automatically.
- The free plan sleeps after 15 minutes without visitors; the first visit
  after that takes about a minute.
- The free plan has no persistent disk. Data is in PostgreSQL and survives;
  the document search index is rebuilt when needed.
- Background workers (Celery, Redis) aren't part of the blueprint. Scheduled
  scans and alerts run only in the Docker Compose setup.

## Option B: Streamlit Community Cloud (app only, SQLite)

1. Go to share.streamlit.io, choose **Create app**, pick the repository and
   set the main file to `app/ui/streamlit_app.py`.
2. Under **Advanced settings → Secrets**, paste the keys you want, one per line
   (copy [.streamlit/secrets.toml.example](../.streamlit/secrets.toml.example)).
   Streamlit passes top-level secrets to the app as environment variables,
   which is where FraudShield reads them.
3. Deploy, open the URL and create your Admin account.

The app then uses a SQLite file on the host, which is wiped whenever the app
restarts or is redeployed. That is fine for a demo; add a `POSTGRES_URL`
secret (for example a free Neon or Supabase database) to keep data.

## Locally with Docker

See "With Docker and PostgreSQL" in the [README](../README.md).
