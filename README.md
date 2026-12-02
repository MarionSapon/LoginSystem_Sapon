# Login System

This project supports local development and Vercel deployment.

- Locally, `local_server.py` stores accounts in `accounts.sqlite3`.
- On Vercel, Python Functions in `api/` store accounts and sessions in a Neon Postgres database configured with `DATABASE_URL`.

Passwords and one-time recovery codes are stored as salted PBKDF2 hashes. The recovery code is shown only once after account creation.

## Run locally

1. Install Python 3.9 or newer.
2. Run `py -3 local_server.py` on Windows (or `python3 local_server.py` on macOS/Linux).
3. Open `http://127.0.0.1:8000`.

The local SQLite database is created automatically. Do not open `index.html` directly from File Explorer; use the server address.

## Deploy on Vercel

1. Create a Neon Postgres project and copy its **pooled connection string**. Keep this string private.
2. Import the GitHub repository `LoginSystem_Sapon` into Vercel. Select the project root as the root directory. Vercel uses the Python functions in `api/` and serves the root HTML, CSS, and JavaScript files.
3. In Vercel project settings, add the environment variable `DATABASE_URL` with the Neon connection string. Set it for Production and Preview if you use preview deployments.
4. Deploy. The database tables are created automatically when an API function first runs.

The deployed Neon database starts empty; users in your local `accounts.sqlite3` are not copied. After code changes, commit and push to GitHub to trigger a new deployment.

Vercel's Python runtime is currently in beta, and its free Hobby plan is for personal, non-commercial projects. Vercel Functions have a read-only filesystem apart from temporary storage, so the deployed version uses Neon instead of SQLite. See [Vercel Python runtime](https://vercel.com/docs/functions/runtimes/python), [Vercel filesystem limits](https://vercel.com/docs/functions/runtimes), and [Hobby plan details](https://vercel.com/docs/plans/hobby).

This is a learning project. Use test accounts, not real passwords or sensitive personal information.

