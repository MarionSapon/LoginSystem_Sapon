# Login System

This app serves its sign-in page and API from one Python server. Account records, password hashes, one-time recovery hashes, and sessions are stored in SQLite.

## Run locally

1. Install Python 3.9 or newer.
2. In this folder, run `py -3 server.py` on Windows (or `python3 server.py` on macOS/Linux).
3. Open `http://127.0.0.1:8000`.

The local database is created as `accounts.sqlite3`. Do not open `index.html` directly from File Explorer; use the server address.

## Deploy on Render

1. Push this project to a GitHub repository. Keep the repository private if you prefer, and make sure `accounts.sqlite3` is excluded by `.gitignore`.
2. In Render, create a **Web Service** and connect the GitHub repository.
3. Set the **Build Command** to `pip install -r requirements.txt` and the **Start Command** to `python server.py`.
4. For SQLite data to survive restarts and deploys, attach a persistent disk with mount path `/var/data`.
5. Add the environment variable `DATABASE_PATH` with value `/var/data/accounts.sqlite3`.
6. Deploy and open the HTTPS URL Render provides.

The server reads Render's `PORT` environment variable and binds to `0.0.0.0` when that variable exists. Render Free web services do not support persistent disks, so SQLite data on a free service can be lost when it restarts or redeploys. A persistent disk requires a paid service. See [Render's free service limits](https://render.com/docs/free) and [persistent disk guide](https://render.com/docs/disks).

This is a learning project using Python's built-in HTTP server. Before using real accounts publicly, move it to a production web framework/server and add protections such as login rate limits.
