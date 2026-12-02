# Login System

This app serves its sign-in page and API from one Python server. Account records, password hashes, one-time recovery hashes, and sessions are stored in `accounts.sqlite3` beside `server.py`.

## Run locally

1. Install Python 3.9 or newer.
2. In this folder, run `py -3 server.py` on Windows (or `python3 server.py` on macOS/Linux).
3. Open `http://127.0.0.1:8000`.

Keep the server running while using the app. The database file is created automatically. Do not open `index.html` directly from File Explorer; use the server address. To make this available to other people, deploy the server behind HTTPS and use persistent private storage for the SQLite file. The development server binds only to this computer.
