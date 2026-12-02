from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse
import hashlib, hmac, json, secrets, sqlite3, time, re

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / 'accounts.sqlite3'
ITERATIONS = 310_000
EMAIL_RE = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')

def connect():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    return db

with connect() as db:
    db.execute('''CREATE TABLE IF NOT EXISTS users (
      email TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL,
      recovery_salt BLOB, recovery_hash BLOB, created_at INTEGER NOT NULL)''')
    db.execute('''CREATE TABLE IF NOT EXISTS sessions (
      token_hash BLOB PRIMARY KEY, email TEXT NOT NULL REFERENCES users(email), expires_at INTEGER NOT NULL)''')
    db.execute('CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)')

def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS, dklen=32)

def email_ok(email):
    return isinstance(email, str) and len(email) <= 254 and EMAIL_RE.fullmatch(email) is not None

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        print('%s - %s' % (self.address_string(), fmt % args))

    def end_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'")
        super().end_headers()

    def send_json(self, status, payload, cookie=None, clear_cookie=False):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if cookie:
            self.send_header('Set-Cookie', 'sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800' % cookie)
        elif clear_cookie:
            self.send_header('Set-Cookie', 'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        if self.headers.get_content_type() != 'application/json':
            raise ValueError('Send a JSON request.')
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('Invalid request size.')
        if length < 2 or length > 8192:
            raise ValueError('Invalid request size.')
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError('Invalid request data.')
        return data

    def session_user(self):
        cookie = self.headers.get('Cookie', '')
        token = next((part.strip()[4:] for part in cookie.split(';') if part.strip().startswith('sid=')), '')
        if not token:
            return None
        digest = hashlib.sha256(token.encode()).digest()
        with connect() as db:
            row = db.execute('SELECT email FROM sessions WHERE token_hash=? AND expires_at>?', (digest, int(time.time()))).fetchone()
        return row['email'] if row else None

    def do_GET(self):
        path = urlparse(self.path).path
        if path == '/api/me':
            email = self.session_user()
            return self.send_json(200, {'email': email} if email else {}, clear_cookie=not email)
        if path == '/favicon.ico':
            self.send_response(204)
            self.end_headers()
            return
        if path.startswith('/api/'):
            return self.send_json(404, {'error': 'Not found.'})
        if path == '/':
            path = '/index.html'
            self.path = path
        if path not in ('/index.html', '/style.css', '/script.js'):
            return self.send_error(404)
        return super().do_GET()

    def do_POST(self):
        if urlparse(self.path).path not in ('/api/signup', '/api/login', '/api/recover', '/api/logout'):
            return self.send_json(404, {'error': 'Not found.'})
        origin = self.headers.get('Origin')
        if origin and urlparse(origin).netloc != self.headers.get('Host'):
            return self.send_json(403, {'error': 'Request origin was not allowed.'})
        try:
            data = self.read_json()
            path = urlparse(self.path).path
            if path == '/api/signup':
                email = data.get('email', '').strip().lower()
                password = data.get('password', '')
                if not email_ok(email): return self.send_json(400, {'error': 'Enter a valid email address.'})
                if not isinstance(password, str) or len(password) < 12 or len(password) > 128: return self.send_json(400, {'error': 'Password must be 12 to 128 characters.'})
                salt, recovery_salt = secrets.token_bytes(16), secrets.token_bytes(16)
                recovery_code = secrets.token_hex(24).upper()
                with connect() as db:
                    try:
                        db.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)', (email, salt, password_hash(password, salt), recovery_salt, password_hash(recovery_code, recovery_salt), int(time.time())))
                    except sqlite3.IntegrityError:
                        return self.send_json(409, {'error': 'An account with that email already exists.'})
                return self.send_json(201, {'recoveryCode': recovery_code})
            if path == '/api/login':
                email = data.get('email', '').strip().lower()
                password = data.get('password', '')
                if not isinstance(password, str) or len(password) > 128: return self.send_json(400, {'error': 'Email or password is incorrect.'})
                with connect() as db:
                    user = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
                    salt = user['salt'] if user else bytes(16)
                    matched = hmac.compare_digest(password_hash(password, salt), user['password_hash'] if user else bytes(32))
                    if not user or not matched: return self.send_json(401, {'error': 'Email or password is incorrect.'})
                    token = secrets.token_urlsafe(32)
                    db.execute('INSERT INTO sessions VALUES (?, ?, ?)', (hashlib.sha256(token.encode()).digest(), email, int(time.time()) + 604800))
                    db.execute('DELETE FROM sessions WHERE expires_at<=?', (int(time.time()),))
                return self.send_json(200, {'email': email}, cookie=token)
            if path == '/api/recover':
                email = data.get('email', '').strip().lower()
                code = re.sub(r'\s+', '', data.get('code', '')).upper()
                password = data.get('password', '')
                if not isinstance(code, str) or not isinstance(password, str) or len(password) < 12 or len(password) > 128:
                    return self.send_json(400, {'error': 'Enter a valid recovery code and a password of at least 12 characters.'})
                with connect() as db:
                    user = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
                    salt = user['recovery_salt'] if user and user['recovery_salt'] else bytes(16)
                    wanted = user['recovery_hash'] if user and user['recovery_hash'] else bytes(32)
                    matched = hmac.compare_digest(password_hash(code, salt), wanted)
                    if not user or not user['recovery_hash'] or not matched:
                        return self.send_json(400, {'error': 'Email or recovery code is incorrect, or the code has already been used.'})
                    new_salt = secrets.token_bytes(16)
                    db.execute('UPDATE users SET salt=?, password_hash=?, recovery_salt=NULL, recovery_hash=NULL WHERE email=?', (new_salt, password_hash(password, new_salt), email))
                    db.execute('DELETE FROM sessions WHERE email=?', (email,))
                return self.send_json(200, {'ok': True})
            if path == '/api/logout':
                cookie = self.headers.get('Cookie', '')
                token = next((part.strip()[4:] for part in cookie.split(';') if part.strip().startswith('sid=')), '')
                if token:
                    with connect() as db: db.execute('DELETE FROM sessions WHERE token_hash=?', (hashlib.sha256(token.encode()).digest(),))
                return self.send_json(200, {'ok': True}, clear_cookie=True)
        except (ValueError, json.JSONDecodeError, AttributeError, TypeError):
            return self.send_json(400, {'error': 'Invalid request data.'})
        except Exception:
            return self.send_json(500, {'error': 'The server could not complete that request.'})

if __name__ == '__main__':
    print('Login system: http://127.0.0.1:8000 (Ctrl+C to stop)')
    ThreadingHTTPServer(('127.0.0.1', 8000), Handler).serve_forever()







