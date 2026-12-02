import hashlib
import hmac
import json
import os
import re
import secrets
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

import psycopg
from psycopg.rows import dict_row
from psycopg.errors import UniqueViolation

ITERATIONS = 310_000
EMAIL_RE = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')

class APIError(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message

class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload, cookie=None, clear_cookie=False):
        body = json.dumps(payload).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        if cookie:
            self.send_header('Set-Cookie', 'sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800' % cookie)
        elif clear_cookie:
            self.send_header('Set-Cookie', 'sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        if self.headers.get_content_type() != 'application/json':
            raise APIError(400, 'Send a JSON request.')
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise APIError(400, 'Invalid request size.')
        if length < 2 or length > 8192:
            raise APIError(400, 'Invalid request size.')
        try:
            data = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise APIError(400, 'Invalid request data.')
        if not isinstance(data, dict):
            raise APIError(400, 'Invalid request data.')
        return data

    def origin_allowed(self):
        origin = self.headers.get('Origin')
        return not origin or urlsplit(origin).netloc == self.headers.get('Host')

    def method_not_allowed(self):
        self.send_json(405, {'error': 'Method not allowed.'})

    def log_message(self, fmt, *args):
        print('%s - %s' % (self.address_string(), fmt % args))

def db_connection():
    url = os.environ.get('DATABASE_URL')
    if not url:
        raise RuntimeError('DATABASE_URL is not configured.')
    conn = psycopg.connect(url, row_factory=dict_row, connect_timeout=8)
    conn.execute('''CREATE TABLE IF NOT EXISTS users (
        email TEXT PRIMARY KEY,
        salt BYTEA NOT NULL,
        password_hash BYTEA NOT NULL,
        recovery_salt BYTEA,
        recovery_hash BYTEA,
        created_at BIGINT NOT NULL
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS sessions (
        token_hash BYTEA PRIMARY KEY,
        email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
        expires_at BIGINT NOT NULL
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)')
    return conn

def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS, dklen=32)

def valid_email(email):
    return isinstance(email, str) and len(email) <= 254 and EMAIL_RE.fullmatch(email) is not None

def email_from(handler):
    cookie = SimpleCookie()
    try:
        cookie.load(handler.headers.get('Cookie', ''))
        token = cookie['sid'].value if 'sid' in cookie else ''
    except Exception:
        token = ''
    if not token:
        return None
    digest = hashlib.sha256(token.encode('utf-8')).digest()
    with db_connection() as conn:
        row = conn.execute('SELECT email FROM sessions WHERE token_hash=%s AND expires_at>%s', (digest, int(time.time()))).fetchone()
        return row['email'] if row else None

def post(handler, operation):
    if not handler.origin_allowed():
        return handler.send_json(403, {'error': 'Request origin was not allowed.'})
    try:
        status, payload, cookie, clear_cookie = operation(handler, handler.read_json())
        handler.send_json(status, payload, cookie=cookie, clear_cookie=clear_cookie)
    except APIError as error:
        handler.send_json(error.status, {'error': error.message})
    except Exception as error:
        print('API request failed: %s' % type(error).__name__)
        handler.send_json(500, {'error': 'The server could not complete that request.'})

def signup(_handler, data):
    raw_email = data.get('email', '')
    email = raw_email.strip().lower() if isinstance(raw_email, str) else ''
    password = data.get('password', '')
    if not valid_email(email):
        raise APIError(400, 'Enter a valid email address.')
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise APIError(400, 'Password must be 12 to 128 characters.')
    salt, recovery_salt = secrets.token_bytes(16), secrets.token_bytes(16)
    recovery_code = secrets.token_hex(24).upper()
    try:
        with db_connection() as conn:
            conn.execute('INSERT INTO users (email, salt, password_hash, recovery_salt, recovery_hash, created_at) VALUES (%s, %s, %s, %s, %s, %s)',
                         (email, salt, password_hash(password, salt), recovery_salt, password_hash(recovery_code, recovery_salt), int(time.time())))
    except UniqueViolation:
        raise APIError(409, 'An account with that email already exists.')
    return 201, {'recoveryCode': recovery_code}, None, False

def login(_handler, data):
    raw_email = data.get('email', '')
    email = raw_email.strip().lower() if isinstance(raw_email, str) else ''
    password = data.get('password', '')
    if not isinstance(password, str) or len(password) > 128:
        raise APIError(401, 'Email or password is incorrect.')
    with db_connection() as conn:
        user = conn.execute('SELECT * FROM users WHERE email=%s', (email,)).fetchone()
        salt = bytes(user['salt']) if user else bytes(16)
        actual = password_hash(password, salt)
        matches = hmac.compare_digest(actual, bytes(user['password_hash']) if user else bytes(32))
        if not user or not matches:
            raise APIError(401, 'Email or password is incorrect.')
        token = secrets.token_urlsafe(32)
        conn.execute('INSERT INTO sessions (token_hash, email, expires_at) VALUES (%s, %s, %s)',
                     (hashlib.sha256(token.encode('utf-8')).digest(), email, int(time.time()) + 604800))
        conn.execute('DELETE FROM sessions WHERE expires_at<=%s', (int(time.time()),))
    return 200, {'email': email}, token, False

def recover(_handler, data):
    raw_email = data.get('email', '')
    email = raw_email.strip().lower() if isinstance(raw_email, str) else ''
    raw_code = data.get('code', '')
    code = re.sub(r'\s+', '', raw_code).upper() if isinstance(raw_code, str) else ''
    password = data.get('password', '')
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise APIError(400, 'Enter a valid recovery code and a password of at least 12 characters.')
    with db_connection() as conn:
        user = conn.execute('SELECT * FROM users WHERE email=%s FOR UPDATE', (email,)).fetchone()
        salt = bytes(user['recovery_salt']) if user and user['recovery_salt'] else bytes(16)
        wanted = bytes(user['recovery_hash']) if user and user['recovery_hash'] else bytes(32)
        matches = hmac.compare_digest(password_hash(code, salt), wanted)
        if not user or not user['recovery_hash'] or not matches:
            raise APIError(400, 'Email or recovery code is incorrect, or the code has already been used.')
        new_salt = secrets.token_bytes(16)
        conn.execute('UPDATE users SET salt=%s, password_hash=%s, recovery_salt=NULL, recovery_hash=NULL WHERE email=%s',
                     (new_salt, password_hash(password, new_salt), email))
        conn.execute('DELETE FROM sessions WHERE email=%s', (email,))
    return 200, {'ok': True}, None, False

def logout(handler, _data):
    email = email_from(handler)
    if email:
        cookie = SimpleCookie()
        cookie.load(handler.headers.get('Cookie', ''))
        token = cookie['sid'].value if 'sid' in cookie else ''
        with db_connection() as conn:
            conn.execute('DELETE FROM sessions WHERE token_hash=%s', (hashlib.sha256(token.encode('utf-8')).digest(),))
    return 200, {'ok': True}, None, True

def current_user(handler):
    try:
        email = email_from(handler)
        handler.send_json(200, {'email': email} if email else {}, clear_cookie=not email)
    except Exception as error:
        print('Session lookup failed: %s' % type(error).__name__)
        handler.send_json(500, {'error': 'The server could not check your session.'})
