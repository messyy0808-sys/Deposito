"""NOIR FILES — çekirdek: veritabanı, parola, oturum, CSRF, hız sınırı, denetim."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("NOIR_DATA_DIR") or (BASE / "data"))
STORAGE = Path(os.environ.get("NOIR_STORAGE_DIR") or (DATA / "storage"))
AVATARS = Path(os.environ.get("NOIR_AVATAR_DIR") or (DATA / "avatars"))
OUTBOX = DATA / "outbox"
for _p in (DATA, STORAGE, AVATARS, OUTBOX):
    _p.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA / "noir.db"
SECRET_PATH = DATA / "secret.key"

PERMS = [
    ("files.view", "Dosya görüntüleme", "Listeleme ve önizleme"),
    ("files.download", "Dosya indirme", "Yerel cihaza indirme"),
    ("files.create", "Dosya oluşturma", "Yeni dosya ve içe aktarma"),
    ("files.edit", "Dosya düzenleme", "İçerik düzenleme ve yıldızlama"),
    ("files.rename", "Yeniden adlandırma", "Ad değiştirme"),
    ("files.move", "Dosya taşıma", "Konum değiştirme"),
    ("files.copy", "Dosya kopyalama", "Çoğaltma"),
    ("files.delete", "Dosya silme", "Dosyaları kalıcı silme"),
    ("folders.create", "Klasör oluşturma", "Yeni klasör açma"),
    ("folders.manage", "Klasör yönetimi", "Klasör ve içerik silme"),
]
PERM_KEYS = [p[0] for p in PERMS]
STATUSES = ("PENDING_APPROVAL", "APPROVED", "REJECTED", "SUSPENDED")

IDLE_MS = int(os.environ.get("NOIR_IDLE_MIN", "60")) * 60_000
ABS_MS = int(os.environ.get("NOIR_ABS_DAYS", "7")) * 86_400_000
LOCK_MS = 15 * 60_000
MAX_FAIL = 5
EDIT_CAP = 2 * 1024 * 1024
UPLOAD_MAX = int(os.environ.get("NOIR_UPLOAD_MB", "100")) * 1024 * 1024
AVATAR_MAX = 5 * 1024 * 1024
AVATAR_SIZE = 256
COOKIE_SECURE = os.environ.get("NOIR_COOKIE_SECURE", "0") == "1"
DEV_OUTBOX = os.environ.get("NOIR_DEV_OUTBOX", "1") == "1"
APP_URL = os.environ.get("NOIR_APP_URL", "http://localhost:8080")

SID = "noir_sid"
CSRF = "noir_csrf"
SCRYPT_N = 32768

TEXT_EXT = {
    "txt", "md", "markdown", "json", "js", "mjs", "ts", "css", "html", "htm", "xml",
    "csv", "yml", "yaml", "py", "sh", "ini", "log", "svg", "sql", "toml", "c", "cpp",
    "h", "java", "rs", "go", "rb", "php",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('ADMIN','USER')),
  status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL'
    CHECK (status IN ('PENDING_APPROVAL','APPROVED','REJECTED','SUSPENDED')),
  display_name TEXT NOT NULL DEFAULT '',
  bio TEXT NOT NULL DEFAULT '',
  avatar_key TEXT,
  avatar_updated_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  approved_at INTEGER,
  last_login_at INTEGER,
  password_changed_at INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  reject_reason TEXT
);
/* TEK ADMIN GARANTİSİ: role='ADMIN' olan en fazla bir satır olabilir. */
CREATE UNIQUE INDEX IF NOT EXISTS ux_single_admin ON users(role) WHERE role = 'ADMIN';

CREATE TABLE IF NOT EXISTS permissions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  granted_by TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (user_id, key)
);
CREATE INDEX IF NOT EXISTS ix_perm_user ON permissions(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  ip TEXT,
  ua TEXT
);
CREATE INDEX IF NOT EXISTS ix_sess_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS resets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  parent_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('file','folder')),
  storage_key TEXT,
  name TEXT NOT NULL,
  mime TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  starred INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_files_owner_parent ON files(owner_id, parent_id);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id TEXT,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  result TEXT NOT NULL CHECK (result IN ('ok','fail','allow','deny','info')),
  meta TEXT,
  ip TEXT,
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS ix_audit_actor ON audit(actor_id);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def now() -> int:
    return int(time.time() * 1000)


def uid() -> str:
    return str(uuid.uuid4())


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=20, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=20000")
    return con


def init_db() -> None:
    con = connect()
    try:
        con.executescript(SCHEMA)
    finally:
        con.close()


@contextmanager
def tx(con):
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise


def load_secret() -> bytes:
    if SECRET_PATH.exists():
        return SECRET_PATH.read_bytes()
    s = secrets.token_bytes(48)
    SECRET_PATH.write_bytes(s)
    try:
        os.chmod(SECRET_PATH, 0o600)
    except OSError:
        pass
    return s


def audit(con, actor_id, action, target_type=None, target_id=None, result="ok", meta=None, ip=None):
    con.execute(
        "INSERT INTO audit (actor_id,action,target_type,target_id,result,meta,ip,ts) VALUES (?,?,?,?,?,?,?,?)",
        (actor_id, action, target_type, target_id, result, json.dumps(meta, ensure_ascii=False) if meta else None, ip, now()),
    )


# ---------- parola ----------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=SCRYPT_N, r=8, p=1, dklen=64, maxmem=64 * 1024 * 1024)
    return f"scrypt${SCRYPT_N}$8$1${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        alg, n, r, p, salt_hex, hash_hex = stored.split("$")
        if alg != "scrypt":
            return False
        expected = bytes.fromhex(hash_hex)
        actual = hashlib.scrypt(
            pw.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p),
            dklen=len(expected), maxmem=64 * 1024 * 1024,
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def password_policy(pw) -> str | None:
    if not isinstance(pw, str) or len(pw) < 10:
        return "Parola en az 10 karakter olmalı."
    if len(pw) > 128:
        return "Parola en fazla 128 karakter olabilir."
    if not re.search(r"[a-zA-ZğüşöçıİĞÜŞÖÇ]", pw) or not re.search(r"\d", pw):
        return "Parola harf ve rakam içermeli."
    return None


def valid_username(v) -> tuple[str | None, str | None]:
    u = str(v or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{3,32}", u):
        return None, "Kullanıcı adı 3-32 karakter; harf, rakam, nokta, tire, alt çizgi."
    return u, None


def valid_email(v) -> tuple[str | None, str | None]:
    e = str(v or "").strip().lower()
    if len(e) > 160 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", e):
        return None, "Geçerli bir e-posta girin."
    return e, None


def valid_name(v) -> tuple[str | None, str | None]:
    n = re.sub(r"\s+", " ", str(v or "").strip())
    if not n:
        return None, "İsim boş olamaz."
    if len(n) > 120:
        return None, "İsim en fazla 120 karakter olabilir."
    if re.search(r'[\\/:*?"<>|\x00-\x1f]', n):
        return None, 'Şu karakterler kullanılamaz: \\ / : * ? " < > |'
    if n in (".", "..") or n.endswith((".", " ")):
        return None, "Bu isim kullanılamaz."
    return n, None


# ---------- token / csrf ----------
def new_token() -> str:
    return secrets.token_urlsafe(32)


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def csrf_value(secret: bytes) -> str:
    t = secrets.token_urlsafe(32)
    sig = hmac.new(secret, t.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{t}.{sig}"


def csrf_valid(value: str | None, secret: bytes) -> bool:
    if not value or "." not in value:
        return False
    t, sig = value.rsplit(".", 1)
    expected = hmac.new(secret, t.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


# ---------- hız sınırı ----------
def rate_limit(con, key: str, maximum: int, window_ms: int) -> int | None:
    t = now()
    row = con.execute("SELECT * FROM rate_limits WHERE key=?", (key,)).fetchone()
    if row is None or t - row["window_start"] >= window_ms:
        con.execute(
            "INSERT INTO rate_limits (key,window_start,count) VALUES (?,?,1) "
            "ON CONFLICT(key) DO UPDATE SET window_start=excluded.window_start, count=1",
            (key, t),
        )
        return None
    if row["count"] >= maximum:
        return max(1, (row["window_start"] + window_ms - t) // 1000)
    con.execute("UPDATE rate_limits SET count=count+1 WHERE key=?", (key,))
    return None


def ext_of(name: str) -> str:
    i = name.rfind(".")
    return name[i + 1:].lower() if i > 0 else ""


MIME_MAP = {
    "txt": "text/plain", "md": "text/markdown", "json": "application/json", "js": "text/javascript",
    "css": "text/css", "html": "text/html", "csv": "text/csv", "svg": "image/svg+xml",
    "pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
    "gif": "image/gif", "webp": "image/webp", "mp4": "video/mp4", "webm": "video/webm",
    "mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg", "zip": "application/zip",
}


def mime_of(name: str) -> str:
    return MIME_MAP.get(ext_of(name), "application/octet-stream")
