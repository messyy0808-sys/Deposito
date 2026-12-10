"""NOIR FILES — Flask backend. Tek admin, onay akışı, RBAC, dosya izinleri, profil görseli."""
from __future__ import annotations

import io
import json
import os
import secrets
import shutil
import smtplib
import sqlite3
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, send_file
from PIL import Image, ImageOps
from werkzeug.exceptions import RequestEntityTooLarge

import noir_core as C

Image.MAX_IMAGE_PIXELS = 20_000_000  # decompression bomb guard
ALLOWED_IMG = {"PNG", "JPEG", "WEBP", "GIF", "BMP"}

C.init_db()
SECRET = C.load_secret()

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config["MAX_CONTENT_LENGTH"] = max(C.UPLOAD_MAX, C.AVATAR_MAX) + 8 * 1024 * 1024
app.config["JSON_SORT_KEYS"] = False


# ══════════════ altyapı ══════════════
class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def db():
    if "db" not in g:
        g.db = C.connect()
    return g.db


@app.teardown_appcontext
def _close(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


@app.errorhandler(ApiError)
def _api_err(e):
    return jsonify(error={"code": e.code, "message": e.message}), e.status


@app.errorhandler(RequestEntityTooLarge)
def _too_large(_e):
    return jsonify(error={"code": "TOO_LARGE", "message": "Yüklenen veri çok büyük."}), 413


@app.errorhandler(404)
def _nf(_e):
    if request.path.startswith("/api/"):
        return jsonify(error={"code": "NOT_FOUND", "message": "Uç nokta bulunamadı."}), 404
    return render_template("index.html")


@app.errorhandler(Exception)
def _boom(e):
    app.logger.exception("Beklenmeyen hata")
    return jsonify(error={"code": "INTERNAL", "message": "Sunucu hatası oluştu."}), 500


@app.after_request
def _headers(res):
    res.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' blob: data:; media-src 'self' blob:; frame-src 'self' blob:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["X-Frame-Options"] = "DENY"
    res.headers["Referrer-Policy"] = "no-referrer"
    res.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/"):
        res.headers["Cache-Control"] = "no-store"
    return res


def body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def client_ip() -> str:
    return (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")[:64]


def set_cookie(res, name, value, http_only, max_age_ms):
    res.set_cookie(
        name, value, max_age=max(0, int(max_age_ms / 1000)), httponly=http_only,
        samesite="Lax", secure=C.COOKIE_SECURE, path="/",
    )
    return res


def csrf_guard():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    cookie = request.cookies.get(C.CSRF)
    header = request.headers.get("X-CSRF-Token")
    if not cookie or not header or header != cookie or not C.csrf_valid(cookie, SECRET):
        raise ApiError(403, "CSRF_INVALID", "CSRF doğrulaması başarısız. Sayfayı yenileyip tekrar deneyin.")


def resolve_session():
    tok = request.cookies.get(C.SID)
    if not tok:
        return None
    con = db()
    s = con.execute("SELECT * FROM sessions WHERE id=?", (C.sha256(tok),)).fetchone()
    t = C.now()
    if not s or s["revoked"] or s["expires_at"] <= t or s["absolute_expires_at"] <= t:
        return None
    u = con.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
    if not u:
        return None
    renewed = None
    if s["expires_at"] - t < C.IDLE_MS / 2:
        nxt = min(t + C.IDLE_MS, s["absolute_expires_at"])
        con.execute("UPDATE sessions SET expires_at=?, last_seen=? WHERE id=?", (nxt, t, s["id"]))
        renewed = (tok, nxt - t)
    elif t - s["last_seen"] > 60_000:
        con.execute("UPDATE sessions SET last_seen=? WHERE id=?", (t, s["id"]))
    return u, s, renewed


def attach_session(res):
    ctx = getattr(g, "session_ctx", None)
    if ctx and ctx[2]:
        tok, age = ctx[2]
        set_cookie(res, C.SID, tok, True, age)
    return res


def require_auth(allow_pending=False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            csrf_guard()
            ctx = resolve_session()
            if not ctx:
                raise ApiError(401, "AUTH_REQUIRED", "Oturum gerekli.")
            u, s, renewed = ctx
            g.user, g.sess, g.session_ctx = u, s, ctx
            if not allow_pending and u["status"] != "APPROVED":
                C.audit(db(), u["id"], "access.blocked", "account", u["id"], "deny",
                        {"status": u["status"], "path": request.path}, client_ip())
                raise ApiError(403, "ACCOUNT_" + u["status"], "Hesap durumu bu işlem için uygun değil.")
            res = fn(*a, **kw)
            return attach_session(res if hasattr(res, "headers") else jsonify(res))
        return wrapper
    return deco


def require_admin(fn):
    @wraps(fn)
    @require_auth()
    def wrapper(*a, **kw):
        if g.user["role"] != "ADMIN":
            C.audit(db(), g.user["id"], "admin.denied", "route", request.path, "deny", None, client_ip())
            raise ApiError(403, "ADMIN_REQUIRED", "Bu işlem için yönetici yetkisi gerekli.")
        return fn(*a, **kw)
    return wrapper


def require_perm(key):
    def deco(fn):
        @wraps(fn)
        @require_auth()
        def wrapper(*a, **kw):
            if g.user["role"] != "ADMIN":
                has = db().execute("SELECT 1 FROM permissions WHERE user_id=? AND key=?", (g.user["id"], key)).fetchone()
                if not has:
                    C.audit(db(), g.user["id"], "permission.denied", "permission", key, "deny", None, client_ip())
                    raise ApiError(403, "PERMISSION_DENIED", f"Bu işlem için izniniz yok ({key}).")
            return fn(*a, **kw)
        return wrapper
    return deco


def limit(name, maximum, window_ms, by_email=False):
    suffix = ""
    if by_email:
        suffix = ":" + str(body().get("email", "")).strip().lower()[:120]
    wait = C.rate_limit(db(), f"{name}:{client_ip()}{suffix}", maximum, window_ms)
    if wait:
        raise ApiError(429, "RATE_LIMITED", f"Çok fazla deneme. {wait} saniye sonra tekrar deneyin.")


# ---------- serileştirme ----------
def perm_keys(user_id):
    return [r["key"] for r in db().execute("SELECT key FROM permissions WHERE user_id=? ORDER BY key", (user_id,))]


def pub_user(u, self_view=False):
    out = {
        "id": u["id"], "username": u["username"], "role": u["role"], "status": u["status"],
        "displayName": u["display_name"] or u["username"], "bio": u["bio"],
        "avatarUrl": f"/api/avatar/{u['id']}?v={u['avatar_updated_at']}" if u["avatar_key"] else None,
        "createdAt": u["created_at"],
    }
    if self_view or (g.get("user") and g.user["role"] == "ADMIN"):
        out.update(email=u["email"], approvedAt=u["approved_at"], lastLoginAt=u["last_login_at"],
                   rejectReason=u["reject_reason"])
    return out


def file_row(f):
    return {
        "id": f["id"], "ownerId": f["owner_id"], "parentId": f["parent_id"], "kind": f["kind"],
        "name": f["name"], "mime": f["mime"], "size": f["size"], "starred": bool(f["starred"]),
        "createdAt": f["created_at"], "updatedAt": f["updated_at"],
    }


def audit_row(r):
    return {
        "id": r["id"], "actorId": r["actor_id"], "actorName": r["actor_name"] if "actor_name" in r.keys() else None,
        "action": r["action"], "targetType": r["target_type"], "targetId": r["target_id"],
        "result": r["result"], "meta": json.loads(r["meta"]) if r["meta"] else None,
        "ip": r["ip"], "ts": r["ts"],
    }


# ---------- dosya yardımcıları ----------
def sibling_clash(owner, parent, name, exclude=None):
    return db().execute(
        "SELECT id FROM files WHERE owner_id=? AND parent_id IS ? AND lower(name)=? AND id IS NOT ?",
        (owner, parent, name.lower(), exclude or ""),
    ).fetchone()


def unique_name(owner, parent, name, is_folder=False):
    base, ext = name, ""
    if not is_folder:
        i = name.rfind(".")
        if i > 0:
            base, ext = name[:i], name[i:]
    cand, n = name, 2
    while sibling_clash(owner, parent, cand):
        cand = f"{base} ({n}){ext}"
        n += 1
        if n > 999:
            return f"{base}-{C.uid()[:8]}{ext}"
    return cand


def subtree(owner, root):
    rows = db().execute("SELECT id,parent_id FROM files WHERE owner_id=?", (owner,)).fetchall()
    ids, grew = [root], True
    while grew:
        grew = False
        for r in rows:
            if r["parent_id"] and r["parent_id"] in ids and r["id"] not in ids:
                ids.append(r["id"])
                grew = True
    return ids


def is_descendant(owner, candidate, ancestor):
    cur, guard = candidate, 0
    while cur and guard < 64:
        if cur == ancestor:
            return True
        r = db().execute("SELECT parent_id FROM files WHERE id=? AND owner_id=?", (cur, owner)).fetchone()
        if not r:
            break
        cur, guard = r["parent_id"], guard + 1
    return False


def own_file(fid):
    f = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    if not f:
        raise ApiError(404, "NOT_FOUND", "Öğe bulunamadı.")
    if f["owner_id"] != g.user["id"] and g.user["role"] != "ADMIN":
        C.audit(db(), g.user["id"], "file.access.denied", "file", fid, "deny", None, client_ip())
        raise ApiError(403, "FORBIDDEN", "Bu öğeye erişim izniniz yok.")
    return f


def check_parent(pid):
    if not pid:
        return None
    p = db().execute("SELECT * FROM files WHERE id=?", (pid,)).fetchone()
    if not p or p["kind"] != "folder" or (p["owner_id"] != g.user["id"] and g.user["role"] != "ADMIN"):
        raise ApiError(400, "INVALID_PARENT", "Hedef klasör bulunamadı.")
    return p["id"]


def replace_perms(con, user_id, keys, granted_by):
    clean = [k for k in dict.fromkeys(keys) if k in C.PERM_KEYS]
    con.execute("DELETE FROM permissions WHERE user_id=?", (user_id,))
    for k in clean:
        con.execute("INSERT INTO permissions (id,user_id,key,granted_by,created_at) VALUES (?,?,?,?,?)",
                    (C.uid(), user_id, k, granted_by, C.now()))
    return clean


def revoke_sessions(con, user_id, except_id=None):
    if except_id:
        con.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND revoked=0 AND id<>?", (user_id, except_id))
    else:
        con.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND revoked=0", (user_id,))


def start_session(con, user):
    tok = C.new_token()
    t = C.now()
    con.execute(
        "INSERT INTO sessions (id,user_id,created_at,last_seen,expires_at,absolute_expires_at,ip,ua) VALUES (?,?,?,?,?,?,?,?)",
        (C.sha256(tok), user["id"], t, t, t + C.IDLE_MS, t + C.ABS_MS, client_ip(),
         request.headers.get("User-Agent", "")[:240]),
    )
    return tok


def send_reset(email, token):
    link = f"{C.APP_URL.rstrip('/')}/#reset={token}"
    host = os.environ.get("SMTP_HOST")
    if host:
        msg = EmailMessage()
        msg["Subject"] = "NOIR FILES — Parola sıfırlama"
        msg["From"] = os.environ.get("SMTP_FROM", "NOIR FILES <no-reply@noir.local>")
        msg["To"] = email
        msg.set_content(f"Parola sıfırlama bağlantınız (30 dakika geçerli):\n\n{link}\n\nBu isteği siz yapmadıysanız yok sayın.")
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
            if os.environ.get("SMTP_TLS", "1") == "1":
                s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
            s.send_message(msg)
        return "smtp"
    path = C.OUTBOX / f"reset-{C.now()}-{secrets.token_hex(3)}.eml"
    path.write_text(f"To: {email}\nSubject: NOIR FILES — Parola sıfırlama\n\n{link}\n", encoding="utf-8")
    app.logger.info("Sıfırlama bağlantısı outbox'a yazıldı: %s", path)
    return "outbox"


def seed_workspace(con, user_id, rich):
    """Yeni hesap için gerçek içerikli başlangıç dosyaları."""
    t = C.now()

    def mk(name, kind, parent, data: bytes | None, mime="", days=0, starred=False):
        fid, key, size = C.uid(), None, 0
        if kind == "file":
            key = secrets.token_hex(24)
            data = data or b""
            (C.STORAGE / key).write_bytes(data)
            size = len(data)
        ts = t - days * 86_400_000
        con.execute(
            "INSERT INTO files (id,owner_id,parent_id,kind,storage_key,name,mime,size,starred,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (fid, user_id, parent, kind, key, name, mime, size, 1 if starred else 0, ts - 86_400_000, ts),
        )
        return fid

    readme = (
        "# NOIR FILES — Sunucu Sürümü\n\n"
        "Bu çalışma alanı Flask backend üzerinde çalışır. Tüm dosya işlemleri sunucuda\n"
        "kimlik, hesap durumu, rol ve izin kontrolünden geçer; denetim kaydına yazılır.\n\n"
        "## Fare kontrolü\n"
        "- Tek tık seçer, Ctrl/Cmd çoklu, Shift aralık\n"
        "- Çift tık açar, sağ tık işlem menüsü\n"
        "- Kartı klasör kartına / ekmek kırıntısına sürükle → taşınır\n"
        "- Bilgisayarından dosya bırak → sunucuya yüklenir\n\n"
        "## Profil\n"
        "Sol alttaki profil kartından görünen ad, biyografi ve profil görselini düzenleyebilirsin.\n"
    ).encode("utf-8")
    mk("BeniOku.md", "file", None, readme, "text/markdown", 0, True)
    if not rich:
        return
    proj = mk("Projeler", "folder", None, None, "", 30, True)
    design = mk("Tasarım Varlıkları", "folder", None, None, "", 26)
    docs = mk("Belgeler", "folder", None, None, "", 20)
    site = mk("portfolyo-site", "folder", proj, None, "", 9)
    mk("manifest.json", "file", None, b'{\n  "name": "NOIR FILES",\n  "version": "4.0.0",\n  "backend": "flask"\n}\n',
       "application/json", 2)
    mk("index.html", "file", site,
       b'<!DOCTYPE html>\n<html lang="tr">\n<head><meta charset="UTF-8"><title>Portfolyo</title></head>\n'
       b'<body><h1>Merhaba.</h1></body>\n</html>\n', "text/html", 9)
    mk("styles.css", "file", site,
       b":root{--bg:#000;--tx:#f5f5f7}\nbody{background:var(--bg);color:var(--tx);\n"
       b"  font-family:-apple-system,system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100dvh}\n",
       "text/css", 8)
    mk("app.js", "file", site,
       b"const skip = matchMedia('(prefers-reduced-motion: reduce)').matches;\n"
       b"if (!skip) document.body.animate([{opacity:0},{opacity:1}], {duration:420});\n",
       "text/javascript", 7)
    mk("yol-haritasi.md", "file", proj,
       "# 2026 Yol Haritası\n\n- [x] Flask backend\n- [x] Tek yönetici modeli\n- [x] Profil görseli\n- [ ] PWA paketi\n".encode("utf-8"),
       "text/markdown", 3)
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="640">'
        '<defs><radialGradient id="g" cx="70%" cy="18%" r="80%">'
        '<stop offset="0%" stop-color="#2a2a30"/><stop offset="55%" stop-color="#0c0c0e"/>'
        '<stop offset="100%" stop-color="#000"/></radialGradient>'
        '<linearGradient id="a" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#E8C468"/><stop offset="100%" stop-color="#B48CE8"/></linearGradient></defs>'
        '<rect width="960" height="640" fill="url(#g)"/>'
        '<g stroke="#fff" stroke-opacity=".05"><path d="M0 160h960M0 320h960M0 480h960M240 0v640M480 0v640M720 0v640"/></g>'
        '<circle cx="700" cy="180" r="130" fill="url(#a)" fill-opacity=".22"/>'
        '<circle cx="700" cy="180" r="130" fill="none" stroke="url(#a)" stroke-opacity=".7" stroke-width="1.5"/>'
        '<text x="70" y="330" font-family="Georgia,serif" font-size="120" fill="#F5F5F7" letter-spacing="18">NOIR</text>'
        '<text x="74" y="378" font-family="monospace" font-size="20" fill="#6B6B72" letter-spacing="8">FLASK BACKEND</text>'
        '<rect x="70" y="410" width="180" height="3" fill="url(#a)"/></svg>'
    ).encode("utf-8")
    mk("kapak-degrade.svg", "file", design, svg, "image/svg+xml", 12, True)
    logo = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="480" height="480">'
        '<rect width="480" height="480" fill="#000"/>'
        '<rect x="90" y="90" width="300" height="300" rx="72" fill="#EDEDF0"/>'
        '<path d="M170 320V160l140 160V160" fill="none" stroke="#000" stroke-width="26" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    ).encode("utf-8")
    mk("logo-taslak.svg", "file", design, logo, "image/svg+xml", 11)
    mk("2026-raporu.md", "file", docs,
       "# Yıllık Değerlendirme\n\nSunucu tarafı yetkilendirme tamamlandı.\nTek yönetici modeli veritabanı indeksıyla garanti edilir.\n".encode("utf-8"),
       "text/markdown", 1)
    mk("butce.csv", "file", docs,
       "kalem,planlanan,gerceklesen\nsunucu,1800,1450\ntasarim,1200,980\negitim,800,640\n".encode("utf-8"),
       "text/csv", 5)


# ══════════════ sayfalar ══════════════
@app.get("/")
def index():
    return render_template("index.html")


# ══════════════ AUTH ══════════════
@app.get("/api/auth/csrf")
def auth_csrf():
    val = C.csrf_value(SECRET)
    res = jsonify(csrf=val)
    return set_cookie(res, C.CSRF, val, False, C.ABS_MS)


@app.get("/api/auth/state")
def auth_state():
    con = db()
    total = con.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    ctx = resolve_session()
    out = {"setupRequired": total == 0, "user": None, "permissions": [], "session": None}
    if ctx:
        u, s, renewed = ctx
        g.session_ctx = ctx
        out["user"] = pub_user(u, True)
        out["permissions"] = C.PERM_KEYS if u["role"] == "ADMIN" else perm_keys(u["id"])
        out["session"] = {"expiresAt": s["expires_at"], "absoluteExpiresAt": s["absolute_expires_at"]}
        return attach_session(jsonify(out))
    return jsonify(out)


@app.post("/api/auth/setup")
def auth_setup():
    csrf_guard()
    limit("setup", 6, 3_600_000)
    b = body()
    username, err = C.valid_username(b.get("username"))
    if err:
        raise ApiError(400, "INVALID_USERNAME", err)
    email, err = C.valid_email(b.get("email"))
    if err:
        raise ApiError(400, "INVALID_EMAIL", err)
    err = C.password_policy(b.get("password"))
    if err:
        raise ApiError(400, "INVALID_PASSWORD", err)
    con = db()
    try:
        with C.tx(con):
            if con.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]:
                raise ApiError(409, "SETUP_DONE", "Kurulum zaten tamamlanmış.")
            t, uid_ = C.now(), C.uid()
            con.execute(
                "INSERT INTO users (id,username,email,password_hash,role,status,display_name,created_at,approved_at,password_changed_at)"
                " VALUES (?,?,?,?,'ADMIN','APPROVED',?,?,?,?)",
                (uid_, username, email, C.hash_password(b["password"]), username, t, t, t),
            )
            seed_workspace(con, uid_, True)
            C.audit(con, uid_, "admin.bootstrap", "user", uid_, "ok", {"singleAdmin": True}, client_ip())
            user = con.execute("SELECT * FROM users WHERE id=?", (uid_,)).fetchone()
            tok = start_session(con, user)
    except sqlite3.IntegrityError:
        raise ApiError(409, "SETUP_DONE", "Kurulum zaten tamamlanmış veya bilgiler kullanımda.")
    res = jsonify(user=pub_user(user, True), permissions=C.PERM_KEYS)
    return set_cookie(res, C.SID, tok, True, C.IDLE_MS)


@app.post("/api/auth/register")
def auth_register():
    csrf_guard()
    limit("register", 5, 3_600_000)
    b = body()
    username, err = C.valid_username(b.get("username"))
    if err:
        raise ApiError(400, "INVALID_USERNAME", err)
    email, err = C.valid_email(b.get("email"))
    if err:
        raise ApiError(400, "INVALID_EMAIL", err)
    err = C.password_policy(b.get("password"))
    if err:
        raise ApiError(400, "INVALID_PASSWORD", err)
    con = db()
    if con.execute("SELECT 1 FROM users WHERE username=? OR email=?", (username, email)).fetchone():
        raise ApiError(409, "EXISTS", "Bu kullanıcı adı veya e-posta zaten kayıtlı.")
    t, uid_ = C.now(), C.uid()
    display = str(b.get("displayName") or username).strip()[:48] or username
    with C.tx(con):
        # Rol daima USER — herkese açık kayıttan yönetici üretilemez.
        con.execute(
            "INSERT INTO users (id,username,email,password_hash,role,status,display_name,created_at,password_changed_at)"
            " VALUES (?,?,?,?,'USER','PENDING_APPROVAL',?,?,?)",
            (uid_, username, email, C.hash_password(b["password"]), display, t, t),
        )
        C.audit(con, uid_, "auth.register", "user", uid_, "ok", None, client_ip())
    return jsonify(ok=True, status="PENDING_APPROVAL"), 201


@app.post("/api/auth/login")
def auth_login():
    csrf_guard()
    limit("login", 12, 600_000)
    limit("login_mail", 6, 600_000, by_email=True)
    b = body()
    email = str(b.get("email", "")).strip().lower()
    pw = str(b.get("password", ""))
    con = db()
    u = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not u:
        C.audit(con, None, "auth.login.fail", "email", email[:120], "fail", None, client_ip())
        raise ApiError(401, "INVALID_CREDENTIALS", "E-posta veya parola hatalı.")
    if u["locked_until"] > C.now():
        C.audit(con, u["id"], "auth.login.locked", "user", u["id"], "deny", None, client_ip())
        raise ApiError(423, "LOCKED", "Çok fazla başarısız deneme. Hesap 15 dakika kilitli.")
    if not C.verify_password(pw, u["password_hash"]):
        count = u["fail_count"] + 1
        lock = C.now() + C.LOCK_MS if count >= C.MAX_FAIL else 0
        con.execute("UPDATE users SET fail_count=?, locked_until=? WHERE id=?", (count, lock, u["id"]))
        C.audit(con, u["id"], "auth.login.fail", "user", u["id"], "fail", {"count": count}, client_ip())
        raise ApiError(401, "INVALID_CREDENTIALS", "E-posta veya parola hatalı.")
    with C.tx(con):
        con.execute("UPDATE users SET fail_count=0, locked_until=0, last_login_at=? WHERE id=?", (C.now(), u["id"]))
        tok = start_session(con, u)
        C.audit(con, u["id"], "auth.login", "user", u["id"], "ok", None, client_ip())
    u = con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    res = jsonify(user=pub_user(u, True), permissions=C.PERM_KEYS if u["role"] == "ADMIN" else perm_keys(u["id"]))
    return set_cookie(res, C.SID, tok, True, C.IDLE_MS)


@app.post("/api/auth/logout")
@require_auth(allow_pending=True)
def auth_logout():
    db().execute("UPDATE sessions SET revoked=1 WHERE id=?", (g.sess["id"],))
    C.audit(db(), g.user["id"], "auth.logout", "session", g.sess["id"], "ok", None, client_ip())
    res = jsonify(ok=True)
    set_cookie(res, C.SID, "", True, 0)
    return res


@app.get("/api/auth/me")
@require_auth(allow_pending=True)
def auth_me():
    return jsonify(
        user=pub_user(g.user, True),
        permissions=C.PERM_KEYS if g.user["role"] == "ADMIN" else perm_keys(g.user["id"]),
        session={"expiresAt": g.sess["expires_at"], "absoluteExpiresAt": g.sess["absolute_expires_at"]},
    )


@app.post("/api/auth/forgot")
def auth_forgot():
    csrf_guard()
    limit("forgot", 4, 3_600_000)
    email = str(body().get("email", "")).strip().lower()
    con = db()
    u = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    out = {"ok": True}
    if u:
        tok = C.new_token()
        con.execute("INSERT INTO resets (id,user_id,created_at,expires_at) VALUES (?,?,?,?)",
                    (C.sha256(tok), u["id"], C.now(), C.now() + 1_800_000))
        C.audit(con, u["id"], "auth.reset.request", "user", u["id"], "ok", None, client_ip())
        mode = send_reset(u["email"], tok)
        out["delivery"] = mode
        if mode == "outbox" and C.DEV_OUTBOX:
            out["devToken"] = tok
    return jsonify(out)


@app.post("/api/auth/reset")
def auth_reset():
    csrf_guard()
    limit("reset", 8, 3_600_000)
    b = body()
    err = C.password_policy(b.get("password"))
    if err:
        raise ApiError(400, "INVALID_PASSWORD", err)
    con = db()
    row = con.execute("SELECT * FROM resets WHERE id=?", (C.sha256(str(b.get("token", ""))),)).fetchone()
    if not row or row["used"] or row["expires_at"] <= C.now():
        raise ApiError(400, "RESET_INVALID", "Sıfırlama bağlantısı geçersiz veya süresi dolmuş.")
    with C.tx(con):
        con.execute("UPDATE users SET password_hash=?, password_changed_at=?, fail_count=0, locked_until=0 WHERE id=?",
                    (C.hash_password(b["password"]), C.now(), row["user_id"]))
        con.execute("UPDATE resets SET used=1 WHERE id=?", (row["id"],))
        revoke_sessions(con, row["user_id"])
        C.audit(con, row["user_id"], "auth.reset", "user", row["user_id"], "ok", None, client_ip())
    return jsonify(ok=True)


# ══════════════ PROFİL ══════════════
@app.get("/api/profile")
@require_auth(allow_pending=True)
def profile_get():
    rows = db().execute(
        "SELECT * FROM sessions WHERE user_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen DESC",
        (g.user["id"], C.now()),
    ).fetchall()
    return jsonify(
        user=pub_user(g.user, True),
        sessions=[{
            "id": r["id"], "ip": r["ip"], "ua": r["ua"], "createdAt": r["created_at"],
            "lastSeen": r["last_seen"], "expiresAt": r["expires_at"], "current": r["id"] == g.sess["id"],
        } for r in rows],
    )


@app.patch("/api/profile")
@require_auth(allow_pending=True)
def profile_patch():
    b = body()
    display = str(b.get("displayName", g.user["display_name"])).strip()
    bio = str(b.get("bio", g.user["bio"])).strip()
    if len(display) > 48:
        raise ApiError(400, "INVALID_NAME", "Görünen ad en fazla 48 karakter olabilir.")
    if len(bio) > 240:
        raise ApiError(400, "INVALID_BIO", "Biyografi en fazla 240 karakter olabilir.")
    if "\x00" in display or "\x00" in bio:
        raise ApiError(400, "INVALID_INPUT", "Geçersiz karakter.")
    db().execute("UPDATE users SET display_name=?, bio=? WHERE id=?", (display or g.user["username"], bio, g.user["id"]))
    C.audit(db(), g.user["id"], "profile.update", "user", g.user["id"], "ok", None, client_ip())
    u = db().execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
    return jsonify(user=pub_user(u, True))


@app.post("/api/profile/avatar")
@require_auth(allow_pending=True)
def profile_avatar():
    limit("avatar", 20, 600_000)
    f = request.files.get("avatar")
    if not f:
        raise ApiError(400, "NO_FILE", "Görsel alınamadı.")
    raw = f.read(C.AVATAR_MAX + 1)
    if len(raw) > C.AVATAR_MAX:
        raise ApiError(413, "TOO_LARGE", "Profil görseli en fazla 5 MB olabilir.")
    try:
        probe = Image.open(io.BytesIO(raw))
        fmt = (probe.format or "").upper()
        if fmt not in ALLOWED_IMG:
            raise ApiError(400, "BAD_FORMAT", "Yalnızca PNG, JPEG, WebP, GIF veya BMP yükleyebilirsin (SVG kabul edilmez).")
        probe.verify()
        img = Image.open(io.BytesIO(raw))
        img = ImageOps.exif_transpose(img)
        if img.mode in ("P", "LA", "PA"):
            img = img.convert("RGBA")
        elif img.mode != "RGBA":
            img = img.convert("RGB")
        if img.mode == "RGBA":
            bg = Image.new("RGB", img.size, (0, 0, 0))
            bg.paste(img, mask=img.split()[-1])
            img = bg
        img = ImageOps.fit(img, (C.AVATAR_SIZE, C.AVATAR_SIZE), Image.LANCZOS, centering=(0.5, 0.42))
    except ApiError:
        raise
    except Exception:
        raise ApiError(400, "BAD_IMAGE", "Görsel çözümlenemedi veya bozuk.")
    key = secrets.token_hex(20) + ".webp"
    img.save(C.AVATARS / key, "WEBP", quality=88, method=6)
    old = g.user["avatar_key"]
    ts = C.now()
    db().execute("UPDATE users SET avatar_key=?, avatar_updated_at=? WHERE id=?", (key, ts, g.user["id"]))
    if old:
        try:
            (C.AVATARS / old).unlink(missing_ok=True)
        except OSError:
            pass
    C.audit(db(), g.user["id"], "profile.avatar", "user", g.user["id"], "ok", {"bytes": (C.AVATARS / key).stat().st_size}, client_ip())
    return jsonify(avatarUrl=f"/api/avatar/{g.user['id']}?v={ts}")


@app.delete("/api/profile/avatar")
@require_auth(allow_pending=True)
def profile_avatar_delete():
    old = g.user["avatar_key"]
    db().execute("UPDATE users SET avatar_key=NULL, avatar_updated_at=? WHERE id=?", (C.now(), g.user["id"]))
    if old:
        try:
            (C.AVATARS / old).unlink(missing_ok=True)
        except OSError:
            pass
    C.audit(db(), g.user["id"], "profile.avatar.remove", "user", g.user["id"], "ok", None, client_ip())
    return jsonify(ok=True)


@app.get("/api/avatar/<user_id>")
@require_auth(allow_pending=True)
def avatar_get(user_id):
    if user_id != g.user["id"] and g.user["role"] != "ADMIN":
        raise ApiError(403, "FORBIDDEN", "Bu profile erişim izniniz yok.")
    u = db().execute("SELECT avatar_key FROM users WHERE id=?", (user_id,)).fetchone()
    if not u or not u["avatar_key"]:
        raise ApiError(404, "NO_AVATAR", "Profil görseli yok.")
    path = C.AVATARS / u["avatar_key"]
    if not path.exists():
        raise ApiError(404, "NO_AVATAR", "Profil görseli bulunamadı.")
    res = send_file(path, mimetype="image/webp", conditional=True, max_age=604800)
    res.headers["Cache-Control"] = "private, max-age=604800"
    res.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'; sandbox"
    return attach_session(res)


@app.post("/api/profile/password")
@require_auth(allow_pending=True)
def profile_password():
    limit("pwchange", 8, 3_600_000)
    b = body()
    if not C.verify_password(str(b.get("current", "")), g.user["password_hash"]):
        raise ApiError(400, "INVALID_CURRENT", "Mevcut parola hatalı.")
    err = C.password_policy(b.get("password"))
    if err:
        raise ApiError(400, "INVALID_PASSWORD", err)
    con = db()
    with C.tx(con):
        con.execute("UPDATE users SET password_hash=?, password_changed_at=? WHERE id=?",
                    (C.hash_password(b["password"]), C.now(), g.user["id"]))
        revoke_sessions(con, g.user["id"], except_id=g.sess["id"])
        C.audit(con, g.user["id"], "profile.password", "user", g.user["id"], "ok", None, client_ip())
    return jsonify(ok=True)


@app.post("/api/profile/sessions/<sid>/revoke")
@require_auth(allow_pending=True)
def profile_session_revoke(sid):
    if sid == g.sess["id"]:
        raise ApiError(400, "SELF_SESSION", "Bu oturumu buradan kapatamazsın; Çıkış yap kullan.")
    row = db().execute("SELECT * FROM sessions WHERE id=? AND user_id=?", (sid, g.user["id"])).fetchone()
    if not row:
        raise ApiError(404, "NOT_FOUND", "Oturum bulunamadı.")
    db().execute("UPDATE sessions SET revoked=1 WHERE id=?", (sid,))
    C.audit(db(), g.user["id"], "session.revoke", "session", sid, "ok", None, client_ip())
    return jsonify(ok=True)


# ══════════════ DOSYALAR ══════════════
@app.get("/api/files")
@require_perm("files.view")
def files_list():
    parent = check_parent(request.args.get("parent"))
    rows = db().execute("SELECT * FROM files WHERE owner_id=? AND parent_id IS ?", (g.user["id"], parent)).fetchall()
    out = sorted([file_row(r) for r in rows],
                 key=lambda f: (0 if f["kind"] == "folder" else 1, f["name"].lower()))
    return jsonify(files=out, parent=parent)


@app.get("/api/files/folders")
@require_perm("files.view")
def files_folders():
    rows = db().execute("SELECT * FROM files WHERE owner_id=? AND kind='folder'", (g.user["id"],)).fetchall()
    return jsonify(folders=[file_row(r) for r in rows])


@app.post("/api/files/folder")
@require_perm("folders.create")
def files_folder():
    name, err = C.valid_name(body().get("name"))
    if err:
        raise ApiError(400, "INVALID_NAME", err)
    parent = check_parent(body().get("parent"))
    if sibling_clash(g.user["id"], parent, name):
        raise ApiError(409, "NAME_CLASH", "Bu konumda aynı isimde bir öğe var.")
    t, fid = C.now(), C.uid()
    db().execute(
        "INSERT INTO files (id,owner_id,parent_id,kind,name,mime,size,created_at,updated_at) VALUES (?,?,?,'folder',?,?,0,?,?)",
        (fid, g.user["id"], parent, name, "", t, t),
    )
    C.audit(db(), g.user["id"], "folder.create", "folder", fid, "ok", {"name": name}, client_ip())
    return jsonify(file=file_row(db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone())), 201


@app.post("/api/files/upload")
@require_perm("files.create")
def files_upload():
    limit("upload", 120, 60_000)
    f = request.files.get("file")
    if not f:
        raise ApiError(400, "NO_FILE", "Dosya alınamadı.")
    name, err = C.valid_name(request.form.get("name") or f.filename or "dosya")
    if err:
        raise ApiError(400, "INVALID_NAME", err)
    parent = check_parent(request.form.get("parent"))
    data = f.read(C.UPLOAD_MAX + 1)
    if len(data) > C.UPLOAD_MAX:
        raise ApiError(413, "TOO_LARGE", f"Dosya boyutu sınırı aşıldı (en fazla {C.UPLOAD_MAX // (1024*1024)} MB).")
    name = unique_name(g.user["id"], parent, name)
    key = secrets.token_hex(24)
    (C.STORAGE / key).write_bytes(data)
    t, fid = C.now(), C.uid()
    mime = f.mimetype or C.mime_of(name)
    db().execute(
        "INSERT INTO files (id,owner_id,parent_id,kind,storage_key,name,mime,size,created_at,updated_at)"
        " VALUES (?,?,?,'file',?,?,?,?,?,?)",
        (fid, g.user["id"], parent, key, name, mime, len(data), t, t),
    )
    C.audit(db(), g.user["id"], "file.create", "file", fid, "ok", {"name": name, "size": len(data)}, client_ip())
    return jsonify(file=file_row(db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone())), 201


@app.get("/api/files/<fid>/content")
@require_perm("files.view")
def files_content(fid):
    f = own_file(fid)
    if f["kind"] != "file":
        raise ApiError(400, "NOT_FILE", "Bu bir klasör.")
    path = C.STORAGE / (f["storage_key"] or "")
    if not path.exists():
        raise ApiError(410, "STORAGE_MISSING", "Dosya verisi depoda bulunamadı.")
    res = send_file(path, mimetype=f["mime"] or "application/octet-stream", conditional=True,
                    download_name=f["name"], as_attachment=False, max_age=0)
    res.headers["Cache-Control"] = "private, no-store"
    return attach_session(res)


@app.get("/api/files/<fid>/download")
@require_perm("files.download")
def files_download(fid):
    f = own_file(fid)
    if f["kind"] != "file":
        raise ApiError(400, "NOT_FILE", "Klasörler doğrudan indirilemez.")
    path = C.STORAGE / (f["storage_key"] or "")
    if not path.exists():
        raise ApiError(410, "STORAGE_MISSING", "Dosya verisi depoda bulunamadı.")
    C.audit(db(), g.user["id"], "file.download", "file", fid, "ok", {"name": f["name"]}, client_ip())
    res = send_file(path, mimetype=f["mime"] or "application/octet-stream",
                    download_name=f["name"], as_attachment=True, conditional=True)
    res.headers["Cache-Control"] = "private, no-store"
    return attach_session(res)


@app.put("/api/files/<fid>/content")
@require_perm("files.edit")
def files_edit(fid):
    f = own_file(fid)
    if f["kind"] != "file":
        raise ApiError(400, "NOT_FILE", "Bu bir klasör.")
    if C.ext_of(f["name"]) not in C.TEXT_EXT:
        raise ApiError(400, "NOT_TEXT", "Yalnızca metin tabanlı dosyalar düzenlenebilir.")
    text = body().get("text")
    if not isinstance(text, str):
        raise ApiError(400, "INVALID_BODY", "text alanı gerekli.")
    data = text.encode("utf-8")
    if len(data) > C.EDIT_CAP:
        raise ApiError(413, "TOO_LARGE", "Dosya 2 MB düzenleme sınırının üzerinde.")
    (C.STORAGE / f["storage_key"]).write_bytes(data)
    db().execute("UPDATE files SET size=?, updated_at=? WHERE id=?", (len(data), C.now(), fid))
    C.audit(db(), g.user["id"], "file.edit", "file", fid, "ok", {"size": len(data)}, client_ip())
    return jsonify(ok=True, size=len(data))


@app.patch("/api/files/<fid>")
@require_perm("files.rename")
def files_rename(fid):
    f = own_file(fid)
    name, err = C.valid_name(body().get("name"))
    if err:
        raise ApiError(400, "INVALID_NAME", err)
    if sibling_clash(f["owner_id"], f["parent_id"], name, fid):
        raise ApiError(409, "NAME_CLASH", "Bu konumda aynı isimde bir öğe var.")
    db().execute("UPDATE files SET name=?, updated_at=? WHERE id=?", (name, C.now(), fid))
    C.audit(db(), g.user["id"], "file.rename", f["kind"], fid, "ok", {"from": f["name"], "to": name}, client_ip())
    return jsonify(ok=True, name=name)


@app.post("/api/files/<fid>/move")
@require_perm("files.move")
def files_move(fid):
    f = own_file(fid)
    parent = check_parent(body().get("parent"))
    if fid == parent or (f["kind"] == "folder" and is_descendant(f["owner_id"], parent, fid)):
        raise ApiError(400, "CYCLE", "Bir klasör kendisine veya alt klasörüne taşınamaz.")
    if (f["parent_id"] or None) == (parent or None):
        return jsonify(ok=True, noop=True)
    name = unique_name(f["owner_id"], parent, f["name"], f["kind"] == "folder")
    db().execute("UPDATE files SET parent_id=?, name=?, updated_at=? WHERE id=?", (parent, name, C.now(), fid))
    C.audit(db(), g.user["id"], "file.move", f["kind"], fid, "ok", {"to": parent}, client_ip())
    return jsonify(ok=True, name=name)


@app.post("/api/files/<fid>/copy")
@require_perm("files.copy")
def files_copy(fid):
    f = own_file(fid)
    con, ids = db(), subtree(f["owner_id"], fid)
    mapping = {i: C.uid() for i in ids}
    t = C.now()
    with C.tx(con):
        for i in ids:
            src = con.execute("SELECT * FROM files WHERE id=?", (i,)).fetchone()
            root = i == fid
            key = None
            if src["kind"] == "file":
                key = secrets.token_hex(24)
                shutil.copyfile(C.STORAGE / src["storage_key"], C.STORAGE / key)
            con.execute(
                "INSERT INTO files (id,owner_id,parent_id,kind,storage_key,name,mime,size,starred,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,0,?,?)",
                (mapping[i], src["owner_id"], src["parent_id"] if root else mapping.get(src["parent_id"]),
                 src["kind"], key,
                 unique_name(src["owner_id"], src["parent_id"], src["name"], src["kind"] == "folder") if root else src["name"],
                 src["mime"], src["size"], t, t),
            )
    C.audit(con, g.user["id"], "file.copy", f["kind"], fid, "ok", {"copies": len(ids)}, client_ip())
    return jsonify(ok=True, id=mapping[fid])


@app.post("/api/files/<fid>/star")
@require_perm("files.edit")
def files_star(fid):
    f = own_file(fid)
    val = 1 if body().get("starred") else 0
    db().execute("UPDATE files SET starred=? WHERE id=?", (val, fid))
    C.audit(db(), g.user["id"], "file.star", f["kind"], fid, "ok", {"starred": bool(val)}, client_ip())
    return jsonify(ok=True, starred=bool(val))


@app.delete("/api/files/<fid>")
@require_auth()
def files_delete(fid):
    f = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    if not f:
        raise ApiError(404, "NOT_FOUND", "Öğe bulunamadı.")
    key = "folders.manage" if f["kind"] == "folder" else "files.delete"
    if g.user["role"] != "ADMIN" and not db().execute(
        "SELECT 1 FROM permissions WHERE user_id=? AND key=?", (g.user["id"], key)
    ).fetchone():
        C.audit(db(), g.user["id"], "permission.denied", "permission", key, "deny", None, client_ip())
        raise ApiError(403, "PERMISSION_DENIED", f"Bu işlem için izniniz yok ({key}).")
    f = own_file(fid)
    con, ids = db(), subtree(f["owner_id"], fid)
    with C.tx(con):
        for i in ids:
            r = con.execute("SELECT * FROM files WHERE id=?", (i,)).fetchone()
            if r and r["kind"] == "file" and r["storage_key"]:
                try:
                    (C.STORAGE / r["storage_key"]).unlink(missing_ok=True)
                except OSError:
                    pass
            con.execute("DELETE FROM files WHERE id=?", (i,))
    C.audit(con, g.user["id"], "folder.delete" if f["kind"] == "folder" else "file.delete",
            f["kind"], fid, "ok", {"removed": len(ids), "name": f["name"]}, client_ip())
    return jsonify(ok=True, removed=len(ids))


# ══════════════ ADMIN (tek yönetici) ══════════════
@app.get("/api/admin/stats")
@require_admin
def admin_stats():
    con = db()
    cnt = lambda s: con.execute("SELECT COUNT(*) c FROM users WHERE status=?", (s,)).fetchone()["c"]
    ops = con.execute("SELECT COUNT(*) c FROM audit WHERE action LIKE 'file.%' OR action LIKE 'folder.%'").fetchone()["c"]
    recent = con.execute(
        "SELECT a.*, u.username actor_name FROM audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 8"
    ).fetchall()
    return jsonify(
        total=con.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        active=cnt("APPROVED"), pending=cnt("PENDING_APPROVAL"),
        suspended=cnt("SUSPENDED"), rejected=cnt("REJECTED"), fileOps=ops,
        storage=con.execute("SELECT COALESCE(SUM(size),0) s FROM files WHERE kind='file'").fetchone()["s"],
        recent=[audit_row(r) for r in recent],
    )


@app.get("/api/admin/users")
@require_admin
def admin_users():
    q = request.args.get("q", "").strip().lower()
    status = request.args.get("status", "")
    rows = db().execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    out = []
    for u in rows:
        if q and q not in u["username"] and q not in u["email"] and q not in (u["display_name"] or "").lower():
            continue
        if status in C.STATUSES and u["status"] != status:
            continue
        item = pub_user(u)
        item.update(
            permissionCount=len(perm_keys(u["id"])),
            fileCount=db().execute("SELECT COUNT(*) c FROM files WHERE owner_id=? AND kind='file'", (u["id"],)).fetchone()["c"],
        )
        out.append(item)
    return jsonify(users=out)


def load_target(uid_):
    u = db().execute("SELECT * FROM users WHERE id=?", (uid_,)).fetchone()
    if not u:
        raise ApiError(404, "NOT_FOUND", "Kullanıcı bulunamadı.")
    if u["id"] == g.user["id"]:
        raise ApiError(400, "SELF_ACTION", "Bu işlemi kendi hesabında yapamazsın.")
    if u["role"] == "ADMIN":
        raise ApiError(400, "ADMIN_PROTECTED", "Tek yönetici hesabı değiştirilemez.")
    return u


@app.get("/api/admin/users/<uid_>")
@require_admin
def admin_user(uid_):
    u = db().execute("SELECT * FROM users WHERE id=?", (uid_,)).fetchone()
    if not u:
        raise ApiError(404, "NOT_FOUND", "Kullanıcı bulunamadı.")
    sess = db().execute(
        "SELECT * FROM sessions WHERE user_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen DESC", (uid_, C.now())
    ).fetchall()
    logs = db().execute(
        "SELECT a.*, u.username actor_name FROM audit a LEFT JOIN users u ON u.id=a.actor_id "
        "WHERE a.actor_id=? ORDER BY a.id DESC LIMIT 20", (uid_,)
    ).fetchall()
    return jsonify(
        user=pub_user(u), permissions=perm_keys(uid_),
        sessions=[{"id": s["id"], "ip": s["ip"], "ua": s["ua"], "lastSeen": s["last_seen"], "expiresAt": s["expires_at"]} for s in sess],
        recentAudit=[audit_row(r) for r in logs],
        fileCount=db().execute("SELECT COUNT(*) c FROM files WHERE owner_id=? AND kind='file'", (uid_,)).fetchone()["c"],
    )


@app.post("/api/admin/users/<uid_>/approve")
@require_admin
def admin_approve(uid_):
    u = load_target(uid_)
    keys = body().get("permissions")
    keys = keys if isinstance(keys, list) else ["files.view"]
    con = db()
    with C.tx(con):
        con.execute("UPDATE users SET status='APPROVED', approved_at=?, reject_reason=NULL WHERE id=?", (C.now(), uid_))
        granted = replace_perms(con, uid_, keys, g.user["id"])
        C.audit(con, g.user["id"], "user.approve", "user", uid_, "ok", {"permissions": granted}, client_ip())
    return jsonify(ok=True, status="APPROVED", permissions=granted)


@app.post("/api/admin/users/<uid_>/reject")
@require_admin
def admin_reject(uid_):
    u = load_target(uid_)
    reason = str(body().get("reason", ""))[:240] or None
    con = db()
    with C.tx(con):
        con.execute("UPDATE users SET status='REJECTED', reject_reason=? WHERE id=?", (reason, uid_))
        revoke_sessions(con, uid_)
        C.audit(con, g.user["id"], "user.reject", "user", uid_, "ok", {"reason": reason}, client_ip())
    return jsonify(ok=True, status="REJECTED")


@app.post("/api/admin/users/<uid_>/suspend")
@require_admin
def admin_suspend(uid_):
    load_target(uid_)
    con = db()
    with C.tx(con):
        con.execute("UPDATE users SET status='SUSPENDED' WHERE id=?", (uid_,))
        revoke_sessions(con, uid_)
        C.audit(con, g.user["id"], "user.suspend", "user", uid_, "ok", None, client_ip())
    return jsonify(ok=True, status="SUSPENDED")


@app.post("/api/admin/users/<uid_>/reactivate")
@require_admin
def admin_reactivate(uid_):
    load_target(uid_)
    db().execute("UPDATE users SET status='APPROVED', approved_at=COALESCE(approved_at,?), reject_reason=NULL WHERE id=?",
                 (C.now(), uid_))
    C.audit(db(), g.user["id"], "user.reactivate", "user", uid_, "ok", None, client_ip())
    return jsonify(ok=True, status="APPROVED")


@app.put("/api/admin/users/<uid_>/permissions")
@require_admin
def admin_perms(uid_):
    load_target(uid_)
    keys = body().get("permissions")
    if not isinstance(keys, list):
        raise ApiError(400, "INVALID_BODY", "permissions dizisi gerekli.")
    con = db()
    before = perm_keys(uid_)
    with C.tx(con):
        granted = replace_perms(con, uid_, keys, g.user["id"])
        C.audit(con, g.user["id"], "permission.update", "user", uid_, "ok", {"before": before, "after": granted}, client_ip())
    return jsonify(ok=True, permissions=granted)


@app.post("/api/admin/users/<uid_>/revoke-sessions")
@require_admin
def admin_revoke(uid_):
    load_target(uid_)
    revoke_sessions(db(), uid_)
    C.audit(db(), g.user["id"], "session.revoke_all", "user", uid_, "ok", None, client_ip())
    return jsonify(ok=True)


@app.delete("/api/admin/users/<uid_>")
@require_admin
def admin_delete_user(uid_):
    u = load_target(uid_)
    con = db()
    keys = [r["storage_key"] for r in con.execute("SELECT storage_key FROM files WHERE owner_id=? AND storage_key IS NOT NULL", (uid_,))]
    avatar = u["avatar_key"]
    with C.tx(con):
        con.execute("DELETE FROM files WHERE owner_id=?", (uid_,))
        con.execute("DELETE FROM users WHERE id=?", (uid_,))
        C.audit(con, g.user["id"], "user.delete", "user", uid_, "ok", {"username": u["username"]}, client_ip())
    for k in keys:
        try:
            (C.STORAGE / k).unlink(missing_ok=True)
        except OSError:
            pass
    if avatar:
        try:
            (C.AVATARS / avatar).unlink(missing_ok=True)
        except OSError:
            pass
    return jsonify(ok=True)


@app.get("/api/admin/audit")
@require_admin
def admin_audit():
    lim = min(100, max(1, int(request.args.get("limit", 40) or 40)))
    before = int(request.args.get("before", 0) or 0)
    actor = request.args.get("actor", "")
    action = request.args.get("action", "")
    result = request.args.get("result", "")
    sql = "SELECT a.*, u.username actor_name FROM audit a LEFT JOIN users u ON u.id=a.actor_id WHERE 1=1"
    args = []
    if before:
        sql += " AND a.id < ?"
        args.append(before)
    if actor:
        sql += " AND a.actor_id = ?"
        args.append(actor)
    if action:
        sql += " AND a.action LIKE ?"
        args.append(action + "%")
    if result in ("ok", "fail", "allow", "deny", "info"):
        sql += " AND a.result = ?"
        args.append(result)
    sql += " ORDER BY a.id DESC LIMIT ?"
    args.append(lim)
    return jsonify(logs=[audit_row(r) for r in db().execute(sql, args).fetchall()])


@app.get("/api/admin/sessions")
@require_admin
def admin_sessions():
    rows = db().execute(
        "SELECT s.*, u.username, u.email, u.status, u.avatar_key, u.avatar_updated_at FROM sessions s "
        "JOIN users u ON u.id=s.user_id WHERE s.revoked=0 AND s.expires_at>? ORDER BY s.last_seen DESC LIMIT 300",
        (C.now(),),
    ).fetchall()
    return jsonify(sessions=[{
        "id": r["id"], "userId": r["user_id"], "username": r["username"], "email": r["email"],
        "status": r["status"], "ip": r["ip"], "ua": r["ua"], "createdAt": r["created_at"],
        "lastSeen": r["last_seen"], "expiresAt": r["expires_at"], "current": r["id"] == g.sess["id"],
        "avatarUrl": f"/api/avatar/{r['user_id']}?v={r['avatar_updated_at']}" if r["avatar_key"] else None,
    } for r in rows])


@app.post("/api/admin/sessions/<sid>/revoke")
@require_admin
def admin_session_revoke(sid):
    if sid == g.sess["id"]:
        raise ApiError(400, "SELF_SESSION", "Kendi oturumunu buradan kapatamazsın.")
    s = db().execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not s:
        raise ApiError(404, "NOT_FOUND", "Oturum bulunamadı.")
    db().execute("UPDATE sessions SET revoked=1 WHERE id=?", (sid,))
    C.audit(db(), g.user["id"], "session.revoke", "session", sid, "ok", {"user": s["user_id"]}, client_ip())
    return jsonify(ok=True)


@app.get("/api/admin/files")
@require_admin
def admin_files():
    uid_ = request.args.get("user", "")
    if not db().execute("SELECT 1 FROM users WHERE id=?", (uid_,)).fetchone():
        raise ApiError(404, "NOT_FOUND", "Kullanıcı bulunamadı.")
    rows = db().execute("SELECT * FROM files WHERE owner_id=? ORDER BY updated_at DESC LIMIT 300", (uid_,)).fetchall()
    return jsonify(files=[file_row(r) for r in rows])


@app.get("/api/meta")
def meta_public():
    return jsonify(perms=[{"key": k, "label": l, "desc": d} for k, l, d in C.PERMS],
                   statuses=list(C.STATUSES), singleAdmin=True, version="4.0.0")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"NOIR FILES → http://localhost:{port}")
    print("İlk açılışta kurulum ekranı tek yönetici hesabını oluşturur.")
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
