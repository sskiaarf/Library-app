"""Akses database SQLite (query berparameter), skema, seed, dan pencatatan log."""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from math import ceil

from flask import current_app, g, request, session
from werkzeug.security import generate_password_hash

WIB = timezone(timedelta(hours=7))          # Asia/Jakarta (tanpa DST)
FMT = "%Y-%m-%d %H:%M:%S"


def now():
    return datetime.now(WIB).replace(tzinfo=None)


def ts(dt=None):
    return (dt or now()).strftime(FMT)


def parse(s):
    return datetime.strptime(s, FMT) if s else None


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('ADMIN','USER')),
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS books(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL, author TEXT NOT NULL, publisher TEXT DEFAULT '',
  publication_year INTEGER NOT NULL, category TEXT NOT NULL, isbn TEXT DEFAULT '',
  stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
  description TEXT DEFAULT '', cover TEXT,
  is_deleted INTEGER NOT NULL DEFAULT 0,      -- soft delete: riwayat tetap aman
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS borrowings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  book_id INTEGER NOT NULL REFERENCES books(id),
  approved_by INTEGER REFERENCES users(id),
  confirmed_by INTEGER REFERENCES users(id),
  request_date TEXT NOT NULL, approval_date TEXT, borrow_date TEXT,
  due_date TEXT, return_date TEXT,
  status TEXT NOT NULL CHECK(status IN ('MENUNGGU','DITOLAK','DIPINJAM','DIKEMBALIKAN')),
  created_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_loan
  ON borrowings(user_id, book_id) WHERE status IN ('MENUNGGU','DIPINJAM');
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, username TEXT, role TEXT, session_identifier TEXT,
  activity_type TEXT NOT NULL, detail TEXT DEFAULT '',
  login_time TEXT, logout_time TEXT, duration INTEGER,
  ip_address TEXT, user_agent TEXT, status TEXT, last_seen TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_audit_sid ON audit_logs(session_identifier);
CREATE TABLE IF NOT EXISTS activity_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER, username TEXT, role TEXT,
  activity_type TEXT NOT NULL, description TEXT NOT NULL, changes TEXT DEFAULT '',
  created_at TEXT NOT NULL);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DB_PATH"], timeout=10, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def q(sql, args=(), one=False):
    rows = get_db().execute(sql, args).fetchall()
    if one:
        return rows[0] if rows else None
    return rows


def ex(sql, args=()):
    return get_db().execute(sql, args)


@contextmanager
def tx():
    """Transaksi eksplisit (BEGIN IMMEDIATE) agar stok dan status konsisten."""
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise


def paginate(cols, frm, where, args, order, page, per=10):
    total = q(f"SELECT COUNT(*) FROM {frm}{where}", args, one=True)[0]
    pages = max(1, ceil(total / per))
    page = min(max(page, 1), pages)
    rows = q(f"SELECT {cols} FROM {frm}{where} ORDER BY {order} LIMIT ? OFFSET ?",
             list(args) + [per, (page - 1) * per])
    return rows, {"page": page, "pages": pages, "total": total, "per": per}


def init_db(app):
    path = app.config["DB_PATH"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        admin_pw, user_pw = os.environ.get("ADMIN_PASSWORD"), os.environ.get("USER_PASSWORD")
        if not admin_pw or not user_pw:
            raise RuntimeError("ADMIN_PASSWORD dan USER_PASSWORD belum diset (lihat .env.example)")
        t = ts()
        for u, n, pw, role in (("admin", "Administrator", admin_pw, "ADMIN"),
                               ("mahasiswa", "Mahasiswa Contoh", user_pw, "USER")):
            db.execute("INSERT INTO users(username,full_name,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                       (u, n, generate_password_hash(pw), role, t))
        for c in ("Fiksi", "Non-Fiksi", "Sains & Teknologi", "Sejarah", "Pendidikan"):
            db.execute("INSERT INTO categories(name) VALUES(?)", (c,))
        books = [
            ("Laskar Pelangi", "Andrea Hirata", "Bentang Pustaka", 2005, "Fiksi", "9789793062792", 4, "Kisah perjuangan anak-anak Belitung meraih pendidikan."),
            ("Bumi Manusia", "Pramoedya Ananta Toer", "Hasta Mitra", 1980, "Sejarah", "9789799731234", 3, "Novel sejarah masa kolonial Hindia Belanda."),
            ("Clean Code", "Robert C. Martin", "Prentice Hall", 2008, "Sains & Teknologi", "9780132350884", 2, "Panduan menulis kode yang bersih dan mudah dirawat."),
            ("Sapiens", "Yuval Noah Harari", "Harvill Secker", 2014, "Non-Fiksi", "9780062316097", 3, "Sejarah singkat umat manusia."),
            ("Filosofi Teras", "Henry Manampiring", "Kompas", 2018, "Non-Fiksi", "9786024125189", 5, "Pengantar filsafat Stoa untuk kehidupan modern."),
            ("Pemrograman Python", "Tim Penulis", "Informatika", 2021, "Pendidikan", "", 6, "Dasar-dasar pemrograman Python untuk pemula."),
        ]
        for b in books:
            db.execute("INSERT INTO books(title,author,publisher,publication_year,category,isbn,stock,description,created_at) VALUES(?,?,?,?,?,?,?,?,?)", b + (t,))
    db.close()


# ---------------- Pencatatan log ----------------
def audit(activity, status, username=None, role=None, uid=None, sid=None, detail=""):
    """Audit log keamanan: login, logout, gagal, terkunci, 403, session expired."""
    t = ts()
    ex("""INSERT INTO audit_logs(user_id,username,role,session_identifier,activity_type,detail,
          login_time,ip_address,user_agent,status,last_seen,created_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
       (uid, username, role, sid, activity, detail, t, request.remote_addr or "-",
        (request.headers.get("User-Agent") or "-")[:255], status, t, t))


def close_session(sid, status="Selesai"):
    row = q("SELECT id, login_time FROM audit_logs WHERE session_identifier=? AND logout_time IS NULL",
            (sid,), one=True)
    if row:
        t = now()
        dur = int((t - parse(row["login_time"])).total_seconds())
        ex("UPDATE audit_logs SET logout_time=?, duration=?, status=? WHERE id=?",
           (ts(t), dur, status, row["id"]))


def sweep_expired(minutes):
    """Tandai sesi yang tidak aktif lebih lama dari masa berlaku sebagai Session Expired."""
    limit = ts(now() - timedelta(minutes=minutes))
    for r in q("SELECT id, login_time, last_seen FROM audit_logs WHERE status='Aktif' AND last_seen < ?", (limit,)):
        dur = int((parse(r["last_seen"]) - parse(r["login_time"])).total_seconds())
        ex("UPDATE audit_logs SET status='Session Expired', logout_time=?, duration=? WHERE id=?",
           (r["last_seen"], dur, r["id"]))


def touch_session():
    sid = session.get("sid")
    if not sid:
        return
    t = now()
    last = session.get("seen")
    if not last or (t - parse(last)).total_seconds() > 60:   # batasi tulis DB
        ex("UPDATE audit_logs SET last_seen=? WHERE session_identifier=? AND status='Aktif'", (ts(t), sid))
        session["seen"] = ts(t)


def log_activity(activity, description, changes=""):
    """Riwayat aktivitas perpustakaan (siapa mengubah apa)."""
    u = g.user
    ex("INSERT INTO activity_logs(user_id,username,role,activity_type,description,changes,created_at) VALUES(?,?,?,?,?,?,?)",
       (u["id"], u["username"], u["role"], activity, description, changes, ts()))
