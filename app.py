import csv
import io
import math
import os
import re
import secrets
from datetime import timedelta
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, send_from_directory, session, url_for)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import models as m
from config import Config

if not Config.SECRET_KEY:
    raise RuntimeError("SECRET_KEY belum diset. Salin .env.example menjadi .env dan isi nilainya.")

app = Flask(__name__)
app.config.from_object(Config)
CSRFProtect(app)                                   # proteksi CSRF (Flask-WTF)
app.teardown_appcontext(m.close_db)
m.init_db(app)
DUMMY_HASH = generate_password_hash(secrets.token_hex(8))
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
AUDIT_TYPES = ["Login", "Login Gagal", "Akun Terkunci", "Akses Ditolak (403)"]


# ------------------------------------------------------------------ util
@app.template_filter("fdate")
def fdate(s):
    return s[:10] if s else "-"


@app.template_filter("ftime")
def ftime(s):
    return s[11:19] if s else "-"


@app.template_filter("fdur")
def fdur(sec):
    if sec is None:
        return "-"
    h, r = divmod(int(sec), 3600)
    mi, s = divmod(r, 60)
    return f"{h}j {mi}m {s}d" if h else (f"{mi}m {s}d" if mi else f"{s}d")


def today():
    return m.now().strftime("%Y-%m-%d")


def page_arg():
    try:
        return max(1, int(request.args.get("page", 1)))
    except ValueError:
        return 1


def clean_date(v):
    return v if v and DATE_RE.match(v) else None


def home_for(u):
    return url_for("admin_dashboard" if u["role"] == "ADMIN" else "user_dashboard")


def safe_cell(c):
    s = "" if c is None else str(c)
    return "'" + s if s and s[0] in "=+-@\t\r" else s      # cegah CSV injection


def csv_response(filename, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


def decorate(rows):
    """Tambahkan penanda terlambat pada data peminjaman."""
    out, t = [], today()
    for r in rows:
        d = dict(r)
        d["late"] = bool((r["status"] == "DIPINJAM" and r["due_date"] and r["due_date"] < t) or
                         (r["status"] == "DIKEMBALIKAN" and r["return_date"] and r["due_date"]
                          and r["return_date"][:10] > r["due_date"]))
        out.append(d)
    return out


# ------------------------------------------------------------------ keamanan
@app.before_request
def load_user():
    """Zero Trust: identitas dan role diverifikasi ulang dari database pada setiap request."""
    g.user = None
    uid = session.get("uid")
    if uid:
        u = m.q("SELECT * FROM users WHERE id=?", (uid,), one=True)
        if u:
            g.user = u
            m.touch_session()
        else:
            session.clear()


@app.after_request
def secure_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'none'; form-action 'self'")
    if g.get("user") is not None:
        resp.headers["Cache-Control"] = "no-store"
    return resp


def role_required(role):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] != role:                       # diperiksa di backend, bukan hanya menu
                m.audit("Akses Ditolak (403)", "Ditolak", g.user["username"], g.user["role"],
                        g.user["id"], session.get("sid"), f"{request.method} {request.path}")
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


admin_only = role_required("ADMIN")
user_only = role_required("USER")


@app.errorhandler(403)
def err403(_e):
    return render_template("403.html"), 403


@app.errorhandler(404)
def err404(_e):
    return render_template("error.html", code=404, msg="Halaman tidak ditemukan."), 404


@app.errorhandler(413)
def err413(_e):
    return render_template("error.html", code=413, msg="Berkas terlalu besar (maksimal 2 MB)."), 413


@app.errorhandler(CSRFError)
def errcsrf(_e):
    return render_template("error.html", code=400, msg="Token keamanan (CSRF) tidak valid atau kedaluwarsa. Muat ulang halaman lalu coba lagi."), 400


@app.errorhandler(500)
def err500(_e):
    return render_template("error.html", code=500, msg="Terjadi kesalahan pada server."), 500


# ------------------------------------------------------------------ autentikasi
def lock_left(u):
    if u["locked_until"]:
        left = (m.parse(u["locked_until"]) - m.now()).total_seconds()
        if left > 0:
            return math.ceil(left)
        m.ex("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (u["id"],))
    return 0


@app.route("/")
def index():
    return redirect(home_for(g.user) if g.user else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(home_for(g.user))
    lock_seconds, status = 0, 200
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")
        u = m.q("SELECT * FROM users WHERE username=?", (username,), one=True)
        left = lock_left(u) if u else 0
        if u and left > 0:
            # lockout dijalankan di backend: password benar pun ditolak selama terkunci
            m.audit("Akun Terkunci", "Ditolak", u["username"], u["role"], u["id"], None,
                    "percobaan login saat akun terkunci")
            lock_seconds, status = left, 429
        elif u and check_password_hash(u["password_hash"], password):
            m.ex("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (u["id"],))
            session.clear()
            session.permanent = True
            session["uid"], session["sid"] = u["id"], secrets.token_hex(16)
            m.sweep_expired(app.config["SESSION_MINUTES"])
            m.audit("Login", "Aktif", u["username"], u["role"], u["id"], session["sid"])
            return redirect(home_for(u))
        else:
            if not u:
                check_password_hash(DUMMY_HASH, password)         # samakan waktu respons
                m.audit("Login Gagal", "Gagal", username or "-", "-", None, None, "username tidak dikenal")
            else:
                n = u["failed_attempts"] + 1
                if n >= app.config["MAX_FAILED_LOGIN"]:
                    until = m.ts(m.now() + timedelta(minutes=app.config["LOCK_MINUTES"]))
                    m.ex("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?", (n, until, u["id"]))
                    m.audit("Akun Terkunci", "Terkunci", u["username"], u["role"], u["id"], None,
                            f"{n} kali salah password berturut-turut")
                    lock_seconds, status = app.config["LOCK_MINUTES"] * 60, 429
                else:
                    m.ex("UPDATE users SET failed_attempts=? WHERE id=?", (n, u["id"]))
                    m.audit("Login Gagal", "Gagal", u["username"], u["role"], u["id"], None,
                            f"password salah (percobaan ke-{n})")
            if not lock_seconds:
                flash("Username atau password salah.", "error")
    return render_template("login.html", lock_seconds=lock_seconds), status


@app.post("/logout")
def logout():
    if g.user:
        m.close_session(session.get("sid"))
    session.clear()
    flash("Anda telah keluar.", "ok")
    return redirect(url_for("login"))


@app.route("/cover/<name>")
def cover(name):
    if g.user is None:
        abort(403)
    return send_from_directory(app.config["UPLOAD_DIR"], secure_filename(name))


# ================================================================== ADMIN
def month_keys(n):
    d, keys = m.now().replace(day=1), []
    for _ in range(n):
        keys.append(d.strftime("%Y-%m"))
        d = (d - timedelta(days=1)).replace(day=1)
    return keys[::-1]


def monthly(n):
    return [{"label": k,
             "borrow": m.q("SELECT COUNT(*) FROM borrowings WHERE substr(borrow_date,1,7)=?", (k,), one=True)[0],
             "ret": m.q("SELECT COUNT(*) FROM borrowings WHERE substr(return_date,1,7)=?", (k,), one=True)[0]}
            for k in month_keys(n)]


def summary():
    s = lambda sql, a=(): m.q(sql, a, one=True)[0]
    return {
        "books": s("SELECT COUNT(*) FROM books WHERE is_deleted=0"),
        "users": s("SELECT COUNT(*) FROM users"),
        "borrowed_total": s("SELECT COUNT(*) FROM borrowings WHERE status IN ('DIPINJAM','DIKEMBALIKAN')"),
        "returned_total": s("SELECT COUNT(*) FROM borrowings WHERE status='DIKEMBALIKAN'"),
        "available": s("SELECT COALESCE(SUM(stock),0) FROM books WHERE is_deleted=0"),
        "on_loan": s("SELECT COUNT(*) FROM borrowings WHERE status='DIPINJAM'"),
        "pending": s("SELECT COUNT(*) FROM borrowings WHERE status='MENUNGGU'"),
        "late": s("SELECT COUNT(*) FROM borrowings WHERE status='DIPINJAM' AND due_date < ?", (today(),)),
    }



@app.route("/admin/dashboard")
@admin_only
def admin_dashboard():
    return render_template(
        "dashboard_admin.html",
        s=summary(),
        activities=m.q("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 8"),
        logins=m.q("SELECT * FROM audit_logs WHERE activity_type='Login' ORDER BY id DESC LIMIT 6")
    )



# ---------- buku
def book_form_data():
    f, errs = request.form, []
    d = {k: f.get(k, "").strip() for k in ("title", "author", "publisher", "category", "isbn", "description")}
    if not d["title"] or len(d["title"]) > 200:
        errs.append("Judul wajib diisi (maksimal 200 karakter).")
    if not d["author"] or len(d["author"]) > 120:
        errs.append("Penulis wajib diisi (maksimal 120 karakter).")
    if len(d["publisher"]) > 120 or len(d["description"]) > 2000:
        errs.append("Penerbit atau deskripsi terlalu panjang.")
    try:
        d["publication_year"] = int(f.get("publication_year", ""))
        if not 1000 <= d["publication_year"] <= m.now().year + 1:
            raise ValueError
    except ValueError:
        errs.append("Tahun terbit tidak valid.")
    try:
        d["stock"] = int(f.get("stock", ""))
        if not 0 <= d["stock"] <= 10000:
            raise ValueError
    except ValueError:
        errs.append("Stok harus angka 0 sampai 10000.")
    if not m.q("SELECT 1 FROM categories WHERE name=?", (d["category"],), one=True):
        errs.append("Kategori tidak valid.")
    if d["isbn"]:
        digits = re.sub(r"[-\s]", "", d["isbn"])
        if not re.fullmatch(r"\d{9}[\dXx]|\d{13}", digits):
            errs.append("ISBN harus 10 atau 13 digit.")
        d["isbn"] = digits
    return d, errs


def save_cover(file):
    if not file or not file.filename:
        return None, None
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ("png", "jpg", "jpeg", "gif", "webp"):
        return None, "Cover harus berformat PNG, JPG, GIF, atau WEBP."
    head = file.stream.read(12)
    file.stream.seek(0)
    ok = (head.startswith(b"\x89PNG\r\n\x1a\n") or head[:3] == b"\xff\xd8\xff" or head[:6] in (b"GIF87a", b"GIF89a")
          or (head[:4] == b"RIFF" and head[8:12] == b"WEBP"))
    if not ok:
        return None, "Isi berkas bukan gambar yang valid."
    name = secrets.token_hex(12) + "." + ("jpg" if ext == "jpeg" else ext)
    file.save(os.path.join(app.config["UPLOAD_DIR"], name))
    return name, None


def isbn_taken(isbn, book_id=0):
    return bool(isbn) and m.q("SELECT 1 FROM books WHERE isbn=? AND is_deleted=0 AND id<>?", (isbn, book_id), one=True)


@app.route("/admin/books")
@admin_only
def admin_books():
    a = request.args
    w, p = " WHERE is_deleted=0", []
    if a.get("q"):
        w += " AND (title LIKE ? OR author LIKE ? OR isbn LIKE ?)"
        p += [f"%{a['q'].strip()}%"] * 3
    if a.get("category"):
        w += " AND category=?"
        p.append(a["category"])
    rows, pg = m.paginate("*", "books", w, p, "title COLLATE NOCASE", page_arg(), 10)
    return render_template("books.html", books=rows, pg=pg,
                           categories=m.q("SELECT * FROM categories ORDER BY name"))


@app.post("/admin/categories/add")
@admin_only
def admin_category_add():
    name = request.form.get("name", "").strip()
    if not 2 <= len(name) <= 50:
        flash("Nama kategori 2 sampai 50 karakter.", "error")
    elif m.q("SELECT 1 FROM categories WHERE name=?", (name,), one=True):
        flash("Kategori sudah ada.", "error")
    else:
        m.ex("INSERT INTO categories(name) VALUES(?)", (name,))
        m.log_activity("Tambah Kategori", f"Menambahkan kategori '{name}'")
        flash("Kategori ditambahkan.", "ok")
    return redirect(url_for("admin_books"))


@app.route("/admin/books/add", methods=["GET", "POST"])
@admin_only
def admin_book_add():
    cats = m.q("SELECT * FROM categories ORDER BY name")
    if request.method == "POST":
        d, errs = book_form_data()
        if isbn_taken(d.get("isbn")):
            errs.append("ISBN sudah terdaftar.")
        cover_name, cerr = save_cover(request.files.get("cover"))
        if cerr:
            errs.append(cerr)
        if errs:
            for e in errs:
                flash(e, "error")
            return render_template("book_form.html", book=request.form, categories=cats, mode="add")
        cur = m.ex("""INSERT INTO books(title,author,publisher,publication_year,category,isbn,stock,description,cover,created_at)
                      VALUES(?,?,?,?,?,?,?,?,?,?)""",
                   (d["title"], d["author"], d["publisher"], d["publication_year"], d["category"], d["isbn"],
                    d["stock"], d["description"], cover_name, m.ts()))
        m.log_activity("Tambah Buku", f"Menambahkan buku '{d['title']}' (ID {cur.lastrowid})",
                       f"stok awal: {d['stock']}; kategori: {d['category']}")
        flash("Buku berhasil ditambahkan.", "ok")
        return redirect(url_for("admin_books"))
    return render_template("book_form.html", book={}, categories=cats, mode="add")


@app.route("/admin/books/<int:bid>/edit", methods=["GET", "POST"])
@admin_only
def admin_book_edit(bid):
    old = m.q("SELECT * FROM books WHERE id=? AND is_deleted=0", (bid,), one=True)
    if not old:
        abort(404)
    cats = m.q("SELECT * FROM categories ORDER BY name")
    if request.method == "POST":
        d, errs = book_form_data()
        if isbn_taken(d.get("isbn"), bid):
            errs.append("ISBN sudah terdaftar.")
        cover_name, cerr = save_cover(request.files.get("cover"))
        if cerr:
            errs.append(cerr)
        if errs:
            for e in errs:
                flash(e, "error")
            return render_template("book_form.html", book=request.form, categories=cats, mode="edit", bid=bid, old=old)
        m.ex("""UPDATE books SET title=?,author=?,publisher=?,publication_year=?,category=?,isbn=?,stock=?,
                description=?,cover=COALESCE(?,cover) WHERE id=?""",
             (d["title"], d["author"], d["publisher"], d["publication_year"], d["category"], d["isbn"],
              d["stock"], d["description"], cover_name, bid))
        diff = [f"{k}: {old[k]} → {d[k]}" for k in ("title", "author", "publisher", "publication_year",
                                                       "category", "isbn", "stock", "description") if str(old[k] or "") != str(d[k])]
        if cover_name:
            diff.append("cover diganti")
        m.log_activity("Edit Buku", f"Mengubah buku '{old['title']}' (ID {bid})", "; ".join(diff) or "tidak ada perubahan data")
        flash("Buku berhasil diubah.", "ok")
        return redirect(url_for("admin_books"))
    return render_template("book_form.html", book=old, categories=cats, mode="edit", bid=bid, old=old)


@app.post("/admin/books/<int:bid>/delete")
@admin_only
def admin_book_delete(bid):
    with m.tx():
        b = m.q("SELECT * FROM books WHERE id=? AND is_deleted=0", (bid,), one=True)
        if not b:
            abort(404)
        if m.q("SELECT 1 FROM borrowings WHERE book_id=? AND status IN ('MENUNGGU','DIPINJAM')", (bid,), one=True):
            flash("Buku masih diajukan atau sedang dipinjam, tidak dapat dihapus.", "error")
        else:
            m.ex("UPDATE books SET is_deleted=1 WHERE id=?", (bid,))      # soft delete: riwayat transaksi tetap ada
            m.log_activity("Hapus Buku", f"Menghapus buku '{b['title']}' (ID {bid})", f"stok terakhir: {b['stock']}")
            flash("Buku dihapus dari katalog (riwayat transaksi tetap tersimpan).", "ok")
    return redirect(url_for("admin_books"))


# ---------- pengguna
def user_form_data(editing=False):
    f, errs = request.form, []
    d = {"full_name": f.get("full_name", "").strip(), "role": f.get("role", ""),
         "password": f.get("password", ""), "username": f.get("username", "").strip()}
    if not 2 <= len(d["full_name"]) <= 80:
        errs.append("Nama lengkap 2 sampai 80 karakter.")
    if d["role"] not in ("ADMIN", "USER"):
        errs.append("Role tidak valid.")
    if not editing and not USERNAME_RE.match(d["username"]):
        errs.append("Username 3-30 karakter (huruf, angka, titik, strip, garis bawah).")
    if (not editing or d["password"]) and not 8 <= len(d["password"]) <= 128:
        errs.append("Password minimal 8 karakter.")
    return d, errs


@app.route("/admin/users", methods=["GET", "POST"])
@admin_only
def admin_users():
    if request.method == "POST":
        d, errs = user_form_data()
        if m.q("SELECT 1 FROM users WHERE username=?", (d["username"],), one=True):
            errs.append("Username sudah dipakai.")
        if errs:
            for e in errs:
                flash(e, "error")
        else:
            m.ex("INSERT INTO users(username,full_name,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                 (d["username"], d["full_name"], generate_password_hash(d["password"]), d["role"], m.ts()))
            m.log_activity("Tambah Pengguna", f"Menambahkan pengguna '{d['username']}'", f"role: {d['role']}")
            flash("Pengguna ditambahkan.", "ok")
        return redirect(url_for("admin_users"))
    return render_template("users.html", users=m.q("SELECT * FROM users ORDER BY id"), now=m.ts())


@app.route("/admin/users/<int:uid>/edit", methods=["GET", "POST"])
@admin_only
def admin_user_edit(uid):
    u = m.q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    if not u:
        abort(404)
    if request.method == "POST":
        d, errs = user_form_data(editing=True)
        if u["id"] == g.user["id"] and d["role"] != u["role"]:
            errs.append("Anda tidak dapat mengubah role akun Anda sendiri.")
        if errs:
            for e in errs:
                flash(e, "error")
            return render_template("user_form.html", u=u)
        diff = []
        if d["full_name"] != u["full_name"]:
            diff.append(f"nama: {u['full_name']} → {d['full_name']}")
        if d["role"] != u["role"]:
            diff.append(f"role: {u['role']} → {d['role']}")
        m.ex("UPDATE users SET full_name=?, role=? WHERE id=?", (d["full_name"], d["role"], uid))
        if d["password"]:
            m.ex("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(d["password"]), uid))
            diff.append("password direset")
        if request.form.get("unlock"):
            m.ex("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (uid,))
            diff.append("akun dibuka kuncinya")
        m.log_activity("Edit Pengguna", f"Mengubah data pengguna '{u['username']}'", "; ".join(diff) or "tidak ada perubahan")
        flash("Data pengguna diperbarui.", "ok")
        return redirect(url_for("admin_users"))
    return render_template("user_form.html", u=u)


# ---------- peminjaman & pengembalian (admin)
BORROW_SELECT = """b.*, u.username, u.full_name, k.title, k.is_deleted AS book_deleted,
                   a.username AS approver, c.username AS confirmer"""
BORROW_FROM = """borrowings b JOIN users u ON u.id=b.user_id JOIN books k ON k.id=b.book_id
                 LEFT JOIN users a ON a.id=b.approved_by LEFT JOIN users c ON c.id=b.confirmed_by"""


def borrow_where(date_col, user_id=None, statuses=None):
    a, w, p = request.args, [], []
    if user_id:
        w.append("b.user_id=?")
        p.append(user_id)
    if statuses:
        w.append("b.status IN (%s)" % ",".join("?" * len(statuses)))
        p += statuses
    if a.get("q"):
        w.append("(u.username LIKE ? OR u.full_name LIKE ? OR k.title LIKE ?)")
        p += [f"%{a['q'].strip()}%"] * 3
    if a.get("status") in ("MENUNGGU", "DITOLAK", "DIPINJAM", "DIKEMBALIKAN") and not statuses:
        w.append("b.status=?")
        p.append(a["status"])
    if clean_date(a.get("date_from")):
        w.append(f"substr(b.{date_col},1,10)>=?")
        p.append(a["date_from"])
    if clean_date(a.get("date_to")):
        w.append(f"substr(b.{date_col},1,10)<=?")
        p.append(a["date_to"])
    return (" WHERE " + " AND ".join(w)) if w else "", p


@app.route("/admin/borrowings")
@admin_only
def admin_borrowings():
    w, p = borrow_where("request_date")
    rows, pg = m.paginate(BORROW_SELECT, BORROW_FROM, w, p, "b.id DESC", page_arg(), 10)
    return render_template("borrowings.html", rows=decorate(rows), pg=pg)


@app.post("/admin/borrowings/<int:bid>/<action>")
@admin_only
def admin_borrowing_decide(bid, action):
    if action not in ("approve", "reject"):
        abort(404)
    with m.tx():
        b = m.q("""SELECT b.*, k.title, k.stock, u.username FROM borrowings b
                   JOIN books k ON k.id=b.book_id JOIN users u ON u.id=b.user_id WHERE b.id=?""", (bid,), one=True)
        if not b:
            abort(404)
        if b["status"] != "MENUNGGU":
            flash("Pengajuan ini sudah diproses.", "error")
        elif action == "reject":
            m.ex("UPDATE borrowings SET status='DITOLAK', approval_date=?, approved_by=? WHERE id=? AND status='MENUNGGU'",
                 (m.ts(), g.user["id"], bid))
            m.log_activity("Tolak Peminjaman", f"Menolak pengajuan '{b['title']}' oleh {b['username']}", f"ID transaksi {bid}")
            flash("Pengajuan ditolak.", "ok")
        elif b["stock"] < 1:
            flash("Stok buku habis, pengajuan tidak dapat disetujui.", "error")
        else:
            due = (m.now() + timedelta(days=app.config["LOAN_DAYS"])).strftime("%Y-%m-%d")
            m.ex("""UPDATE borrowings SET status='DIPINJAM', approval_date=?, borrow_date=?, due_date=?, approved_by=?
                    WHERE id=? AND status='MENUNGGU'""", (m.ts(), m.ts(), due, g.user["id"], bid))
            m.ex("UPDATE books SET stock=stock-1 WHERE id=?", (b["book_id"],))
            m.log_activity("Setujui Peminjaman", f"Menyetujui pengajuan '{b['title']}' oleh {b['username']}",
                           f"ID transaksi {bid}; batas kembali {due}; stok {b['stock']} → {b['stock'] - 1}")
            flash("Pengajuan disetujui. Stok berkurang.", "ok")
    return redirect(request.referrer or url_for("admin_borrowings"))


@app.route("/admin/returns")
@admin_only
def admin_returns():
    active = decorate(m.q(f"SELECT {BORROW_SELECT} FROM {BORROW_FROM} WHERE b.status='DIPINJAM' ORDER BY b.due_date"))
    w, p = borrow_where("return_date", statuses=["DIKEMBALIKAN"])
    rows, pg = m.paginate(BORROW_SELECT, BORROW_FROM, w, p, "b.return_date DESC", page_arg(), 10)
    return render_template("returns.html", active=active, rows=decorate(rows), pg=pg)


@app.post("/admin/returns/<int:bid>/confirm")
@admin_only
def admin_return_confirm(bid):
    with m.tx():
        b = m.q("SELECT b.*, k.title, k.stock, u.username FROM borrowings b JOIN books k ON k.id=b.book_id "
                "JOIN users u ON u.id=b.user_id WHERE b.id=?", (bid,), one=True)
        if not b:
            abort(404)
        cur = m.ex("UPDATE borrowings SET status='DIKEMBALIKAN', return_date=?, confirmed_by=? WHERE id=? AND status='DIPINJAM'",
                   (m.ts(), g.user["id"], bid))
        if cur.rowcount != 1:                                  # cegah pengembalian ganda
            flash("Buku ini sudah dikembalikan atau belum dipinjam.", "error")
        else:
            m.ex("UPDATE books SET stock=stock+1 WHERE id=?", (b["book_id"],))
            m.log_activity("Konfirmasi Pengembalian", f"Mengonfirmasi pengembalian '{b['title']}' dari {b['username']}",
                           f"ID transaksi {bid}; stok {b['stock']} → {b['stock'] + 1}")
            flash("Pengembalian dikonfirmasi. Stok bertambah.", "ok")
    return redirect(url_for("admin_returns"))


# ---------- audit log & riwayat aktivitas
def audit_filters():
    a, w, p = request.args, [], []
    if a.get("q"):
        w.append("username LIKE ?")
        p.append(f"%{a['q'].strip()}%")
    if a.get("role") in ("ADMIN", "USER"):
        w.append("role=?")
        p.append(a["role"])
    if clean_date(a.get("date_from")):
        w.append("substr(created_at,1,10)>=?")
        p.append(a["date_from"])
    if clean_date(a.get("date_to")):
        w.append("substr(created_at,1,10)<=?")
        p.append(a["date_to"])
    act = a.get("activity")
    if act == "Logout":
        w.append("logout_time IS NOT NULL AND status='Selesai'")
    elif act == "Session Expired":
        w.append("status='Session Expired'")
    elif act in AUDIT_TYPES:
        w.append("activity_type=?")
        p.append(act)
    return (" WHERE " + " AND ".join(w)) if w else "", p, ("id ASC" if a.get("sort") == "oldest" else "id DESC")


@app.route("/admin/audit-logs")
@admin_only
def admin_audit():
    m.sweep_expired(app.config["SESSION_MINUTES"])
    w, p, order = audit_filters()
    rows, pg = m.paginate("*", "audit_logs", w, p, order, page_arg(), 15)
    return render_template("audit_logs.html", rows=rows, pg=pg, types=AUDIT_TYPES + ["Logout", "Session Expired"])


@app.route("/admin/audit-logs/export.csv")
@admin_only
def admin_audit_export():
    m.sweep_expired(app.config["SESSION_MINUTES"])
    w, p, order = audit_filters()
    rows = m.q(f"SELECT * FROM audit_logs{w} ORDER BY {order}", p)
    data = [["No", "Username", "Role", "Aktivitas", "Detail", "Tanggal", "Jam Login", "Jam Logout", "Durasi (detik)", "IP Address", "Browser", "Status"]]
    for i, r in enumerate(rows, 1):
        data.append([i, r["username"], r["role"], r["activity_type"], r["detail"], m.parse(r["login_time"]).strftime("%Y-%m-%d"),
                     ftime(r["login_time"]), ftime(r["logout_time"]) if r["logout_time"] else "", r["duration"],
                     r["ip_address"], r["user_agent"], r["status"]])
    return csv_response("audit_log.csv", data)


@app.route("/admin/activity-logs")
@admin_only
def admin_activity():
    a, w, p = request.args, [], []
    if a.get("q"):
        w.append("(username LIKE ? OR description LIKE ? OR changes LIKE ?)")
        p += [f"%{a['q'].strip()}%"] * 3
    if a.get("role") in ("ADMIN", "USER"):
        w.append("role=?")
        p.append(a["role"])
    if a.get("activity"):
        w.append("activity_type=?")
        p.append(a["activity"])
    if clean_date(a.get("date_from")):
        w.append("substr(created_at,1,10)>=?")
        p.append(a["date_from"])
    if clean_date(a.get("date_to")):
        w.append("substr(created_at,1,10)<=?")
        p.append(a["date_to"])
    where = (" WHERE " + " AND ".join(w)) if w else ""
    rows, pg = m.paginate("*", "activity_logs", where, p, "id DESC", page_arg(), 15)
    types = [r[0] for r in m.q("SELECT DISTINCT activity_type FROM activity_logs ORDER BY 1")]
    return render_template("activity_logs.html", rows=rows, pg=pg, types=types)


# ---------- laporan
def report_data():
    top_books = m.q("""SELECT k.title, COUNT(*) AS total FROM borrowings b JOIN books k ON k.id=b.book_id
                       WHERE b.status IN ('DIPINJAM','DIKEMBALIKAN') GROUP BY k.id ORDER BY total DESC, k.title LIMIT 5""")
    top_users = m.q("""SELECT u.username, u.full_name, COUNT(*) AS total FROM borrowings b JOIN users u ON u.id=b.user_id
                       WHERE b.status IN ('DIPINJAM','DIKEMBALIKAN') GROUP BY u.id ORDER BY total DESC, u.username LIMIT 5""")
    late = decorate(m.q(f"SELECT {BORROW_SELECT} FROM {BORROW_FROM} WHERE b.status='DIPINJAM' AND b.due_date < ? ORDER BY b.due_date", (today(),)))
    return summary(), monthly(12), top_books, top_users, late


@app.route("/admin/reports")
@admin_only
def admin_reports():
    s, mon, tb, tu, late = report_data()
    return render_template(
        "reports.html",
        s=s,
        monthly=mon,
        top_books=tb,
        top_users=tu,
        late=late
    )


@app.route("/admin/reports/export.csv")
@admin_only
def admin_reports_export():
    s, mon, tb, tu, late = report_data()
    rows = [["LAPORAN PERPUSTAKAAN", m.ts()], [], ["Ringkasan"],
            ["Total buku", s["books"]], ["Total peminjaman", s["borrowed_total"]], ["Total pengembalian", s["returned_total"]],
            ["Sedang dipinjam", s["on_loan"]], ["Menunggu persetujuan", s["pending"]], ["Terlambat", s["late"]], [],
            ["Peminjaman per bulan"], ["Bulan", "Peminjaman", "Pengembalian"]]
    rows += [[c["label"], c["borrow"], c["ret"]] for c in mon]
    rows += [[], ["Buku paling sering dipinjam"], ["Judul", "Jumlah"]] + [[r["title"], r["total"]] for r in tb]
    rows += [[], ["Pengguna paling aktif"], ["Username", "Nama", "Jumlah"]] + [[r["username"], r["full_name"], r["total"]] for r in tu]
    rows += [[], ["Peminjaman terlambat"], ["Peminjam", "Judul", "Batas kembali"]] + [[r["username"], r["title"], r["due_date"]] for r in late]
    return csv_response("laporan_perpustakaan.csv", rows)


# ================================================================== USER
@app.route("/user/dashboard")
@user_only
def user_dashboard():
    uid = g.user["id"]
    s = lambda st: m.q("SELECT COUNT(*) FROM borrowings WHERE user_id=? AND status=?", (uid, st), one=True)[0]
    mine = decorate(m.q(f"SELECT {BORROW_SELECT} FROM {BORROW_FROM} WHERE b.user_id=? ORDER BY b.id DESC LIMIT 5", (uid,)))
    newest = m.q("SELECT * FROM books WHERE is_deleted=0 ORDER BY id DESC LIMIT 4")
    recommended = m.q("""SELECT k.*, COUNT(b.id) AS total FROM books k LEFT JOIN borrowings b ON b.book_id=k.id
                         AND b.status IN ('DIPINJAM','DIKEMBALIKAN') WHERE k.is_deleted=0 AND k.stock>0
                         GROUP BY k.id ORDER BY total DESC, k.title LIMIT 4""")
    return render_template("dashboard_user.html", borrowed=s("DIPINJAM"), returned=s("DIKEMBALIKAN"),
                           pending=s("MENUNGGU"), mine=mine, newest=newest, recommended=recommended)


@app.route("/user/books")
@user_only
def user_catalog():
    a, w, p = request.args, " WHERE is_deleted=0", []
    if a.get("q"):
        w += " AND (title LIKE ? OR author LIKE ? OR publisher LIKE ?)"
        p += [f"%{a['q'].strip()}%"] * 3
    if a.get("category"):
        w += " AND category=?"
        p.append(a["category"])
    rows, pg = m.paginate("*", "books", w, p, "title COLLATE NOCASE", page_arg(), 9)
    return render_template("catalog.html", books=rows, pg=pg, categories=m.q("SELECT * FROM categories ORDER BY name"))


@app.route("/user/books/<int:bid>")
@user_only
def user_catalog_detail(bid):
    b = m.q("SELECT * FROM books WHERE id=? AND is_deleted=0", (bid,), one=True)
    if not b:
        abort(404)
    existing = m.q("SELECT status FROM borrowings WHERE user_id=? AND book_id=? AND status IN ('MENUNGGU','DIPINJAM')",
                   (g.user["id"], bid), one=True)
    return render_template("book_detail.html", b=b, existing=existing)


@app.post("/user/books/<int:bid>/borrow")
@user_only
def user_borrow(bid):
    with m.tx():
        b = m.q("SELECT * FROM books WHERE id=? AND is_deleted=0", (bid,), one=True)
        if not b:
            abort(404)
        active = m.q("SELECT COUNT(*) FROM borrowings WHERE user_id=? AND status IN ('MENUNGGU','DIPINJAM')",
                     (g.user["id"],), one=True)[0]
        if b["stock"] < 1:
            flash("Stok buku habis, pengajuan tidak dapat dibuat.", "error")
        elif m.q("SELECT 1 FROM borrowings WHERE user_id=? AND book_id=? AND status IN ('MENUNGGU','DIPINJAM')",
                 (g.user["id"], bid), one=True):
            flash("Anda sudah mengajukan atau sedang meminjam buku ini.", "error")
        elif active >= app.config["MAX_ACTIVE_LOANS"]:
            flash(f"Batas pengajuan/peminjaman aktif adalah {app.config['MAX_ACTIVE_LOANS']} buku.", "error")
        else:
            t = m.ts()
            cur = m.ex("INSERT INTO borrowings(user_id,book_id,request_date,status,created_at) VALUES(?,?,?,?,?)",
                       (g.user["id"], bid, t, "MENUNGGU", t))
            m.log_activity("Ajukan Peminjaman", f"Mengajukan peminjaman '{b['title']}'", f"ID transaksi {cur.lastrowid}")
            flash("Pengajuan peminjaman terkirim. Menunggu persetujuan admin.", "ok")
    return redirect(url_for("user_borrowings"))


@app.route("/user/borrowings")
@user_only
def user_borrowings():
    rows = decorate(m.q(f"SELECT {BORROW_SELECT} FROM {BORROW_FROM} WHERE b.user_id=? AND b.status IN ('MENUNGGU','DIPINJAM') "
                        "ORDER BY b.id DESC", (g.user["id"],)))
    return render_template("my_borrowings.html", rows=rows)


@app.route("/user/history/borrowings")
@user_only
def user_history_borrow():
    w, p = borrow_where("request_date", user_id=g.user["id"])
    rows, pg = m.paginate(BORROW_SELECT, BORROW_FROM, w, p, "b.id DESC", page_arg(), 10)
    return render_template("history.html", kind="borrow", rows=decorate(rows), pg=pg)


@app.route("/user/history/returns")
@user_only
def user_history_return():
    w, p = borrow_where("return_date", user_id=g.user["id"], statuses=["DIKEMBALIKAN"])
    rows, pg = m.paginate(BORROW_SELECT, BORROW_FROM, w, p, "b.return_date DESC", page_arg(), 10)
    return render_template("history.html", kind="return", rows=decorate(rows), pg=pg)


@app.route("/user/profile", methods=["GET", "POST"])
@user_only
def user_profile():
    if request.method == "POST":
        if request.form.get("action") == "password":
            cur, new, conf = (request.form.get(k, "") for k in ("current", "new", "confirm"))
            if not check_password_hash(g.user["password_hash"], cur):
                flash("Password saat ini salah.", "error")
            elif not 8 <= len(new) <= 128 or new != conf:
                flash("Password baru minimal 8 karakter dan harus sama dengan konfirmasi.", "error")
            else:
                m.ex("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), g.user["id"]))
                m.log_activity("Ubah Password", "Mengubah password akun sendiri")
                flash("Password berhasil diubah.", "ok")
        else:
            name = request.form.get("full_name", "").strip()
            if not 2 <= len(name) <= 80:
                flash("Nama lengkap 2 sampai 80 karakter.", "error")
            else:
                m.ex("UPDATE users SET full_name=? WHERE id=?", (name, g.user["id"]))
                m.log_activity("Edit Profil", "Mengubah profil sendiri", f"nama: {g.user['full_name']} → {name}")
                flash("Profil diperbarui.", "ok")
        return redirect(url_for("user_profile"))
    mine = m.q("SELECT * FROM activity_logs WHERE user_id=? ORDER BY id DESC LIMIT 8", (g.user["id"],))
    return render_template("profile.html", mine=mine)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
