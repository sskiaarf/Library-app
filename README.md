# Sistem Informasi Peminjaman Buku Perpustakaan

Flask + SQLite + Docker, tema Nude Aesthetic. Tugas *Secure Containerized Application*
(Build → Containerize → Test → Secure → Document).

## Akun awal
| Role | Username | Password |
|---|---|---|
| ADMIN | `admin` | isi `ADMIN_PASSWORD` di `.env` |
| USER | `mahasiswa` | isi `USER_PASSWORD` di `.env` |

## Menjalankan dengan Docker Desktop
```powershell
Copy-Item .env.example .env      # lalu edit .env dan isi 3 nilainya, simpan (Ctrl+S)
docker compose up -d --build
```
Buka http://localhost:5000. Berhenti: `docker compose down` (data tetap di volume `library_data`).

Tanpa compose:
```powershell
docker build -t library-app .
docker run -d --name library-app -p 5000:5000 --env-file .env -v library_data:/app/instance library-app
```

## Menjalankan dari VS Code (tanpa Docker)
```powershell
python -m venv venv ; venv\Scripts\activate
pip install -r requirements.txt
$env:SECRET_KEY="..." ; $env:ADMIN_PASSWORD="..." ; $env:USER_PASSWORD="..."
python app.py
```

## Reset database / password awal
Akun awal dibuat sekali saat database pertama kali terbentuk. Untuk mengulang:
`docker compose down -v` (menghapus volume) lalu `docker compose up -d --build`.

## Bukti keamanan (untuk laporan)
```powershell
docker compose exec web whoami                 # appuser
docker compose exec web id                     # uid=1001
docker compose exec web ls /app/.env           # No such file (secret tidak ada di image)
Select-String -Path app.py,config.py,models.py -Pattern "ADMIN_PASSWORD|SECRET_KEY"   # hanya os.environ, tanpa nilai
docker history library-app                     # tidak ada secret di layer
docker compose logs web                        # log akses
```

## Fitur
- Login, lockout 5x salah password selama 5 menit (backend, dengan countdown), hash Werkzeug
- RBAC ADMIN/USER, HTTP 403 dua arah (ADMIN↔USER), diperiksa di backend pada tiap request
- CRUD buku (+cover), kategori, pengguna; peminjaman dengan persetujuan admin; pengembalian
- Audit Log (sesi login/logout, IP, browser, durasi, filter, pagination, export CSV)
- Riwayat Aktivitas, riwayat peminjaman/pengembalian, laporan + export CSV
- CSRF (Flask-WTF), query berparameter, autoescape Jinja2, header keamanan (CSP, nosniff, X-Frame-Options)

## Catatan
- IP address di Docker Desktop biasanya tampil sebagai IP gateway Docker, bukan IP asli browser.
- Aplikasi memakai HTTP lokal. Untuk HTTPS gunakan reverse proxy dan set `SESSION_COOKIE_SECURE=1`.
