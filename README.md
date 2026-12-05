# PosturGuard — Security Posture Scanner (Laravel Go)

Tool audit keamanan pasif internal untuk memeriksa postur keamanan **domain milik sendiri** dari sisi luar, tanpa eksploitasi dan tanpa payload serangan. Dibangun menggunakan **Laravel for Go (`go.laravel.com v0.2.0`)**, SQLite/PostgreSQL, dan Inertia + React + TypeScript.

---

## Cakupan 7 Lapis Pemeriksaan

1. **TLS & Sertifikat (`tls`)** — Masa berlaku sertifikat (`< 30 hari` / kedaluwarsa), kecocokan hostname, penolakan TLS 1.0/1.1, cipher lemah (`RC4`, `3DES`, `NULL`), header `Strict-Transport-Security`, dan redirect HTTP ke HTTPS.
2. **Header & Cookie (`headers`)** — `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, atribut cookie (`Secure`, `HttpOnly`, `SameSite`), kebocoran header `Server` / `X-Powered-By`, serta misconfiguration CORS.
3. **DNS Security (`dns`)** — Record `SPF`, `DMARC`, dan `CAA` (query DNS tipe 257).
4. **File Sensitif & Endpoint Debug (`sensitive_files`)** — Pemeriksaan pasif `GET` dengan `Range: bytes=0-1023` (maksimal 1 KB, anti-soft-404) untuk `/.env`, `/.env.local`, `/.git/config`, `/.git/HEAD`, `/backup.zip`, `/database.sql`, `/storage/logs/laravel.log`, `/app.js.map`, `/main.js.map`, `/phpinfo.php`, `/server-status`, `/metrics`, `/debug/pprof/`, `/_debugbar/open`, `/telescope`, `/actuator/env`, dan `/.DS_Store`.
5. **Mixed Content (`mixed_content`)** — Deteksi `<script>`, `<link>`, `<img>`, `<form action="http://...">`, dan `<iframe src="http://...">` pada halaman HTTPS.
6. **Library Frontend & CVE (`libraries`)** — Deteksi versi `jQuery`, `Bootstrap`, `Vue`, `React`, `Angular`, `Lodash` dan pencocokan ke database kerentanan `osv.dev`.
7. **Port Sensitif (`ports`)** — TCP connect pasif singkat (tanpa payload) untuk mendeteksi port terbuka ke publik (`3306`, `5432`, `6379`, `27017`, `9200`, `21`, `3389`, `22`).

---

## Prasyarat Lokal

- **Go** `1.27+`
- **Node.js** LTS (v20/v22/v24) & `npm`
- **SQLite** (default MVP, pure Go tanpa CGO) atau PostgreSQL

---

## Konfigurasi Environment (`.env`)

Salin `.env.example` ke `.env` (jika belum ada):

```bash
cp .env.example .env
```

Konfigurasi penting di `.env`:

```env
APP_URL=http://localhost:8000
DATABASE_URL=sqlite:storage/database.sqlite

# Gunakan "sync" untuk 1 terminal tanpa worker terpisah, atau "database" + queue:work
QUEUE_CONNECTION=sync

# Kontrol keamanan & batas scanner
SCAN_ENABLED=true
MAX_DOMAINS=5
SCANNER_USER_AGENT=LaravelGoSecurityScanner/1.0 (+mailto:security@localhost)

# Mode Internal (opsional, tanpa DNS TXT jika 3 kontrol aktif):
# 1. TARGET_ALLOWLIST terisi, 2. HOST=127.0.0.1/privat, 3. ADMIN_TOKEN terisi
INTERNAL_MODE=false
TARGET_ALLOWLIST=
ADMIN_TOKEN=
HOST=127.0.0.1
```

---

## Cara Menjalankan di Lokal

### 1. Build Frontend & Binary (Opsional jika pakai `go run .`)

```bash
npm install
npm run build
go build -o app .
```

### 2. Jalankan Migrasi Database

```bash
./app migrate
# atau: go run . migrate
```

Cek status migrasi:

```bash
./app migrate:status
```

### 3. Jalankan Aplikasi

**Opsi A — Mode Development (`laravel` CLI):**
Menjalankan web server, Vite dev server, dan queue worker sekaligus:
```bash
laravel dev
```

**Opsi B — Single Binary (`./app`):**
- Jika `QUEUE_CONNECTION=sync` di `.env`:
  ```bash
  ./app serve
  ```
- Jika `QUEUE_CONNECTION=database` di `.env`, jalankan di 2 terminal:
  ```bash
  # Terminal 1
  ./app serve

  # Terminal 2
  ./app queue:work
  ```

Buka aplikasi di browser: `http://localhost:8000` (atau port yang ditampilkan oleh `serve`).

---

## Cara Penggunaan

### Mode Normal (Verifikasi DNS TXT Wajib)
1. Buka Dashboard (`/`), masukkan domain milik Anda (misal `contoh.id`), centang pernyataan kepemilikan, lalu klik **Daftarkan Domain**.
2. Salin value TXT record (`laravel-go-security-verify=<token>`) dan pasang pada DNS domain Anda.
3. Klik **Verifikasi DNS**.
4. Setelah berstatus **Terverifikasi**, klik **Jalankan Scan** untuk melihat laporan skor `0–100`, ringkasan per lapis, filter temuan berdasarkan lapis/severity, bukti, dan tombol **Salin perbaikan**.

### Mode Internal (Tanpa DNS TXT)
Aktif hanya jika ketiga kontrol di `.env` terpenuhi:
1. `INTERNAL_MODE=true` dan `TARGET_ALLOWLIST=domain1.id,domain2.id` terisi.
2. `HOST=127.0.0.1` (listen lokal/privat, bukan publik).
3. `ADMIN_TOKEN=<token-rahasia>` terisi.

Di Dashboard, masukkan `ADMIN_TOKEN` pada panel **Autentikasi Admin (Mode Internal)**, lalu domain di dalam `TARGET_ALLOWLIST` dapat langsung dipindai.

---

## Endpoint API & Health

- `GET /api/targets` / `POST /api/targets`
- `GET /api/targets/{target}`
- `POST /api/targets/{target}/verify`
- `GET /api/scans` / `POST /api/scans`
- `GET /api/scans/{scan}`
- `GET /api/scans/{scan}/findings`
- `GET /health` & `GET /health/worker`

---

## Pengujian & Verifikasi

```bash
go test -count=1 ./...
go vet ./...
npm run types:check
npm run build
```
