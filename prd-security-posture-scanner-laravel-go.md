PRD — Security Posture Scanner (Laravel Go)
Versi: 1.0
Tanggal: 4 Desember 2026
Status: siap dieksekusi
Eksekutor: Antigravity
Verifikator: Hermes (independen)
Stack: Laravel Go (beta 0.x), SQLite/Postgres, queue worker, single binary

1. Ringkasan
Tool internal untuk memeriksa postur keamanan domain milik sendiri dari sisi luar, tanpa mengeksploitasi apa pun. Menghasilkan skor, temuan per lapis, bukti, dan perbaikan yang bisa langsung dipasang.

Enam lapis: TLS, header & cookie, DNS, file sensitif, mixed content, dan library frontend.

Tool ini bukan vulnerability scanner ofensif, bukan layanan publik, dan tidak boleh memindai domain pihak ketiga.

2. Tujuan
1.
Menemukan kesalahan konfigurasi yang bisa dilihat dari luar dalam hitungan menit
2.
Memberi urutan prioritas berdasarkan severity, bukan jumlah temuan
3.
Menyediakan bukti (request/response) yang bisa diverifikasi
4.
Menutup celah paling fatal lebih dulu: file sensitif dan debug mode
3. Non-tujuan
Tidak mengeksploitasi, mem-bypass autentikasi, atau mengirim payload serangan
Tidak melakukan brute force direktori, subdomain, atau kredensial
Tidak memindai domain yang tidak terverifikasi kepemilikannya
Tidak menjadi layanan SaaS publik pada versi ini
Tidak menggantikan pentest manual atau audit kode
4. Dasar hukum dan etika
Hanya domain yang lolos verifikasi kepemilikan (DNS TXT) yang boleh dipindai
Setiap scan dicatat: siapa, domain, waktu, hasil ringkas
Tidak ada opsi untuk mematikan verifikasi
Tool menolak IP publik acak, localhost, dan alamat privat
Pengguna wajib menyetujui pernyataan: "Saya memiliki atau berwenang atas domain ini"
Pelanggaran izin scan di Indonesia dapat masuk Pasal 30 UU ITE. Verifikasi bukan formalitas.

Mode internal (tanpa TXT)
Untuk pemakaian sendiri di jaringan internal, verifikasi TXT boleh dilewati hanya jika tiga kontrol pengganti ini aktif:

1. TARGET_ALLOWLIST berisi domain yang boleh dipindai (hardcoded di env)
2. Aplikasi hanya listen di 127.0.0.1 atau interface privat, tidak pernah publik
3. Akses memerlukan autentikasi admin
Tanpa allowlist, bug sekecil apa pun — termasuk SSRF — mengubah tool ini menjadi scanner domain sembarang. Allowlist adalah pengganti verifikasi, bukan opsional.

Jika nanti tool dibuka untuk pengguna lain, verifikasi TXT wajib diaktifkan kembali.

5. Persona
Persona	Kebutuhan
Pemilik produk	Tahu domainnya aman atau tidak, tanpa istilah rumit
Engineer	Bukti teknis dan perbaikan yang bisa langsung dipasang
Auditor internal	Riwayat scan dan perbandingan antar waktu
6. Arsitektur
graph TD
    U[User] -->|POST /targets| A[Target Controller]
    A --> B[Buat token verifikasi]
    B --> C[User pasang TXT record]
    C -->|POST /targets/id/verify| D[DNS Verifier]
    D -->|valid| E[Target verified]
    D -->|invalid| F[Tolak + alasan]
    E -->|POST /scans| G[Scan Queue]
    G --> H[Worker: 6 pemeriksaan]
    H --> I[Findings + skor]
    I --> J[Report page]
    H --> K[Audit log]
7. Alur scan
flowchart TD
    A[Scan diminta] --> B{Target verified?}
    B -- Tidak --> C[Tolak 403]
    B -- Ya --> D{Rate limit terpenuhi?}
    D -- Tidak --> E[Tolak 429]
    D -- Ya --> F[Buat scan status queued]
    F --> G[Worker ambil job]
    G --> H[1. TLS check]
    H --> I[2. Header dan cookie]
    I --> J[3. DNS records]
    J --> K[4. File sensitif]
    K --> L[5. Mixed content]
    L --> M[6. Library CVE]
    M --> N[Hitung skor]
    N --> O[Simpan findings]
    O --> P[Tandai selesai]
    P --> Q[Render laporan]
    H -.error.-> R[Catat layer gagal, lanjut layer lain]
    I -.error.-> R
    J -.error.-> R
    K -.error.-> R
    L -.error.-> R
    M -.error.-> R
    R --> N
Prinsip: satu lapis gagal tidak membatalkan scan. Lapis yang gagal ditandai unknown, bukan pass.

8. Enam lapis pemeriksaan
8.1 TLS
Yang diperiksa:

Masa berlaku sertifikat (peringatan < 30 hari)
Chain valid dan hostname cocok
Protokol: tolak TLS 1.0 dan 1.1
Cipher lemah (RC4, 3DES, NULL)
HSTS ada dan max-age memadai
Redirect HTTP ke HTTPS
Severity:

Sertifikat kedaluwarsa / tidak cocok   critical
TLS 1.0 atau 1.1 aktif                 high
Cipher lemah                           high
HSTS tidak ada                         medium
Sertifikat < 30 hari                   low
8.2 Header dan cookie
Header:

Content-Security-Policy
Strict-Transport-Security
X-Content-Type-Options
X-Frame-Options
Referrer-Policy
Permissions-Policy
Cookie:

Secure
HttpOnly
SameSite (Lax/Strict)
Tidak ada nama cookie yang membocorkan stack
Severity: CSP tidak ada = medium; cookie sesi tanpa HttpOnly = high; Secure tidak ada = high.

8.3 DNS
SPF     ada, satu record, -all lebih baik dari ~all
DMARC   ada, p=quarantine/reject lebih baik dari none
CAA     ada, membatasi penerbit sertifikat
DNSSEC  opsional, dinilai informatif
Severity: DMARC tidak ada = medium; SPF tidak ada = medium; CAA tidak ada = low.

8.4 File sensitif
Path yang diperiksa (hanya GET/HEAD, maksimal 1 KB):

/.env
/.env.local
/.git/config
/.git/HEAD
/backup.zip
/database.sql
/storage/logs/laravel.log
/app.js.map
/main.js.map
/phpinfo.php
Aturan:

Gunakan Range: bytes=0-1023
Deteksi berdasarkan status 200 + content-type + pola isi, bukan hanya status
Halaman 200 tapi berisi HTML 404 tidak dihitung temuan
Jangan mengunduh file penuh
Severity: .env atau .git terbuka = critical; log terbuka = high; source map = low.

8.5 Mixed content
Ambil HTML halaman utama, cari resource http://:

<script src="http://...">
<link href="http://...">
<img src="http://...">
Severity: script = high; style/gambar = low.

8.6 Library frontend
Deteksi versi dari HTML dan bundle:

jQuery, Bootstrap, Vue, React, Angular, Lodash
Cocokkan ke CVE lewat osv.dev API (query per paket + versi). Jika versi tidak terdeteksi, tandai unknown, jangan menebak.

Severity mengikuti skor CVE: critical/high/medium/low.

9. Model data
targets
  id, domain, token, verified_at, created_at

scans
  id, target_id, status, score, started_at, finished_at, error

findings
  id, scan_id, layer, severity, title, evidence, remediation, cve_id

audit_logs
  id, actor, action, target, ip, created_at
Status scan: queued, running, completed, partial, failed.

10. Skor
Mulai dari 100, kurangi per temuan:

critical  −25
high      −12
medium    −5
low       −1
Batas pengurangan per lapis: maksimal 30, supaya satu lapis tidak menghapus seluruh skor.

Band:

90–100  Baik
70–89   Perlu perhatian
50–69   Berisiko
<50     Kritis
Skor bukan pengganti judgment: satu temuan critical tetap harus ditangani walau skor 75.

11. API
POST /api/targets              {"domain": "contoh.id"}
GET  /api/targets/{id}
POST /api/targets/{id}/verify
POST /api/scans                {"target_id": "..."}
GET  /api/scans/{id}
GET  /api/scans/{id}/findings
Contoh respons temuan:

{
  "layer": "sensitive_files",
  "severity": "critical",
  "title": ".env dapat diunduh publik",
  "evidence": "GET /.env -> 200, text/plain, 812 bytes, mengandung APP_KEY=",
  "remediation": "Blokir dotfile di nginx: location ~ /\\.(?!well-known) { deny all; }",
  "cve_id": null
}
12. Halaman laporan
┌ Skor 62 · Berisiko ─────────────┐
│ 1 critical · 3 high · 6 medium  │
└─────────────────────────────────┘

Per lapis:
TLS            92   baik
Header         68   perlu perhatian
DNS            75   perlu perhatian
File sensitif  25   kritis   ← prioritas
Mixed content  95   baik
Library        80   perlu perhatian

Temuan (urut severity)
[CRITICAL] .env dapat diunduh
  Bukti: ...
  Perbaikan: ...
Setiap temuan punya tombol "salin perbaikan" agar engineer bisa langsung tempel ke config.

13. Anti-penyalahgunaan
Mode publik    : verifikasi DNS TXT wajib
Mode internal  : TARGET_ALLOWLIST wajib + bind 127.0.0.1/private + auth admin
Maksimal 5 domain per akun
1 scan per domain per 5 menit
Scan hanya GET/HEAD, tanpa payload
Tolak IP privat, localhost, dan metadata cloud (kecuali target internal yang di-allowlist)
User-Agent menyertakan kontak
Kill switch: hentikan semua scan dari env var
Audit log tidak bisa dihapus dari UI
14. Arsitektur Laravel Go
routes/api
  targets.go
  scans.go

app/checks
  tls.go
  headers.go
  dns.go
  files.go
  mixed.go
  libraries.go

app/jobs
  scan_target.go

app/models
  target.go
  scan.go
  finding.go

migrations
  001_targets
  002_scans
  003_findings
  004_audit_logs
Catatan beta: API dan konfigurasi Laravel Go masih 0.x. Kunci versi di go.mod, jangan auto-update, dan catat versi di laporan build.

15. Pengujian
Unit test per checker dengan fixture respons HTTP (tanpa network)
Integration test memakai container nginx lokal sebagai target
Test anti-abuse: domain belum verified harus 403; rate limit harus 429
Test skor: kombinasi temuan menghasilkan skor yang diharapkan
Test file check: HTML 404 tidak dianggap temuan
Tidak memakai database produksi; SQLite sementara per test
16. Deployment
Single binary, systemd unit
SQLite untuk MVP; Postgres opsional
Worker queue dijalankan sebagai service terpisah
Konfigurasi lewat env: APP_KEY, DB_URL, SCAN_ENABLED, MAX_DOMAINS
Log terstruktur JSON
Health endpoint: /health dan /health/worker
17. Acceptance criteria
1.
Mode publik: domain tanpa TXT record ditolak 403. Mode internal: domain di luar TARGET_ALLOWLIST ditolak 403
2.
Scan menghasilkan 6 lapis, masing-masing punya status dan temuan
3.
.env yang benar-benar terbuka terdeteksi critical; HTML 404 tidak
4.
Skor mengikuti formula dan band yang ditentukan
5.
Rate limit 429 bekerja
6.
Laporan menampilkan bukti dan perbaikan per temuan
7.
Audit log mencatat setiap scan
8.
Tidak ada request selain GET/HEAD ke target
9.
Test suite lulus tanpa network
10.
Binary berjalan di VM bersih tanpa runtime tambahan
18. Batas eksekusi Antigravity
Boleh: route, checker, job, migration, UI laporan, test, dokumentasi.

Tidak boleh: memindai domain selain target uji, menambah payload ofensif, menonaktifkan verifikasi, menulis ke database produksi, push ke main yang auto-deploy, menyimpan kredensial di repo.

Bukti wajib: screenshot laporan, output test, contoh scan domain uji, log audit, git status bersih.

19. Risiko
Risiko	Dampak	Mitigasi
Tool disalahgunakan untuk scan pihak ketiga	Hukum	Verifikasi DNS wajib, audit log
False positive file sensitif	Kredibilitas	Cek isi, bukan hanya status
Target memblokir scanner	Scan gagal	User-Agent jelas, rate limit, status partial
Laravel Go 0.x berubah	Build rusak	Kunci versi, CI dengan versi tetap
Beban ke target	Ganggu layanan	Maks 1 scan/5 menit, 1 KB per file