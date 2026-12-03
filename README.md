# GarudaWatch — Berantas Web Ilegal & Judol Scanner

Platform Threat Intelligence & koordinasi tim untuk mendeteksi, memverifikasi, dan mengelola pelaporan situs ilegal / judi online (termasuk situs `.go.id` / `.ac.id` tersusupi, bio-link perantara, dan cloaking) sesuai aturan kanonikalisasi & validasi Hackathon Berantas Web Ilegal.

## Fitur Utama

1. **Auto-Hunt & Scanner Multi-Lapis**
   - Penemuan target live berbasis kata kunci & TLD (`urlscan.io`), ekspansi subdomain (`HackerTarget` / `crt.sh`), pemeriksaan `robots.txt` / `sitemap.xml`, dan pelacakan link keluar (*outbound* & *bio-link*).
   - **Cloaking Detector:** membandingkan respons browser normal vs `Googlebot`.
   - **Obfuscation & Base64 JS:** mendeteksi variasi leetspeak, karakter *zero-width*, serta payload `atob(...)`.
   - **DNS Pre-Check & Anti-SSRF:** menyaring domain mati (`NXDOMAIN`) dan memblokir resolusi IP privat/internal.
2. **Scoring Severity & Deskripsi Bukti Otomatis**
   - Level `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`, `ERROR` dengan *safe-context dampener* agar artikel berita/edukasi anti-judi tidak menjadi *false positive*.
3. **Validator & Kanonikalisasi "Bentuk Catat"**
   - Validasi format (`http`/`https`, tanpa port, tanpa `user:pass`, bukan IP/`localhost`, maks. 300 karakter) dan kanonikalisasi akurat (strip skema, `www.`, lowercase domain, strip `?query`, `#fragment`, trailing `/`, path tetap *case-sensitive*).
4. **Koordinasi Tim & Keamanan Berlapis**
   - Autentikasi sesi `HttpOnly` per anggota tim, klaim atomik anti-duplikat (`Copy & Klaim`), laporan kontribusi tim, serta WAF middleware (anti-SQLi, anti-XSS, anti-scanner, dan auto-ban brute-force).

## Setup Lokal

1. Salin `.env.example` menjadi `.env` lalu isi `GW_SESSION_SECRET` dan password acak untuk masing-masing anggota tim:
   ```powershell
   copy .env.example .env
   ```
2. Install dependensi dan jalankan server:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe run.py web --port 8000
   ```
3. Jalankan automated tests:
   ```powershell
   .\.venv\Scripts\pytest.exe -v
   ```
