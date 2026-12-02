# Checklist sebelum publish / go-live — TOTP Vault Multi-User v2.1

**Penting:** Jangan gunakan secret asli untuk pengujian. Tidak ada audit penetrasi independen atas aplikasi ini.

## Tes fungsional — gunakan database staging dan TOTP dummy
- [ ] Backup file aplikasi + database; verifikasi backup bisa dipulihkan.
- [ ] Migrasi v1.1 -> v2.1 pada salinan database, verifikasi jumlah akun, share link dan login lama tidak berubah.
- [ ] Login admin lama, logout, password salah, timeout sesi.
- [ ] Admin membuat undangan; URL undangan berlaku 48 jam, hanya dapat digunakan sekali.
- [ ] Pengguna undangan membuat akun; undangan kedaluwarsa/terpakai ditolak.
- [ ] Uji batas 50 pengguna termasuk admin; pendaftaran ke-51 ditolak (termasuk permintaan paralel).
- [ ] User A tambah TOTP manual, URI otpauth, QR gambar, dan URL Google Authenticator Migration; kode cocok dengan aplikasi pembanding.
- [ ] Impor backup terenkripsi, ekspor backup, lalu pemulihan kembali dengan password yang benar dan salah.
- [ ] User B tidak dapat melihat, mengedit, menghapus, mengekspor akun TOTP User A melalui UI **maupun permintaan API dengan ID yang dimanipulasi**.
- [ ] Admin tidak dapat mengakses TOTP pengguna lain melalui UI maupun API.
- [ ] User A buat share link + PIN 5 digit, durasi 4/5/6 jam dan custom, uji kode berubah setiap periode TOTP.
- [ ] PIN salah 5 kali terblokir; coba dari IP berbeda dan permintaan paralel.
- [ ] Link kedaluwarsa / dicabut menolak permintaan OTP baru, termasuk setelah refresh.
- [ ] Hanya pemilik link yang dapat mengedit nama penerima dan mencabut link.
- [ ] Tombol WhatsApp berisi URL, PIN dan batas waktu yang benar; ingat bahwa mengirim keduanya lewat satu chat menambah risiko jika chat diteruskan.
- [ ] User nonaktif tidak dapat login, dan share link-nya tak bisa dipakai; admin tidak bisa membaca vault-nya.
- [ ] Uji 2 browser dan perangkat berbeda; periksa tampilan mobile serta empty/error states.

## Tes keamanan & operasional
- [ ] `config.php`, `app/`, `database/`, serta backup berada di luar document root (`public/`).
- [ ] HTTPS valid dan redirect HTTP -> HTTPS; periksa secure cookie, Referrer-Policy, Cache-Control, CSP.
- [ ] `https://domain/config.php`, `https://domain/.env`, `https://domain/database/schema.sql` tidak dapat diakses publik (404/403).
- [ ] Uji CSRF, XSS, SQL injection, path traversal, brute-force login/PIN, IDOR/lintas pengguna.
- [ ] Sinkronisasi waktu server benar (NTP), zona waktu tampilan WIB, code period sesuai secret.
- [ ] Jangan tampilkan stack trace, APP_KEY, secret TOTP, PIN, token undangan dalam log atau pesan error.
- [ ] Pastikan endpoint export membutuhkan autentikasi yang benar; pertimbangkan re-auth/MFA sebelum ekspor secret.
- [ ] Backup database terenkripsi, tes restore, monitor patch keamanan PHP dan dependensi.
- [ ] Nonaktifkan `setup_token` setelah admin dibuat, jangan pernah mengganti APP_KEY yang sudah dipakai.

## Sebelum push ke GitHub
- [ ] Hanya commit sumber aplikasi dan `config.sample.php` dengan placeholder.
- [ ] Jangan commit `config.php`, `.env`, database hasil ekspor, file backup, file QR asli, atau file berisi secret.
- [ ] Jalankan `git status --short` dan `git ls-files` lalu tinjau seluruh file yang akan dipublikasikan.
- [ ] Jalankan pemindai secret (misalnya Gitleaks) pada seluruh riwayat Git sebelum push.
- [ ] Bila rahasia pernah ter-commit, **rotate** password DB, APP_KEY/secret terkait sesuai rencana migrasi; `.gitignore` tidak menghapus riwayat Git.
- [ ] Gunakan repository private terlebih dahulu; public hanya setelah review keamanan independen.
