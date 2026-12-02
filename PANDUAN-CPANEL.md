# Panduan Instalasi TOTP Vault di cPanel

> Penting: gunakan **subdomain HTTPS khusus**, misalnya `otp.domainanda.id`, dan lakukan percobaan dengan *secret dummy* dulu. Jangan menguji dengan secret akun produksi sebelum aplikasi diaudit.

## A. Siapkan subdomain dan dokumen root

1. Masuk ke cPanel → Domains (atau Subdomains) → buat `otp.domainanda.id`.
2. Arahkan **document root** ke folder **`/home/USER/totp-web-cpanel/public`**. Nama `USER` adalah username cPanel. Bila UI cPanel tidak mengizinkan folder tersebut, minta penyedia hosting mengatur document root; jangan memindahkan `config.php` atau folder `app` ke folder yang bisa diunduh publik.
3. Aktifkan SSL/AutoSSL valid untuk subdomain. Buka hanya melalui `https://...`.

## B. Upload file

1. Ekstrak paket ZIP di komputer.
2. cPanel → File Manager → buka `/home/USER/` → upload folder `totp-web-cpanel` **beserta struktur aslinya**. `public` harus menjadi document root, `app` dan `config.php` harus di luar document root.
3. Pastikan file `.htaccess` ada di `public` (aktifkan *Show Hidden Files* di File Manager).
4. Permission folder umumnya **755** dan file **644**; `config.php` **600/640** jika didukung oleh hosting. Jangan gunakan 777.

## C. Buat database

1. cPanel → MySQL Databases → Create Database, misal `USER_totpvault`.
2. Buat database user dengan password kuat dan tambahkan ke database dengan hak akses minimal `SELECT, INSERT, UPDATE, DELETE` untuk runtime (untuk instalasi schema di phpMyAdmin boleh menggunakan account dengan hak CREATE/ALTER).
3. cPanel → phpMyAdmin → pilih database yang baru → tab Import → pilih **`database/schema.sql`** → Go.
4. Pastikan ada tabel: `users`, `totp_accounts`, `share_links`, `login_limits`, `audit_logs`.

## D. Buat konfigurasi rahasia

1. File Manager: salin `config.sample.php` menjadi **`config.php`** di folder `totp-web-cpanel` (sejajar `app/`, **bukan** di `public/`).
2. Edit `app_url` menjadi domain HTTPS yang dipakai (tanpa `/` di ujung).
3. Isi `db.host`, `db.database`, `db.username`, `db.password` sesuai MySQL cPanel (biasanya berawalan `USER_`).
4. Buat **APP_KEY** dari 32 byte acak yang dikodekan base64 menggunakan Terminal cPanel bila tersedia:

   ```bash
   php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
   ```

   Salin output ke `app_key`. Jika Terminal tidak tersedia, jalankan perintah PHP di komputer pribadi, atau Python `python -c "import secrets,base64;print(base64.b64encode(secrets.token_bytes(32)).decode())"`. Jangan gunakan generator publik daring.
5. Buat `setup_token` berupa paling sedikit 32 karakter acak berbeda dari `app_key`, contohnya lewat PHP:

   ```bash
   php -r 'echo bin2hex(random_bytes(24)), PHP_EOL;'
   ```

6. Simpan file `config.php`. **Cadangkan file ini secara aman karena tanpa app_key database secret TOTP tidak dapat dipulihkan**.

## E. Buat admin pertama

1. Buka `https://otp.domainanda.id/install`.
2. Masukkan `setup_token` dari config.php, username admin, password minimal 12 karakter.
3. Klik **Buat Administrator**. Setelah berhasil, halaman `/install` otomatis tidak dapat digunakan lagi selama ada admin dalam database.
4. Login di `/login`, tambahkan satu akun TOTP contoh, dan verifikasi kodenya cocok dengan aplikasi autentikasi lain.
5. Setelah setup selesai, Anda boleh menghapus/menonaktifkan nilai `setup_token` dalam `config.php` (jangan mengubah `app_key`).

## F. Uji Generate Link + PIN 5 Digit

1. Admin → Share Link → pilih akun dummy → pilih 4 jam → masukkan label opsional → Generate Share Link.
2. **Salin link dan PIN 5 digit yang tampil sekali saja**. PIN tidak dapat dipulihkan bila halaman ditutup — cabut link dan buat baru jika PIN hilang.
3. Buka link melalui browser lain/incognito, masukkan PIN; kode OTP muncul dan diperbarui oleh backend.
4. Uji penolakan PIN salah 5 kali termasuk dari alamat IP berbeda, buka link yang dicabut, dan cek status kedaluwarsa setelah waktu berakhir.
5. Uji browser mobile, impor backup extension pada data dummy, dan backup baru sebelum pemakaian nyata.

## G. Kegagalan umum

- **500 Internal Server Error**: periksa cPanel Errors; kemungkinan `mod_rewrite`, sintaks `.htaccess` yang tidak diizinkan, atau direktori salah. Pastikan folder `public` benar-benar menjadi web root.
- **Konfigurasi belum terpasang**: buat `config.php` di folder induk dari `public`.
- **Database error**: periksa detail host/nama database/izin MySQL dan tabel hasil impor.
- **Sesi login tidak tersimpan**: periksa HTTPS, pengaturan session PHP, dan apakah proxy hosting menggunakan SSL dengan benar.
- **Tidak bisa scan QR**: gunakan Chrome yang mendukung `BarcodeDetector`, atau masukkan secret/URI manual.
- **TOTP tidak cocok**: cek waktu server (NTP), algoritma, jumlah digit, periode, dan secret akun; jam server perlu tepat.
- **Tidak dapat mengedit document root**: **jangan** upload seluruh folder ke public_html. Hubungi hosting atau gunakan layout pribadi alternatif yang menjaga `app`/`config.php` di luar web root.

## H. Backup dan update

- Backup terenkripsi pada menu Kelola Akun berguna untuk memindahkan akun ke extension atau web, tetapi **jangan simpan password backup dalam file yang sama**.
- Backup database harus disertai `config.php` karena ciphertext membutuhkan `app_key`.
- Sebelum meng-upgrade aplikasi: backup seluruh folder private dan database; deploy ke staging dan lakukan smoke test.

## Struktur target

```text
/home/USER/
└── totp-web-cpanel/
    ├── config.php                   (RAHASIA; tidak diakses web)
    ├── app/                         (RAHASIA)
    ├── database/                    (RAHASIA)
    ├── public/                      (DOCUMENT ROOT otp.domainanda.id)
    │   ├── index.php
    │   ├── .htaccess
    │   └── assets/
    └── tests/                       (RAHASIA)
```
