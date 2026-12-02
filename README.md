# TOTP Vault Web

**TOTP Vault Web v2.1** adalah aplikasi autentikator TOTP berbasis web untuk hosting **cPanel (PHP + MySQL/MariaDB)**. Setiap pengguna memiliki vault TOTP pribadi dan dapat membagikan **akses melihat kode OTP secara sementara** melalui **Share Link + PIN 5 digit**.

> **Status keamanan:** proyek ini belum menjalani audit keamanan independen atau uji penetrasi menyeluruh. Uji di lingkungan *staging* memakai akun contoh sebelum menyimpan secret akun penting. Proyek ini **bukan** pengelola password *zero-knowledge* seperti Bitwarden.

Proyek web ini **terpisah** dari [Chrome Extension TOTP](https://github.com/easbi/totp-extension); kode dan konfigurasi pengguna extension tidak otomatis tersinkron ke web.

## Fitur

- **Multi-user:** maksimal **50 pengguna terdaftar termasuk administrator**.
- **Undangan:** pembuatan akun lewat link undangan administrator, berlaku **48 jam** dan sekali pakai.
- **Vault terpisah:** pengguna hanya dapat mengelola akun TOTP dan Share Link miliknya sendiri melalui aplikasi. Administrator tidak memiliki menu untuk membuka vault anggota.
- **TOTP:** kode dengan timer, mendukung konfigurasi algoritma, digit, dan periode sesuai akun.
- **Kelola Akun** dalam enam submenu:
  1. **Akun Tersimpan** — melihat, mengedit, menghapus akun.
  2. **Tambah Manual** — secret Base32 atau URI `otpauth://`.
  3. **Impor URL Migration** — Google Authenticator Migration.
  4. **Scan QR Gambar** — QR melalui gambar/kamera pada browser yang mendukung.
  5. **Impor Backup** — pemulihan backup terenkripsi yang kompatibel.
  6. **Ekspor Backup** — membuat backup terenkripsi.
- **Share Link + PIN 5 digit:** durasi akses terbatas, dapat dicabut; kode TOTP diambil dari server saat izin masih valid.
- **Berbagi WhatsApp:** menyusun pesan berisi link, PIN, dan waktu kedaluwarsa; pengiriman dilakukan pengguna.
- **Edit keterangan penerima:** tersedia selama Share Link masih aktif, tidak mengubah PIN atau masa berlaku.
- **Log aktivitas** dan pembatasan percobaan login/PIN.

> Mengubah nama penerima **tidak** mengubah siapa yang dapat memakai link. Siapa pun yang memiliki **link dan PIN** berpotensi melihat OTP selama izin masih berlaku. Untuk akun sensitif, kirim PIN lewat saluran terpisah.

## Persyaratan

| Komponen | Minimum / Catatan |
|---|---|
| PHP | **8.1+** |
| Database | MySQL **5.7.8+** atau MariaDB **10.3+** |
| Ekstensi PHP | PDO MySQL, OpenSSL |
| Server web | Apache dengan `mod_rewrite` dan dukungan `.htaccess` |
| Koneksi | **HTTPS wajib** |
| Hosting | cPanel atau hosting PHP kompatibel |

Akurasi waktu server penting untuk validitas TOTP.

## Struktur proyek

```text
totp-vault-web/
├── app/
│   ├── bootstrap.php
│   └── lib.php
├── database/
│   ├── schema.sql
│   └── migrate_v1_2_to_v2.sql
├── public/                 # Document root subdomain
│   ├── .htaccess
│   ├── index.php
│   └── assets/
│       ├── app.js
│       └── style.css
├── tests/
│   ├── test.php
│   └── test-import.mjs
├── config.sample.php      # Contoh konfigurasi; aman jika tanpa secret nyata
├── config.php             # Konfigurasi privat; JANGAN commit
└── README.md
```

**Jangan** mengarahkan domain ke akar proyek. Hanya folder `public/` yang boleh menjadi *document root*. `app/`, `database/`, `tests/`, dan `config.php` harus berada di luar area web publik.

## Instalasi baru di cPanel

1. Buat subdomain melalui **cPanel → Domains**, misalnya `otp.example.com`, **tanpa berbagi document root** dengan domain utama.
2. Upload source ke folder privat, misalnya `/home/CPANEL_USER/totp-web/`, dan arahkan *document root* subdomain ke `/home/CPANEL_USER/totp-web/public/`.
3. Buat database dan user MySQL melalui cPanel. Pada **phpMyAdmin**, pilih database tersebut lalu impor **`database/schema.sql`** (khusus instalasi baru).
4. Salin `config.sample.php` menjadi **`config.php`** pada akar proyek, lalu isi alamat HTTPS (`app_url`), koneksi database, `app_key`, dan `setup_token`.
5. Jika Terminal cPanel tersedia, buat nilai rahasia **secara lokal**, jangan melalui generator online:

   ```bash
   # APP_KEY: 32 byte acak, encoded Base64
   php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'

   # Setup token: acak, digunakan hanya untuk membuat admin pertama
   php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
   ```

6. Masukkan hasilnya ke field `app_key` dan `setup_token` **yang berbeda** pada `config.php`. **Jangan commit atau membagikan nilai keduanya.**
7. Aktifkan SSL/HTTPS, lalu buka `https://otp.example.com/install`, masukkan setup token, dan buat admin dengan password unik minimal **12 karakter**.
8. Sesudah admin berhasil dibuat, kosongkan `setup_token` di `config.php`; **jangan mengubah `app_key`**.
9. Login melalui `/login`, tambahkan **akun TOTP contoh**, dan bandingkan kodenya dengan authenticator lain sebelum menggunakan akun sungguhan.

Panduan lebih rinci tersedia pada [`PANDUAN-CPANEL.md`](PANDUAN-CPANEL.md).

## Upgrade dari versi lama

**Selalu backup database dan seluruh folder aplikasi (termasuk `config.php`) terlebih dahulu.** Uji proses upgrade di staging sebelum produksi.

| Versi saat ini | Langkah |
|---|---|
| **v1.1 → v2.1** | Gunakan **paket patch upgrade langsung khusus v1.1 → v2.1**, termasuk skrip `migrate_v1_1_to_v2_1.sql` yang disertakan pada paket patch tersebut. File migrasi ini tidak otomatis tersedia di paket source v2.1. |
| **v1.2 → v2.1** | Jalankan `database/migrate_v1_2_to_v2.sql` **sekali**, kemudian salin kode aplikasi v2.1 sesuai panduan upgrade. |
| **v2.0 → v2.1** | Pembaruan antarmuka saja, **tanpa migrasi database**. |

**Jangan impor `schema.sql` ke database aplikasi lama yang sudah berisi data.** Jangan mengganti `app_key` saat upgrade. SQL `ALTER TABLE` bisa menghasilkan perubahan yang tidak otomatis dibatalkan; jika migrasi gagal, **hentikan** proses dan pulihkan dari backup yang konsisten, bukan langsung mengulang seluruh skrip.

Lihat juga [`UPGRADE-v1.2-ke-v2.md`](UPGRADE-v1.2-ke-v2.md) dan [`UPGRADE-v2-ke-v2.1-KELOLA-AKUN.md`](UPGRADE-v2-ke-v2.1-KELOLA-AKUN.md).

## Alur penggunaan

**Administrator:** login → buka **Pengguna & Undangan** → buat link undangan → bagikan secara privat → pengguna membuat username/password sendiri.

**Pengguna:** login → **Kelola Akun** → impor/tambah TOTP → lihat kode pada dashboard → bila perlu, **Share Link** → pilih akun dan durasi → buat link + PIN → bagikan kepada penerima.

**Penerima:** buka link → masukkan PIN → lihat TOTP sampai izin kedaluwarsa atau dicabut. Penerima link tidak perlu membuat akun.

## Pengujian

Jika PHP CLI dan Node.js tersedia pada komputer pengembang:

```bash
php tests/test.php
node tests/test-import.mjs
```

Pengujian manual yang **wajib** dilakukan sebelum produksi:

- Login admin lama tetap berfungsi sesudah upgrade, akun dan Share Link lama tetap ada.
- Undangan hanya berlaku 48 jam, sekali pakai; pengguna ke-51 ditolak.
- Pengguna A tidak bisa membaca/mengubah TOTP, backup, atau link pengguna B, termasuk jika ID API diubah.
- PIN 5 digit dengan angka `0` di depan bekerja; salah PIN berulang terkena pembatasan.
- Link yang dicabut atau kedaluwarsa tidak lagi menghasilkan kode baru.
- Impor secret manual, URI, migration, QR gambar dan backup berfungsi pada data contoh.
- Ekspor backup dapat dipulihkan, dan tidak bisa diakses oleh pengguna lain.
- Tidak ada `config.php`, backup SQL, secret, token, atau log sensitif yang dapat diunduh dari URL publik.

Lihat [`CHECKLIST-TEST-DAN-GITHUB.md`](CHECKLIST-TEST-DAN-GITHUB.md) jika tersedia di paket repository.

## Keamanan dan batasan

- Secret TOTP disimpan terenkripsi di server, tetapi **ini bukan zero-knowledge**. Operator yang menguasai database **dan** `app_key` secara teknis dapat mendekripsi secret.
- Admin tidak memiliki fitur melihat TOTP anggota, tetapi ini adalah **pembatasan otorisasi aplikasi**, bukan jaminan kriptografis terhadap operator server.
- Aplikasi belum memiliki MFA bawaan untuk login admin/pengguna, belum diaudit secara independen, dan belum diuji penetrasi secara menyeluruh.
- Share Link + PIN dapat diteruskan; mencabut link tidak membatalkan OTP yang sudah disalin atau sesi pada layanan pihak ketiga.
- Gunakan hanya untuk akun yang memang boleh Anda kelola dan bagikan. Bila layanan sumber menyediakan akun/akses individual, utamakan cara tersebut.
- Lindungi cPanel dengan MFA, gunakan HTTPS, backup terenkripsi, batasi akses file, serta rotasi secret akun jika terindikasi bocor.
- Saat mempublikasikan source code, **jangan unggah** `config.php`, dump database, file backup, QR autentikasi asli, URI `otpauth://` aktif, atau secret TOTP.

## Kontribusi dan repository

Proyek dapat disimpan pada GitHub sebagai repository **Private** selama proses pengujian dan audit. Pastikan `.gitignore` aktif dan periksa `git status` serta riwayat commit sebelum membuat repository Public. `.gitignore` **tidak menghapus** rahasia yang pernah di-commit.

**Lisensi:** belum ditetapkan. Tambahkan file `LICENSE` dan tentukan ketentuan penggunaan sebelum mendistribusikan proyek secara terbuka.

---

Dikembangkan sebagai aplikasi web independen untuk pengelolaan TOTP dan akses berbagi sementara di lingkungan cPanel.
