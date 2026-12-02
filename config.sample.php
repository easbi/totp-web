<?php
/** Salin menjadi config.php, simpan DI LUAR public/, rahasiakan isi file ini. */
return [
    'app_url' => 'https://otp.contohdomain.id', // tanpa garis miring di belakang; gunakan root subdomain
    'timezone' => 'Asia/Jakarta',
    'db' => [
        'host' => 'localhost',
        'port' => '3306',
        'database' => 'cpanel_totp',
        'username' => 'cpanel_totpuser',
        'password' => 'GANTI_PASSWORD_DATABASE',
    ],
    // 32 byte acak, base64. Buat via Terminal: php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
    'app_key' => 'GANTI_KUNCI_BASE64_32_BYTE',
    // Token setup acak >=32 karakter; dibutuhkan untuk membuat admin pertama.
    'setup_token' => 'GANTI_TOKEN_SETUP_PANJANG_ACAK',
];
