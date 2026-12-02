<?php
declare(strict_types=1);
$configFile=dirname(__DIR__).'/config.php';
if(!is_file($configFile)) { http_response_code(503);header('Content-Type: text/plain; charset=utf-8');echo 'Konfigurasi belum terpasang. Baca PANDUAN-CPANEL.md dan buat config.php di folder induk.';exit; }
$GLOBALS['APP_CONFIG']=require $configFile;
require_once __DIR__.'/lib.php';
if(!is_string(cfg('app_url')) || !str_starts_with((string)cfg('app_url'),'https://')){
    http_response_code(503);exit('Konfigurasi APP_URL harus HTTPS.');
}
try { app_key(); }catch(Throwable $e){http_response_code(503);exit('Konfigurasi APP_KEY tidak valid.');}
// HTTPS wajib. Bila berada di balik proxy, gunakan pengaturan HTTPS yang benar pada server, jangan percayai X-Forwarded-Proto mentah.
if(($_SERVER['HTTPS']??'')!=='on' && ($_SERVER['HTTPS']??'')!=='1' && ($_SERVER['SERVER_PORT']??'')!='443'){
    if(PHP_SAPI!=='cli-server'){http_response_code(400);exit('Aplikasi ini hanya dapat diakses melalui HTTPS.');}
}
ini_set('display_errors','0');
security_headers();
session_name('totp_vault_session');
ini_set('session.use_strict_mode','1');ini_set('session.use_only_cookies','1');
ini_set('session.cookie_httponly','1');ini_set('session.cookie_secure','1');ini_set('session.cookie_samesite','Lax');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Lax']);
session_start();
// Sesi admin timeout 30 menit tanpa navigasi/aksi (polling OTP tidak memperpanjangnya).
// Sesi penerima Share Link bergantung pada validitas link, bukan timeout sesi admin.
if(isset($_SESSION['user_id'],$_SESSION['admin_last_seen'])&&now()-(int)$_SESSION['admin_last_seen']>1800){
    unset($_SESSION['user_id'],$_SESSION['admin_last_seen']);session_regenerate_id(true);
}
$reqPath=parse_url($_SERVER['REQUEST_URI']??'/',PHP_URL_PATH)?:'/';
if(isset($_SESSION['user_id'])&&!str_starts_with($reqPath,'/api/'))$_SESSION['admin_last_seen']=now();
