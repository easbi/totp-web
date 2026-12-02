<?php
declare(strict_types=1);
// cPanel dapat menonaktifkan ekstensi mbstring. Fallback hanya untuk label teks.
if(!function_exists('mb_strlen')){function mb_strlen(string $s):int{return strlen($s);}}
if(!function_exists('mb_substr')){function mb_substr(string $s,int $start,?int $length=null):string{return substr($s,$start,$length);}}

function cfg(string $key, mixed $fallback = null): mixed { return $GLOBALS['APP_CONFIG'][$key] ?? $fallback; }
function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $c = cfg('db');
    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $c['host'], $c['port'] ?? '3306', $c['database']);
    $pdo = new PDO($dsn, $c['username'], $c['password'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    return $pdo;
}
function query(string $sql, array $params = []): PDOStatement { $s=db()->prepare($sql);$s->execute($params);return $s; }
function now(): int { return time(); }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function base_url(string $path = ''): string { return rtrim((string)cfg('app_url'), '/') . $path; }
function go(string $path = '/'): never { header('Location: '.base_url($path), true, 303); exit; }
function csrf(): string { if(!isset($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(32));return $_SESSION['csrf']; }
function csrf_field(): string { return '<input type="hidden" name="_csrf" value="'.e(csrf()).'">'; }
function validate_csrf(): void { if(!is_string($_POST['_csrf'] ?? null) || !hash_equals(csrf(),$_POST['_csrf'])) fail('Sesi formulir tidak valid. Muat ulang halaman.', 419); }
function json_out(array $data, int $status=200): never { http_response_code($status);header('Content-Type: application/json; charset=utf-8');echo json_encode($data,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);exit; }
function fail(string $msg, int $status=400): never { http_response_code($status); if(str_starts_with(parse_url($_SERVER['REQUEST_URI']??'',PHP_URL_PATH)?:'', '/api/')) json_out(['ok'=>false,'error'=>$msg],$status); header('Content-Type: text/html; charset=utf-8'); echo '<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Kesalahan</title><link rel="stylesheet" href="'.e(base_url('/assets/style.css')).'"><main class="auth-wrap"><div class="auth-card"><h1>Permintaan tidak dapat diproses</h1><p>'.e($msg).'</p><a class="btn" href="'.e(base_url('/')).'">Kembali</a></div></main></html>';exit; }
function flash(string $type,string $msg): void { $_SESSION['flash'][]=[$type,$msg]; }
function flash_render(): string { $out='';foreach($_SESSION['flash']??[] as $f){$out.='<div class="alert '.e($f[0]).'">'.e($f[1]).'</div>';}unset($_SESSION['flash']);return $out; }
function current_user(): ?array {
    $id=(int)($_SESSION['user_id']??0);
    if($id<1)return null;
    $u=query('SELECT id,username,password_hash,role,is_active FROM users WHERE id=? AND is_active=1',[$id])->fetch();
    return $u?:null;
}
function admin_required(): array { $u=current_user();if(!$u)go('/login');return $u; }
function superadmin_required(): array { $u=admin_required();if($u['role']!=='admin')fail('Hanya administrator yang dapat mengelola pengguna.',403);return $u; }
function max_users(): int { return 50; }
/** Serialize user creation with the oldest admin row; admin and invite registration use the same lock. */
function lock_user_capacity(): void {
    $row=query("SELECT id FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1 FOR UPDATE")->fetch();
    if(!$row)throw new RuntimeException('Administrator tidak ditemukan.');
}
function user_capacity_available(): bool {
    return (int)query('SELECT COUNT(*) FROM users')->fetchColumn() < max_users();
}

function user_id(): int { return (int)($_SESSION['user_id'] ?? 0); }
function app_key(): string {
    $val=base64_decode((string)cfg('app_key'),true);
    if($val===false || strlen($val)!==32) throw new RuntimeException('APP_KEY harus 32 byte Base64.');
    return $val;
}
function encrypt_secret(string $plain): string {
    $iv=random_bytes(12);$tag='';
    $cipher=openssl_encrypt($plain,'aes-256-gcm',app_key(),OPENSSL_RAW_DATA,$iv,$tag,'totp-share:v1',16);
    if($cipher===false) throw new RuntimeException('Gagal mengenkripsi akun.');
    return base64_encode($iv.$tag.$cipher);
}
function decrypt_secret(string $encoded): string {
    $raw=base64_decode($encoded,true);
    if($raw===false || strlen($raw)<29)throw new RuntimeException('Data terenkripsi tidak valid.');
    $plain=openssl_decrypt(substr($raw,28),'aes-256-gcm',app_key(),OPENSSL_RAW_DATA,substr($raw,0,12),substr($raw,12,16),'totp-share:v1');
    if($plain===false) throw new RuntimeException('Kunci server salah atau data rusak.');
    return $plain;
}
function normalize_secret(string $secret): string {
    $s=strtoupper(preg_replace('/[\s-]+/','',$secret) ?? '');
    $s=rtrim($s,'=');
    if(strlen($s)<8 || strlen($s)>512 || preg_match('/[^A-Z2-7]/',$s)) throw new InvalidArgumentException('Secret Key harus berupa Base32 yang valid (A-Z, 2-7).');
    base32decode($s); return $s;
}
function base32decode(string $input): string {
    $input=strtoupper(rtrim($input,'='));$alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$buf=0;$bits=0;$output='';
    foreach(str_split($input) as $char){$pos=strpos($alphabet,$char);if($pos===false)throw new InvalidArgumentException('Secret Base32 tidak valid.');$buf=($buf<<5)|$pos;$bits+=5;if($bits>=8){$bits-=8;$output.=chr(($buf>>$bits)&255);$buf &= (1<<$bits)-1;}}
    if($output==='')throw new InvalidArgumentException('Secret Base32 terlalu pendek.');
    return $output;
}
function totp_code(string $secret, string $algorithm='SHA1', int $digits=6, int $period=30, ?int $timestamp=null): string {
    if(!in_array($algorithm,['SHA1','SHA256','SHA512'],true)) throw new InvalidArgumentException('Algoritma OTP tidak didukung.');
    if(!in_array($digits,[6,8],true) || !in_array($period,[30,60],true))throw new InvalidArgumentException('Parameter OTP tidak valid.');
    $time=$timestamp??now();$step=intdiv($time,$period);
    $key=base32decode(normalize_secret($secret));
    $msg=pack('N2',intdiv($step,4294967296),$step%4294967296);
    $hash=hash_hmac(strtolower($algorithm),$msg,$key,true);
    $offset=ord(substr($hash,-1))&0x0f;
    $binary=unpack('N',substr($hash,$offset,4))[1]&0x7fffffff;
    return str_pad((string)($binary%(10**$digits)),$digits,'0',STR_PAD_LEFT);
}
function parse_otpauth(string $uri): array {
    if(strlen($uri)>3000) throw new InvalidArgumentException('URI terlalu panjang.');
    $p=parse_url(trim($uri));
    if(!$p || strtolower((string)($p['scheme']??''))!=='otpauth'|| strtolower((string)($p['host']??''))!=='totp') throw new InvalidArgumentException('Hanya URI otpauth://totp yang didukung.');
    parse_str($p['query']??'', $qs);
    $label=rawurldecode(ltrim((string)($p['path']??''),'/'));
    $name=trim(str_contains($label,':')?explode(':',$label,2)[1]:$label);
    $issuer=trim((string)($qs['issuer']??(str_contains($label,':')?explode(':',$label,2)[0]:'')));
    return account_input(['name'=>$name,'issuer'=>$issuer,'secret'=>$qs['secret']??'',
       'algorithm'=>strtoupper((string)($qs['algorithm']??'SHA1')),'digits'=>$qs['digits']??'6','period'=>$qs['period']??'30']);
}
function account_input(array $v): array {
    $name=trim((string)($v['name']??''));$issuer=trim((string)($v['issuer']??''));
    if($name===''||mb_strlen($name)>160||mb_strlen($issuer)>100)throw new InvalidArgumentException('Nama akun wajib diisi (maks 160) dan issuer maks 100 karakter.');
    $secret=normalize_secret((string)($v['secret']??''));
    $algorithm=strtoupper((string)($v['algorithm']??'SHA1'));
    $digits=(int)($v['digits']??6);$period=(int)($v['period']??30);
    if(!in_array($algorithm,['SHA1','SHA256','SHA512'],true)||!in_array($digits,[6,8],true)||!in_array($period,[30,60],true))throw new InvalidArgumentException('Hanya TOTP SHA1/SHA256/SHA512, 6/8 digit, 30/60 detik yang didukung.');
    return compact('name','issuer','secret','algorithm','digits','period');
}
function save_account(int $userId,array $a): void {
    query('INSERT INTO totp_accounts (user_id,name,issuer,secret_enc,algorithm,digits,period,created_at) VALUES (?,?,?,?,?,?,?,?)',
        [$userId,$a['name'],$a['issuer'],encrypt_secret($a['secret']),$a['algorithm'],$a['digits'],$a['period'],now()]);
}
function audit(?int $user,?int $share,string $event,string $detail=''): void {
    try { query('INSERT INTO audit_logs (user_id,share_id,event,created_at,detail) VALUES (?,?,?,?,?)',[$user,$share,$event,now(),mb_substr($detail,0,180)]); } catch(Throwable $e) { error_log('audit failure: '.get_class($e)); }
}
function remote_key(string $scope,string $id): string { return hash_hmac('sha256',$scope.'|'.$id.'|'.($_SERVER['REMOTE_ADDR']??'unknown'),app_key()); }
/** A freshly generated share PIN always has 5 digits, including possible leading zeroes. */
function generate_share_pin(): string {return str_pad((string)random_int(0,99999),5,'0',STR_PAD_LEFT);}
/** Accepts 8-digit links created by v1.0 until they expire; new links use 5 digits. */
function share_pin_format_valid(string $pin): bool {return preg_match('/^(?:[0-9]{5}|[0-9]{8})$/D',$pin)===1;}
function rate_state(string $key): array {
    $r=query('SELECT * FROM login_limits WHERE key_hash=?',[$key])->fetch();
    if(!$r) return ['attempts'=>0,'window_start'=>now(),'blocked_until'=>0];
    if((int)$r['blocked_until']>now())return $r; // An active block outlives the rolling window.
    if(now()-(int)$r['window_start']>=900)return ['attempts'=>0,'window_start'=>now(),'blocked_until'=>0];
    return $r;
}
function rate_blocked(string $key): bool {return (int)rate_state($key)['blocked_until']>now();}
function rate_fail(string $key): void {
    $r=rate_state($key);$count=(int)$r['attempts']+1;$blocked=$count>=5?now()+900:0;
    query('INSERT INTO login_limits (key_hash,attempts,window_start,blocked_until) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE attempts=VALUES(attempts),window_start=VALUES(window_start),blocked_until=VALUES(blocked_until)',
        [$key,$count,(int)$r['window_start'],$blocked]);
}
function rate_clear(string $key): void { query('DELETE FROM login_limits WHERE key_hash=?',[$key]); }
function token_lookup(string $raw): ?array {
    if(!preg_match('/^[a-f0-9]{64}$/D',$raw))return null;
    $s=query('SELECT s.*,a.name AS account_name,a.issuer,a.secret_enc,a.algorithm,a.digits,a.period FROM share_links s INNER JOIN totp_accounts a ON a.id=s.account_id AND a.user_id=s.user_id INNER JOIN users u ON u.id=s.user_id AND u.is_active=1 WHERE s.token_hash=?',[hash('sha256',$raw)])->fetch();
    return $s?:null;
}
function share_active(array $s): bool {return $s['revoked_at']===null && (int)$s['expires_at']>now();}
function share_unlocked(array $s): bool {return (int)($_SESSION['share_access'][(int)$s['id']] ?? 0) === (int)$s['created_at'];}
function printable_time(int $unix): string {return (new DateTimeImmutable('@'.$unix))->setTimezone(new DateTimeZone((string)cfg('timezone','Asia/Jakarta')))->format('d M Y, H:i').' WIB';}
function pwd_hash(string $password): string {return password_hash($password,defined('PASSWORD_ARGON2ID')?PASSWORD_ARGON2ID:PASSWORD_DEFAULT);}
function security_headers(): void {
    header('X-Content-Type-Options: nosniff'); header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');header('Cache-Control: no-store, no-cache, must-revalidate, private');
    header('Pragma: no-cache');header('X-Robots-Tag: noindex, nofollow, noarchive');
    header('Permissions-Policy: camera=(self), microphone=(), geolocation=()');
    header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
}
function layout_start(string $title,string $section=''): void {
    $user=$section==='public'?null:current_user();
    $GLOBALS['LAYOUT_ADMIN']=(bool)$user;
    echo '<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#121b37"><title>'.e($title).' • TOTP Vault</title><link rel="stylesheet" href="'.e(base_url('/assets/style.css')).'"></head><body>';
    if($user){echo '<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-icon">◈</span><div>TOTP <b>Vault</b><small>Private workspace</small></div></div><nav>';
        foreach([['/','dashboard','⌑','Dashboard'],['/accounts','accounts','▦','Kelola Akun'],['/shares','shares','↗','Share Link'],['/settings','settings','⚙','Pengaturan']] as $it){echo '<a class="'.($section===$it[1]?'active':'').'" href="'.e(base_url($it[0])).'"><span>'.e($it[2]).'</span>'.e($it[3]).'</a>';}
        if($user['role']==='admin')echo '<a class="'.($section==='users'?'active':'').'" href="'.e(base_url('/users')).'"><span>♙</span>Pengguna & Undangan</a>';
        echo '</nav><div class="sidebar-bottom"><div class="user-dot">'.e(mb_substr($user['username'],0,1)).'</div><div class="user-meta"><b>'.e($user['username']).'</b><small>'.e($user['role']==='admin'?'Administrator':'Pengguna').'</small></div><form action="'.e(base_url('/logout')).'" method="post">'.csrf_field().'<button class="icon-btn" title="Keluar">⇥</button></form></div></aside><main class="main">';
    }else echo '<main class="auth-wrap">';
}
function layout_end(): void { echo !empty($GLOBALS['LAYOUT_ADMIN'])?'</main></div>':'</main>';echo '<script src="'.e(base_url('/assets/app.js')).'" defer></script></body></html>'; }
