<?php
declare(strict_types=1);
require dirname(__DIR__).'/app/bootstrap.php';
$path=parse_url($_SERVER['REQUEST_URI']??'/',PHP_URL_PATH)?:'/';
$method=strtoupper($_SERVER['REQUEST_METHOD']??'GET');
try {
    // Setup only once, with an out-of-band token stored in private config.php.
    if($path==='/install') {
        $count=(int)query('SELECT COUNT(*) FROM users')->fetchColumn();
        if($count>0)fail('Admin sudah dibuat. Halaman instalasi terkunci.',403);
        if($method==='POST') {
            validate_csrf();
            $configured=cfg('setup_token');$provided=(string)($_POST['setup_token']??'');
            if(!is_string($configured)||strlen($configured)<32||str_starts_with($configured,'GANTI_')||!hash_equals($configured,$provided))fail('Token instalasi tidak cocok.',403);
            $username=trim((string)($_POST['username']??''));$pwd=(string)($_POST['password']??'');
            if(!preg_match('/^[A-Za-z0-9_]{3,60}$/D',$username)||strlen($pwd)<12||strlen($pwd)>256)fail('Username 3–60 karakter (huruf/angka/_) dan password minimal 12 karakter.',422);
            query("INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,'admin',1,?)",[$username,pwd_hash($pwd),now()]);
            audit((int)db()->lastInsertId(),null,'setup_admin');flash('success','Administrator dibuat. Silakan login.');go('/login');
        }
        layout_start('Instalasi');echo '<div class="auth-card"><div class="auth-logo">◈</div><h1>Setup TOTP Vault</h1><p>Masukkan token instalasi dari config.php untuk membuat akun administrator pertama.</p>'.flash_render().'<form method="post">'.csrf_field().'<label>Token Setup</label><input type="password" name="setup_token" required minlength="32" autocomplete="off"><label>Username admin</label><input name="username" required pattern="[A-Za-z0-9_]{3,60}" autocomplete="username"><label>Password admin (minimal 12 karakter)</label><input name="password" type="password" required minlength="12" autocomplete="new-password"><button class="btn primary full">Buat Administrator</button></form></div>';layout_end();exit;
    }
    // Public onboarding only through an unguessable one-time invitation. No open registration.
    if(preg_match('~^/invite/([a-f0-9]{64})$~D',$path,$invMatch)){
        $rawInvite=$invMatch[1];
        $inv=query('SELECT id,expires_at,used_at,revoked_at FROM user_invitations WHERE token_hash=?',[hash('sha256',$rawInvite)])->fetch();
        if(!$inv || $inv['used_at']!==null || $inv['revoked_at']!==null || (int)$inv['expires_at']<=now())fail('Undangan tidak berlaku atau sudah digunakan.',403);
        if($method==='POST'){
            validate_csrf();
            $username=trim((string)($_POST['username']??''));$pass=(string)($_POST['password']??'');
            if(!preg_match('/^[A-Za-z0-9_]{3,60}$/D',$username)||strlen($pass)<12||strlen($pass)>256)fail('Username 3–60 karakter dan password 12–256 karakter.',422);
            db()->beginTransaction();
            try {
                lock_user_capacity();
                $valid=query('SELECT id FROM user_invitations WHERE id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>? FOR UPDATE',[$inv['id'],now()])->fetch();
                if(!$valid)throw new InvalidArgumentException('Undangan telah digunakan atau berakhir.');
                if(!user_capacity_available())throw new InvalidArgumentException('Kapasitas 50 akun sudah penuh.');
                if(query('SELECT id FROM users WHERE username=?',[$username])->fetch())throw new InvalidArgumentException('Username sudah digunakan.');
                query("INSERT INTO users(username,password_hash,role,is_active,created_at) VALUES(?,?,'member',1,?)",[$username,pwd_hash($pass),now()]);
                $newId=(int)db()->lastInsertId();
                query('UPDATE user_invitations SET used_at=?,used_by=? WHERE id=?',[now(),$newId,$inv['id']]);
                audit($newId,null,'user_registered');
                db()->commit();
            }catch(Throwable $e){if(db()->inTransaction())db()->rollBack();if($e instanceof InvalidArgumentException)fail($e->getMessage(),422);throw $e;}
            flash('success','Akun berhasil dibuat. Silakan login.');go('/login');
        }
        if($method!=='GET')fail('Metode tidak diizinkan.',405);
        layout_start('Daftar via undangan','public');
        echo '<div class="auth-card"><div class="auth-logo">◈</div><h1>Aktivasi Undangan</h1><p>Buat akun pribadi TOTP Vault. Vault Anda terpisah dari pengguna lain.</p>'.flash_render().'<form method="post">'.csrf_field().'<label>Username</label><input name="username" required minlength="3" maxlength="60" pattern="[A-Za-z0-9_]{3,60}" autocomplete="username"><label>Password (minimal 12 karakter)</label><input type="password" name="password" minlength="12" maxlength="256" autocomplete="new-password" required><button class="btn primary full">Aktifkan akun saya</button></form><p class="helper">Undangan berlaku sekali. Jangan bagikan alamat undangan ke pihak lain.</p></div>';
        layout_end();exit;
    }
    if($path==='/login') {
        if(current_user())go('/');
        if($method==='POST'){
            validate_csrf();$name=trim((string)($_POST['username']??''));$pass=(string)($_POST['password']??'');
            $key=remote_key('admin-login',strtolower($name));$ipKey=remote_key('admin-login-ip','all');
            if(rate_blocked($key)||rate_blocked($ipKey)){flash('error','Terlalu banyak percobaan login. Coba lagi 15 menit kemudian.');go('/login');}
            $u=query('SELECT * FROM users WHERE username=? AND is_active=1',[$name])->fetch();
            if(!$u || !password_verify($pass,$u['password_hash'])){
                rate_fail($key);rate_fail($ipKey);audit($u?(int)$u['id']:null,null,'failed_login');flash('error','Username atau password tidak cocok.');go('/login');
            }
            rate_clear($key);rate_clear($ipKey);session_regenerate_id(true);$_SESSION['user_id']=(int)$u['id'];$_SESSION['admin_last_seen']=now();unset($_SESSION['share_access']);
            query('UPDATE users SET last_login_at=? WHERE id=?',[now(),$u['id']]);audit((int)$u['id'],null,'user_login');go('/');
        }
        layout_start('Masuk');echo '<div class="auth-card"><div class="auth-logo">◈</div><div class="eyebrow">PRIVATE AUTHENTICATOR</div><h1>Selamat datang kembali</h1><p>Masuk untuk mengelola TOTP dan izin berbagi dengan aman.</p>'.flash_render().'<form method="post">'.csrf_field().'<label>Username</label><input name="username" required autocomplete="username" autofocus><label>Password</label><input name="password" type="password" required autocomplete="current-password"><button class="btn primary full">Masuk ke Vault <span>↗</span></button></form><div class="auth-note">Belum terpasang? Buka <code>/install</code> menggunakan setup token yang Anda buat sendiri.</div></div>';layout_end();exit;
    }
    if($path==='/logout' && $method==='POST'){
        validate_csrf();if(current_user())audit(user_id(),null,'user_logout');$_SESSION=[];session_regenerate_id(true);go('/login');
    }
    if(preg_match('~^/s/([a-f0-9]{64})(?:/(unlock))?$~D',$path,$m)){
        $token=$m[1];$share=token_lookup($token);
        if(!$share)fail('Link tidak ditemukan.',404);
        if(!share_active($share)) {
            layout_start('Akses berakhir','public');echo '<div class="auth-card center"><div class="auth-logo faded">⌛</div><h1>Akses tidak tersedia</h1><p>Link ini sudah kedaluwarsa atau telah dicabut oleh pemilik.</p><div class="muted">Hubungi pemilik akun bila membutuhkan izin baru.</div></div>';layout_end();exit;
        }
        if(isset($m[2])){
            if($method!=='POST')fail('Metode tidak diizinkan.',405);
            validate_csrf();
            // Serialize PIN attempts per link to prevent parallel requests bypassing the limit.
            $ipKey=remote_key('share-pin',(string)$share['id']);
            $linkKey=hash_hmac('sha256','share-pin-global|'.$share['id'],app_key());
            $pin=(string)($_POST['pin']??'');
            $pinResult='invalid';
            db()->beginTransaction();
            try {
                $locked=query('SELECT pin_hash,revoked_at,expires_at FROM share_links WHERE id=? FOR UPDATE',[(int)$share['id']])->fetch();
                if(!$locked||!share_active($locked)){
                    $pinResult='expired';
                } elseif(rate_blocked($ipKey)||rate_blocked($linkKey)){
                    $pinResult='blocked';
                } elseif(share_pin_format_valid($pin)&&password_verify($pin,$locked['pin_hash'])){
                    rate_clear($ipKey);rate_clear($linkKey);
                    $pinResult='valid';
                } else {
                    rate_fail($ipKey);rate_fail($linkKey);
                    audit((int)$share['user_id'],(int)$share['id'],'share_pin_failed');
                }
                db()->commit();
            } catch(Throwable $e) {
                if(db()->inTransaction())db()->rollBack();
                throw $e;
            }
            if($pinResult==='expired'){flash('error','Link tidak lagi aktif.');go('/s/'.$token);}
            if($pinResult==='blocked'){flash('error','Percobaan PIN terlalu banyak. Coba lagi dalam 15 menit.');go('/s/'.$token);}
            if($pinResult!=='valid'){flash('error','PIN tidak valid.');go('/s/'.$token);}
            session_regenerate_id(true);
            $_SESSION['share_access'][(int)$share['id']]=(int)$share['created_at'];
            audit((int)$share['user_id'],(int)$share['id'],'share_unlocked');go('/s/'.$token);
        }
        layout_start('Akses TOTP','public');
        $unlocked=share_unlocked($share);
        echo '<div class="auth-card share-card"><div class="share-top"><div class="auth-logo">◈</div><span class="pill green">● Link aktif</span></div><div class="eyebrow">SECURE SHARED ACCESS</div><h1>'.e($unlocked?'Kode autentikasi':'Verifikasi akses').'</h1><p>'.e($share['issuer']!==''?$share['issuer'].' • '.$share['account_name']:$share['account_name']).'</p>'.flash_render();
        if(!$unlocked){
            echo '<form method="post" action="'.e(base_url('/s/'.$token.'/unlock')).'">'.csrf_field().'<label>Masukkan PIN 5 digit dari pemilik akun</label><input type="password" name="pin" inputmode="numeric" autocomplete="off" pattern="[0-9]{5}([0-9]{3})?" maxlength="8" required autofocus placeholder="•••••"><button class="btn primary full">Buka akses TOTP <span>↗</span></button></form>';
        } else {
            echo '<div class="otp-panel" data-code-endpoint="'.e(base_url('/api/s/'.$token.'/code')).'" data-period="'.e($share['period']).'"><div class="tiny">KODE OTP SAAT INI</div><div class="otp-number" data-otp-code>••• •••</div><div class="otp-meter"><div data-otp-progress></div></div><div class="otp-details"><span>Perbarui dalam <b data-otp-seconds>--</b> dtk</span><button class="btn secondary small" data-copy-otp disabled>Salin kode</button></div></div><div class="expiry-note">⏳ Berlaku hingga <b>'.e(printable_time((int)$share['expires_at'])).'</b></div><p class="muted small-text">Kode OTP dan PIN bukan untuk diteruskan. Izin berakhir otomatis walaupun halaman tetap terbuka.</p>';
        }
        echo '<div class="footer-note">Encrypted • Time-limited • No account required</div></div>';layout_end();exit;
    }
    if(preg_match('~^/api/s/([a-f0-9]{64})/code$~D',$path,$m)){
        if($method!=='GET')fail('Metode tidak diizinkan.',405);
        $s=token_lookup($m[1]);
        if(!$s || !share_active($s))json_out(['ok'=>false,'error'=>'Masa berlaku link sudah berakhir.'],403);
        if(!share_unlocked($s))json_out(['ok'=>false,'error'=>'Masukkan PIN terlebih dahulu.'],401);
        $code=totp_code(decrypt_secret($s['secret_enc']),$s['algorithm'],(int)$s['digits'],(int)$s['period']);
        $touch=query('UPDATE share_links SET views=views+1,last_view_at=? WHERE id=? AND revoked_at IS NULL AND expires_at>?',[now(),$s['id'],now()]);
        if($touch->rowCount()!==1)json_out(['ok'=>false,'error'=>'Izin sudah dicabut atau berakhir.'],403);
        json_out(['ok'=>true,'code'=>$code,'period'=>(int)$s['period'],'server_time'=>now(),'expires_at'=>(int)$s['expires_at']]);
    }
    // Administrative endpoints
    if(str_starts_with($path,'/api/')&&!current_user())json_out(['ok'=>false,'error'=>'Sesi admin berakhir. Login ulang.'],401);
    $admin=admin_required();$uid=(int)$admin['id'];
    if($path==='/users/invite' && $method==='POST'){
        superadmin_required();validate_csrf();
        db()->beginTransaction();
        try{
            lock_user_capacity();
            $count=(int)query('SELECT COUNT(*) FROM users')->fetchColumn();
            $pending=(int)query('SELECT COUNT(*) FROM user_invitations WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at>?',[now()])->fetchColumn();
            if($count+$pending>=max_users())throw new InvalidArgumentException('Kapasitas 50 pengguna termasuk undangan aktif sudah penuh.');
            $raw=bin2hex(random_bytes(32));
            query('INSERT INTO user_invitations(token_hash,created_by,created_at,expires_at) VALUES(?,?,?,?)',[hash('sha256',$raw),$uid,now(),now()+48*3600]);
            audit($uid,null,'invitation_created');db()->commit();
        }catch(Throwable $ex){if(db()->inTransaction())db()->rollBack();if($ex instanceof InvalidArgumentException){flash('error',$ex->getMessage());go('/users');}throw $ex;}
        $_SESSION['new_invitation']=base_url('/invite/'.$raw);
        flash('success','Link undangan dibuat. Salin sekarang; hanya ditampilkan sekali.');go('/users');
    }
    if($path==='/users/invite/revoke' && $method==='POST'){
        superadmin_required();validate_csrf();$id=(int)($_POST['id']??0);
        query('UPDATE user_invitations SET revoked_at=? WHERE id=? AND used_at IS NULL AND revoked_at IS NULL',[now(),$id]);
        audit($uid,null,'invitation_revoked');flash('success','Undangan dicabut.');go('/users');
    }
    if($path==='/users/toggle' && $method==='POST'){
        superadmin_required();validate_csrf();$id=(int)($_POST['id']??0);
        if($id===$uid)fail('Administrator tidak dapat menonaktifkan dirinya sendiri.',403);
        db()->beginTransaction();
        try{
            $target=query('SELECT id,role,is_active FROM users WHERE id=? FOR UPDATE',[$id])->fetch();
            if(!$target || $target['role']!=='member')throw new InvalidArgumentException('Hanya akun anggota yang dapat dinonaktifkan.');
            $next=(int)$target['is_active']===1?0:1;
            query('UPDATE users SET is_active=? WHERE id=?',[$next,$id]);
            if($next===0)query('UPDATE share_links SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL',[now(),$id]);
            audit($uid,null,$next?'user_activated':'user_deactivated','target_id='.$id);
            db()->commit();
        }catch(Throwable $ex){if(db()->inTransaction())db()->rollBack();if($ex instanceof InvalidArgumentException)fail($ex->getMessage(),422);throw $ex;}
        flash('success',$next?'Akun diaktifkan.':'Akun dinonaktifkan dan seluruh Share Link-nya dicabut.');go('/users');
    }
    if($path==='/api/codes') {
        if($method!=='GET')fail('Metode tidak diizinkan.',405);
        $rows=query('SELECT id,secret_enc,algorithm,digits,period FROM totp_accounts WHERE user_id=? ORDER BY id DESC',[$uid])->fetchAll();$codes=[];
        foreach($rows as $a){$codes[]=['id'=>(int)$a['id'],'code'=>totp_code(decrypt_secret($a['secret_enc']),$a['algorithm'],(int)$a['digits'],(int)$a['period']),'period'=>(int)$a['period']];}
        json_out(['ok'=>true,'items'=>$codes,'server_time'=>now()]);
    }
    if($path==='/api/accounts/bulk') {
        if($method!=='POST')fail('Metode tidak diizinkan.',405);
        $csrf=(string)($_SERVER['HTTP_X_CSRF_TOKEN']??'');if(!hash_equals(csrf(),$csrf))fail('CSRF tidak valid.',419);
        if((int)($_SERVER['CONTENT_LENGTH']??0)>600000)fail('Data impor terlalu besar.',413);
        $payload=json_decode(file_get_contents('php://input'),true,512,JSON_THROW_ON_ERROR);
        $items=$payload['accounts']??null;
        if(!is_array($items)||count($items)<1||count($items)>200)fail('Jumlah akun impor harus 1–200.',422);
        $validated=[];foreach($items as $item){if(!is_array($item))fail('Format data tidak valid.',422);$validated[]=account_input($item);}
        db()->beginTransaction();try{foreach($validated as $a)save_account($uid,$a);db()->commit();}catch(Throwable $e){db()->rollBack();throw $e;}
        audit($uid,null,'bulk_import',(string)count($validated).' accounts');json_out(['ok'=>true,'imported'=>count($validated)]);
    }
    if($path==='/api/accounts/export') {
        if($method!=='POST')fail('Metode tidak diizinkan.',405);
        $csrf=(string)($_SERVER['HTTP_X_CSRF_TOKEN']??'');if(!hash_equals(csrf(),$csrf))fail('CSRF tidak valid.',419);
        $rows=query('SELECT name,issuer,secret_enc,algorithm,digits,period FROM totp_accounts WHERE user_id=?',[$uid])->fetchAll();$items=[];
        foreach($rows as $a){$items[]=['name'=>$a['name'],'issuer'=>$a['issuer'],'secret'=>decrypt_secret($a['secret_enc']),'algorithm'=>$a['algorithm'],'digits'=>(int)$a['digits'],'period'=>(int)$a['period']];}
        audit($uid,null,'export_backup');json_out(['ok'=>true,'accounts'=>$items]);
    }
    if($path==='/accounts/add' && $method==='POST'){
        validate_csrf();try{$input=trim((string)($_POST['uri']??''));$a=$input!==''?parse_otpauth($input):account_input($_POST);save_account($uid,$a);audit($uid,null,'account_added');flash('success','Akun TOTP berhasil ditambahkan.');}catch(InvalidArgumentException $e){flash('error',$e->getMessage());}go('/accounts');
    }
    if($path==='/accounts/update' && $method==='POST'){
        validate_csrf();$id=(int)($_POST['id']??0);
        $old=query('SELECT id,secret_enc FROM totp_accounts WHERE id=? AND user_id=?',[$id,$uid])->fetch();
        if(!$old)fail('Akun tidak ditemukan.',404);
        try{
            $secretNew=trim((string)($_POST['secret']??''));
            $input=$_POST;$input['secret']=$secretNew!==''?$secretNew:decrypt_secret($old['secret_enc']);
            $a=account_input($input);
            query('UPDATE totp_accounts SET name=?,issuer=?,secret_enc=?,algorithm=?,digits=?,period=? WHERE id=? AND user_id=?',[
                $a['name'],$a['issuer'],encrypt_secret($a['secret']),$a['algorithm'],$a['digits'],$a['period'],$id,$uid]);
            if($secretNew!=='')query('UPDATE share_links SET revoked_at=? WHERE account_id=? AND user_id=? AND revoked_at IS NULL',[now(),$id,$uid]);
            audit($uid,null,'account_updated',$secretNew!==''?'secret rotated and shares revoked':'metadata changed');
            flash('success',$secretNew!==''?'Akun diperbarui. Semua Share Link lama dicabut karena secret diganti.':'Akun diperbarui.');
        }catch(InvalidArgumentException $e){flash('error',$e->getMessage());go('/accounts/edit?id='.$id);}
        go('/accounts');
    }
    if($path==='/accounts/delete' && $method==='POST'){
        validate_csrf();$id=(int)($_POST['id']??0);
        $a=query('SELECT id FROM totp_accounts WHERE id=? AND user_id=?',[$id,$uid])->fetch();
        if(!$a)fail('Akun tidak ditemukan.',404);
        query('DELETE FROM totp_accounts WHERE id=? AND user_id=?',[$id,$uid]);audit($uid,null,'account_deleted');flash('success','Akun dihapus; seluruh share link terkait juga terhapus.');go('/accounts');
    }
    if($path==='/shares/create' && $method==='POST'){
        validate_csrf();$accountId=(int)($_POST['account_id']??0);$hours=(int)($_POST['duration']??4);$label=mb_substr(trim((string)($_POST['label']??'')),0,120);
        if($hours<1||$hours>72)fail('Durasi harus 1–72 jam.',422);
        $account=query('SELECT id,name FROM totp_accounts WHERE id=? AND user_id=?',[$accountId,$uid])->fetch();if(!$account)fail('Akun tidak valid.',404);
        $raw=bin2hex(random_bytes(32));$pin=generate_share_pin();$created=now();$expires=$created+$hours*3600;
        query('INSERT INTO share_links(user_id,account_id,token_hash,pin_hash,label,created_at,expires_at) VALUES(?,?,?,?,?,?,?)',[$uid,$accountId,hash('sha256',$raw),pwd_hash($pin),$label,$created,$expires]);
        $shareId=(int)db()->lastInsertId();audit($uid,$shareId,'share_created',$hours.' hours');
        $_SESSION['created_share']=['link'=>base_url('/s/'.$raw),'pin'=>$pin,'account'=>$account['name'],'expires'=>$expires,'label'=>$label];
        flash('success','Link berhasil dibuat. Simpan PIN sekarang — PIN tidak bisa ditampilkan kembali.');go('/shares');
    }
    // Editing the recipient is metadata-only; expiry, PIN and token remain unchanged.
    if($path==='/shares/label' && $method==='POST'){
        validate_csrf();
        $id=(int)($_POST['id']??0);
        $label=trim((string)($_POST['label']??''));
        if(mb_strlen($label)>120)fail('Nama penerima maksimal 120 karakter.',422);
        $changed=query('UPDATE share_links SET label=? WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at>? AND label<>?',[$label,$id,$uid,now(),$label]);
        if($changed->rowCount()!==1){
            $current=query('SELECT id,label,expires_at,revoked_at FROM share_links WHERE id=? AND user_id=?',[$id,$uid])->fetch();
            if(!$current)fail('Share Link tidak ditemukan.',404);
            if(!share_active($current))fail('Penerima hanya dapat diubah saat link masih aktif.',403);
            flash('success','Nama penerima tidak berubah.');go('/shares');
        }
        audit($uid,$id,'share_recipient_changed');
        flash('success','Nama penerima berhasil diperbarui tanpa mengubah masa berlaku atau PIN.');go('/shares');
    }
    if($path==='/shares/revoke' && $method==='POST'){
        validate_csrf();$id=(int)($_POST['id']??0);
        $s=query('SELECT id FROM share_links WHERE id=? AND user_id=?',[$id,$uid])->fetch();if(!$s)fail('Link tidak ditemukan.',404);
        query('UPDATE share_links SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL',[now(),$id,$uid]);audit($uid,$id,'share_revoked');flash('success','Akses link dicabut.');go('/shares');
    }
    if($path==='/settings/password' && $method==='POST'){
        validate_csrf();$old=(string)($_POST['old_password']??'');$new=(string)($_POST['new_password']??'');
        if(!password_verify($old,$admin['password_hash'])){flash('error','Password lama salah.');go('/settings');}
        if(strlen($new)<12||strlen($new)>256){flash('error','Password baru minimal 12 karakter.');go('/settings');}
        query('UPDATE users SET password_hash=? WHERE id=?',[pwd_hash($new),$uid]);audit($uid,null,'password_changed');
        $_SESSION=[];session_regenerate_id(true);flash('success','Password diubah. Masuk ulang.');go('/login');
    }
    if($method!=='GET')fail('Metode tidak diizinkan.',405);
    if($path==='/users'){
        superadmin_required();
        $users=query('SELECT id,username,role,is_active,created_at,last_login_at FROM users ORDER BY id ASC')->fetchAll();
        $invites=query('SELECT id,created_at,expires_at,used_at,revoked_at FROM user_invitations ORDER BY id DESC LIMIT 60')->fetchAll();
        $fresh=$_SESSION['new_invitation']??null;unset($_SESSION['new_invitation']);
        layout_start('Pengguna & Undangan','users');
        echo '<header class="page-header"><div><div class="eyebrow">ADMINISTRASI PENGGUNA</div><h1>Pengguna & Undangan</h1><p>Undangan sekali pakai selama 48 jam. Maksimal 50 pengguna termasuk admin.</p></div></header>'.flash_render();
        if($fresh)echo '<section class="result-card"><h2>Undangan Baru — Salin Sekarang</h2><p>Link undangan hanya tampil sekali.</p><div class="copy-line"><input id="invitation-link" value="'.e($fresh).'" readonly><button type="button" class="btn secondary" data-copy-target="invitation-link">Salin Link</button></div></section>';
        $pending=(int)query('SELECT COUNT(*) FROM user_invitations WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at>?',[now()])->fetchColumn();
        echo '<section class="panel"><h2>Undang pengguna baru</h2><p>Akun terdaftar: <b>'.count($users).'/50</b>. Undangan aktif: '.e($pending).'. Admin tidak dapat membuka akun TOTP pengguna lain.</p><form method="post" action="'.e(base_url('/users/invite')).'">'.csrf_field().'<button class="btn primary" '.(count($users)+$pending>=max_users()?'disabled':'').'>Buat Link Undangan 48 Jam</button></form></section>';
        echo '<section class="panel table-panel"><h2>Daftar pengguna</h2><div class="table-scroll"><table><thead><tr><th>Username</th><th>Peran</th><th>Status</th><th>Dibuat</th><th>Aksi</th></tr></thead><tbody>';
        foreach($users as $u){echo '<tr><td><b>'.e($u['username']).'</b></td><td>'.e($u['role']).'</td><td>'.((int)$u['is_active']?'Aktif':'Nonaktif').'</td><td>'.e(printable_time((int)$u['created_at'])).'</td><td>';if($u['role']==='member'){echo '<form method="post" action="'.e(base_url('/users/toggle')).'" data-confirm="'.((int)$u['is_active']?'Nonaktifkan pengguna? Seluruh share link-nya akan dicabut.':'Aktifkan pengguna ini?').'">'.csrf_field().'<input type="hidden" name="id" value="'.e($u['id']).'"><button class="btn secondary small">'.((int)$u['is_active']?'Nonaktifkan':'Aktifkan').'</button></form>';}else echo '—';echo '</td></tr>';}
        echo '</tbody></table></div></section>';
        echo '<section class="panel table-panel"><h2>Riwayat undangan</h2><div class="table-scroll"><table><thead><tr><th>Dibuat</th><th>Berakhir</th><th>Status</th><th>Aksi</th></tr></thead><tbody>';
        foreach($invites as $in){$active=$in['used_at']===null&&$in['revoked_at']===null&&(int)$in['expires_at']>now();$state=$in['used_at']!==null?'Dipakai':($in['revoked_at']!==null?'Dicabut':($active?'Aktif':'Kedaluwarsa'));echo '<tr><td>'.e(printable_time((int)$in['created_at'])).'</td><td>'.e(printable_time((int)$in['expires_at'])).'</td><td>'.e($state).'</td><td>';if($active)echo '<form method="post" action="'.e(base_url('/users/invite/revoke')).'">'.csrf_field().'<input type="hidden" name="id" value="'.e($in['id']).'"><button class="link-danger">Cabut</button></form>';else echo '—';echo '</td></tr>';}
        echo '</tbody></table></div></section>';layout_end();exit;
    }
    if($path==='/'){
        $accounts=query('SELECT id,name,issuer,digits,period,algorithm FROM totp_accounts WHERE user_id=? ORDER BY id DESC',[$uid])->fetchAll();
        $count=count($accounts);$active=(int)query('SELECT COUNT(*) FROM share_links WHERE user_id=? AND revoked_at IS NULL AND expires_at>?',[$uid,now()])->fetchColumn();
        layout_start('Dashboard','dashboard');echo '<header class="page-header"><div><div class="eyebrow">OVERVIEW</div><h1>Dashboard <span class="heading-muted">Vault</span></h1><p>Kelola kode autentikasi Anda dalam satu tempat.</p></div><a class="btn primary" href="'.e(base_url('/accounts?view=add')).'">＋ Tambah akun</a></header>'.flash_render();
        echo '<div class="stats"><div class="stat"><span>Total akun</span><strong>'.e($count).'</strong><small>Authenticator aktif</small></div><div class="stat"><span>Share Link aktif</span><strong>'.e($active).'</strong><small>Izin akses sementara</small></div><div class="stat accent"><span>Perlindungan</span><strong>Aktif</strong><small>AES-256-GCM di server</small></div></div><section class="section-head"><div><h2>Semua akun OTP</h2><p>Kode otomatis diperbarui sesuai periode masing-masing akun.</p></div><input id="search-account" placeholder="Cari akun..." aria-label="Cari akun"></section>';
        if(!$accounts)echo '<div class="empty"><div>◈</div><h3>Belum ada akun TOTP</h3><p>Tambahkan secret key atau impor backup extension untuk memulai.</p><a class="btn primary" href="'.e(base_url('/accounts')).'">Tambahkan akun</a></div>';
        else{echo '<div class="otp-grid" data-admin-codes="'.e(base_url('/api/codes')).'">';foreach($accounts as $a){echo '<article class="otp-card" data-account-name="'.e(strtolower($a['issuer'].' '.$a['name'])).'" data-account-id="'.e($a['id']).'" data-period="'.e($a['period']).'"><div class="account-head"><span class="account-icon">'.e(mb_substr($a['issuer']?:$a['name'],0,1)).'</span><div><b>'.e($a['issuer']?:'Authenticator').'</b><small>'.e($a['name']).'</small></div><span class="tiny-label">'.e($a['algorithm']).'</span></div><div class="otp-row"><span class="otp-code" data-otp-code>••• •••</span><div class="ring" data-ring><span data-otp-seconds>--</span></div></div><div class="account-foot"><span>'.e($a['digits']).' digit • '.e($a['period']).' detik</span><button class="btn tiny secondary" data-copy-otp disabled>Salin OTP</button></div></article>';}echo '</div>';}
        layout_end();exit;
    }
    if($path==='/accounts/edit'){
        $id=(int)($_GET['id']??0);
        $a=query('SELECT id,name,issuer,algorithm,digits,period FROM totp_accounts WHERE id=? AND user_id=?',[$id,$uid])->fetch();
        if(!$a)fail('Akun tidak ditemukan.',404);
        layout_start('Edit Akun','accounts');
        echo '<header class="page-header"><div><div class="eyebrow">ACCOUNT MANAGEMENT</div><h1>Ubah akun TOTP</h1><p>Secret lama tidak ditampilkan demi keamanan.</p></div><a class="btn secondary" href="'.e(base_url('/accounts')).'">Kembali</a></header>'.flash_render();
        echo '<section class="panel narrow-panel"><form method="post" action="'.e(base_url('/accounts/update')).'">'.csrf_field().'<input type="hidden" name="id" value="'.e($a['id']).'"><label>Nama akun</label><input name="name" value="'.e($a['name']).'" required><label>Issuer / layanan</label><input name="issuer" value="'.e($a['issuer']).'"><label>Secret baru (kosongkan jika tidak ingin mengganti)</label><input type="password" name="secret" autocomplete="off" placeholder="Biarkan kosong untuk tetap menggunakan secret lama"><div class="form-split"><div><label>Algoritma</label><select name="algorithm">';
        foreach(['SHA1','SHA256','SHA512'] as $alg)echo '<option'.($a['algorithm']===$alg?' selected':'').'>'.e($alg).'</option>';
        echo '</select></div><div><label>Digit</label><select name="digits">';foreach([6,8] as $n)echo '<option'.((int)$a['digits']===$n?' selected':'').'>'.$n.'</option>';
        echo '</select></div><div><label>Periode</label><select name="period">';foreach([30,60] as $n)echo '<option value="'.$n.'"'.((int)$a['period']===$n?' selected':'').'>'.$n.' detik</option>';
        echo '</select></div></div><div class="helper">Jika Anda mengganti Secret Key, sistem otomatis mencabut semua Share Link aktif untuk akun tersebut.</div><button class="btn primary">Simpan perubahan</button></form></section>';
        layout_end();exit;
    }
    if($path==='/accounts'){
        $views=['stored'=>'Akun Tersimpan','add'=>'Tambah Manual','migration'=>'Impor URL Migration','qr'=>'Scan QR Gambar','import'=>'Impor Backup','export'=>'Ekspor Backup'];
        $view=(string)($_GET['view']??'stored');
        if(!array_key_exists($view,$views))fail('Halaman tidak ditemukan.',404);
        $accounts=[];
        if($view==='stored')$accounts=query('SELECT id,name,issuer,algorithm,digits,period,created_at FROM totp_accounts WHERE user_id=? ORDER BY id DESC',[$uid])->fetchAll();
        layout_start($views[$view].' • Kelola Akun','accounts');
        echo '<header class="page-header"><div><div class="eyebrow">ACCOUNT MANAGEMENT</div><h1>Kelola <span class="heading-muted">Akun</span></h1><p>Kelola akun tersimpan, tambah autentikator, impor, dan backup pada halaman terpisah.</p></div></header>'.flash_render();
        echo '<nav class="account-subnav" aria-label="Submenu Kelola Akun">';
        foreach($views as $slug=>$label){
            $href=base_url('/accounts'.($slug==='stored'?'':'?view='.$slug));
            echo '<a class="account-subnav-item'.($view===$slug?' selected':'').'" '.($view===$slug?'aria-current="page" ':'').'href="'.e($href).'">'.e($label).'</a>';
        }
        echo '</nav>';
        if($view==='stored'){
            echo '<section class="panel table-panel"><div class="account-section-heading"><div><h2>Akun TOTP tersimpan <span class="count">'.count($accounts).'</span></h2><p>Hanya akun milik Anda yang terlihat di sini. Ubah atau hapus akun pada daftar berikut.</p></div><a class="btn primary small" href="'.e(base_url('/accounts?view=add')).'">＋ Tambah akun</a></div><div class="table-scroll"><table><thead><tr><th>Nama akun</th><th>Issuer</th><th>Parameter</th><th>Aksi</th></tr></thead><tbody>';
            foreach($accounts as $a){echo '<tr><td><b>'.e($a['name']).'</b></td><td>'.e($a['issuer']?:'—').'</td><td>'.e($a['algorithm']).' / '.e($a['digits']).' digit / '.e($a['period']).'d</td><td><a class="link-edit" href="'.e(base_url('/accounts/edit?id='.$a['id'])).'">Ubah</a> <form class="inline-form" action="'.e(base_url('/accounts/delete')).'" method="post" data-confirm="Hapus akun ini beserta seluruh share link?">'.csrf_field().'<input type="hidden" name="id" value="'.e($a['id']).'"><button class="link-danger">Hapus</button></form></td></tr>';}
            if(!$accounts)echo '<tr><td colspan="4" class="muted">Belum ada akun. Pilih Tambah Manual, URL Migration, QR, atau Impor Backup.</td></tr>';
            echo '</tbody></table></div></section>';
        }elseif($view==='add'){
            echo '<section class="panel narrow-panel"><h2>＋ Tambah Akun Manual</h2><p>Masukkan secret Base32 atau URI otpauth dari layanan sumber.</p><form method="post" action="'.e(base_url('/accounts/add')).'">'.csrf_field().'<label>Nama akun</label><input name="name" placeholder="Contoh: akun@example.com"><label>Issuer / layanan</label><input name="issuer" placeholder="Contoh: GitHub"><label>Secret key Base32</label><input name="secret" type="password" autocomplete="off" placeholder="Secret dari aplikasi asal"><div class="form-split"><div><label>Algoritma</label><select name="algorithm"><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></div><div><label>Digit</label><select name="digits"><option>6</option><option>8</option></select></div><div><label>Periode</label><select name="period"><option value="30">30 dtk</option><option value="60">60 dtk</option></select></div></div><div class="or">ATAU MELALUI URI</div><label>URI otpauth://totp</label><textarea name="uri" id="otpauth-uri" rows="3" placeholder="otpauth://totp/..." spellcheck="false"></textarea><div class="helper">Secret key tidak akan ditampilkan lagi setelah disimpan. Jangan unggah QR atau key rahasia ke layanan publik.</div><button class="btn primary full">Simpan akun</button></form></section>';
        }elseif($view==='qr'){
            echo '<section class="panel narrow-panel"><h2>▣ Scan QR dari Gambar</h2><p>Pilih gambar QR yang berasal dari aplikasi autentikasi Anda. Pemindaian dilakukan di browser bila BarcodeDetector tersedia.</p><div class="import-form" data-bulk-url="'.e(base_url('/api/accounts/bulk')).'" data-export-url="'.e(base_url('/api/accounts/export')).'" data-csrf="'.e(csrf()).'"><label>Gambar QR</label><input id="qr-file" type="file" accept="image/png,image/jpeg,image/webp" aria-label="Gambar QR"><div class="camera-controls"><button class="btn secondary small" type="button" id="start-camera">Scan dengan kamera</button><button class="btn secondary small" type="button" id="stop-camera" hidden>Matikan kamera</button></div><video id="qr-camera" autoplay playsinline muted hidden></video><div id="qr-status" class="helper" role="status">Gambar diproses lokal di perangkat, bukan diunggah sebagai gambar.</div><form method="post" action="'.e(base_url('/accounts/add')).'">'.csrf_field().'<label>Hasil QR TOTP (URI)</label><textarea name="uri" id="otpauth-uri" rows="3" placeholder="Hasil scan TOTP akan muncul di sini" spellcheck="false"></textarea><button type="submit" class="btn primary full">Simpan akun dari QR</button></form><div class="or">UNTUK QR MIGRASI GOOGLE AUTHENTICATOR</div><label>Hasil QR Migration</label><textarea id="migration-url" rows="3" placeholder="otpauth-migration://offline?data=..." spellcheck="false"></textarea><button type="button" class="btn secondary full" id="import-migration">Impor akun dari QR Migration</button><div class="helper" id="import-feedback" role="status">Gunakan tombol sesuai jenis QR yang berhasil dibaca.</div></div></section>';
        }else{
            echo '<section class="panel narrow-panel"><div class="import-form" data-bulk-url="'.e(base_url('/api/accounts/bulk')).'" data-export-url="'.e(base_url('/api/accounts/export')).'" data-csrf="'.e(csrf()).'">';
            if($view==='migration')echo '<h2>⇣ Impor URL Migration</h2><p>Tempel URL ekspor Google Authenticator dengan awalan <code>otpauth-migration://</code>. Data dikonversi di browser lalu disimpan ke vault Anda.</p><label>URL Google Authenticator Migration</label><textarea id="migration-url" rows="5" placeholder="otpauth-migration://offline?data=..." spellcheck="false"></textarea><button type="button" class="btn primary full" id="import-migration">Impor URL Migration</button>';
            elseif($view==='import')echo '<h2>⇣ Impor Backup Terenkripsi</h2><p>Impor file backup JSON dari ekstensi atau TOTP Vault. Password backup diproses di browser.</p><label>File backup JSON</label><input type="file" id="backup-file" accept=".json,application/json"><label>PIN/password untuk membuka backup</label><input id="backup-pin" type="password" autocomplete="off" placeholder="Masukkan password backup"><button class="btn primary full" id="import-backup" type="button">Impor backup terenkripsi</button><div class="helper">Untuk menjaga keamanan, gunakan hanya file backup yang Anda percayai.</div>';
            elseif($view==='export')echo '<h2>⇡ Ekspor Backup Terenkripsi</h2><p>Unduh salinan terenkripsi dari akun TOTP milik Anda. Simpan file dan password di lokasi yang berbeda.</p><label>Password enkripsi backup (minimal 12 karakter)</label><input type="password" id="export-pass" autocomplete="off" minlength="12" placeholder="Buat password backup yang kuat"><button class="btn primary full" type="button" id="export-backup">Unduh backup terenkripsi</button><div class="helper">Ekspor dapat berisi semua secret TOTP milik Anda. Jangan bagikan file maupun password-nya.</div>';
            echo '<div class="helper" id="import-feedback" role="status">'.($view==='migration'?'Siap mengimpor URL Migration.':($view==='import'?'Siap membaca backup terenkripsi.':'Siap membuat backup terenkripsi.')).'</div></div></section>';
        }
        layout_end();exit;
    }
    if($path==='/shares'){
        $accounts=query('SELECT id,name,issuer FROM totp_accounts WHERE user_id=? ORDER BY name',[$uid])->fetchAll();
        $shares=query('SELECT s.id,s.label,s.created_at,s.expires_at,s.revoked_at,s.views,s.last_view_at,a.name,a.issuer FROM share_links s JOIN totp_accounts a ON a.id=s.account_id WHERE s.user_id=? ORDER BY s.id DESC LIMIT 200',[$uid])->fetchAll();
        layout_start('Share Link','shares');echo '<header class="page-header"><div><div class="eyebrow">TIME-LIMITED ACCESS</div><h1>Share <span class="heading-muted">Link</span></h1><p>Bagikan OTP untuk waktu terbatas menggunakan link unik dan PIN terpisah.</p></div></header>'.flash_render();
        $new=$_SESSION['created_share']??null;unset($_SESSION['created_share']);
        if($new){
            $expiry=printable_time((int)$new['expires']);
            echo '<section class="result-card"><div class="eyebrow">LINK BARU • SIMPAN SEKARANG</div><h2>Share Link berhasil dibuat!</h2><p>PIN hanya ditampilkan sekali, tidak dapat dilihat kembali setelah halaman ditutup.</p><label>Link akses</label><div class="copy-line"><input readonly value="'.e($new['link']).'" id="generated-link"><button class="btn secondary" type="button" data-copy-target="generated-link">Salin</button></div><label>PIN akses</label><div class="copy-line"><input readonly value="'.e($new['pin']).'" id="generated-pin"><button class="btn secondary" type="button" data-copy-target="generated-pin">Salin</button></div><div class="muted">'.e($new['account']).' • Berakhir '.e($expiry).'</div><button class="btn primary" type="button" id="share-whatsapp" data-account="'.e($new['account']).'" data-recipient="'.e($new['label']).'" data-expiry="'.e($expiry).'">Bagikan via WhatsApp ↗</button><p class="helper">Perhatian: tombol WhatsApp akan mengirim link DAN PIN dalam satu pesan. Jika pesan diteruskan, penerima lain dapat memakai link selama masih aktif. Untuk keamanan lebih tinggi, kirim PIN terpisah.</p></section>';
        }
        echo '<section class="panel"><h2>↗ Generate link baru</h2><p>Link dan PIN akan dibuat acak oleh server. Masa berlaku selalu dihitung sejak pembuatan link.</p><form method="post" action="'.e(base_url('/shares/create')).'" class="share-form">'.csrf_field().'<div><label>Pilih akun TOTP</label><select name="account_id" required><option value="">— Pilih akun —</option>';foreach($accounts as $a){echo '<option value="'.e($a['id']).'">'.e(($a['issuer']?$a['issuer'].' • ':'').$a['name']).'</option>';}echo '</select></div><div><label>Durasi akses (jam)</label><input type="number" name="duration" value="4" min="1" max="72" step="1" list="preset-hours" required><datalist id="preset-hours"><option value="4"><option value="5"><option value="6"><option value="12"><option value="24"></datalist><small>Preset 4, 5, 6 jam • atau isi 1–72 jam</small></div><div><label>Catatan / nama penerima (opsional)</label><input name="label" maxlength="120" placeholder="Misalnya: Rekan A"></div><div class="form-action"><span>🔐 PIN 5 digit wajib</span><button class="btn primary" '.(!$accounts?'disabled':'').'>Generate Share Link</button></div></form></section>';
        echo '<section class="panel table-panel"><div class="section-head"><div><h2>Riwayat Share Link</h2><p>Link yang dihapus/dicabut tidak dapat mengakses OTP baru.</p></div></div><div class="table-scroll"><table><thead><tr><th>Akun</th><th>Penerima</th><th>Dibuat</th><th>Berakhir</th><th>Status</th><th>Permintaan</th><th>Aksi</th></tr></thead><tbody>';
        foreach($shares as $s){$status=$s['revoked_at']!==null?'Dicabut':((int)$s['expires_at']<=now()?'Kedaluwarsa':'Aktif');echo '<tr><td><b>'.e($s['name']).'</b><small>'.e($s['issuer']).'</small></td><td>'.e($s['label']?:'—').'</td><td>'.e(printable_time((int)$s['created_at'])).'</td><td>'.e(printable_time((int)$s['expires_at'])).'</td><td><span class="pill '.($status==='Aktif'?'green':($status==='Dicabut'?'red':'gray')).'">'.e($status).'</span></td><td>'.e($s['views']).'</td><td>';if($status==='Aktif'){
            echo '<details class="edit-recipient"><summary>Ubah penerima</summary><form method="post" action="'.e(base_url('/shares/label')).'">'.csrf_field().'<input type="hidden" name="id" value="'.e($s['id']).'"><label for="recipient-'.e($s['id']).'">Nama / tujuan penerima</label><input id="recipient-'.e($s['id']).'" name="label" maxlength="120" value="'.e($s['label']).'" placeholder="Misalnya: Rekan A"><button class="btn secondary small" type="submit">Simpan</button></form><small>Hanya mengubah keterangan; tidak mengubah izin akses.</small></details> ';
            echo '<form class="inline-form" method="post" action="'.e(base_url('/shares/revoke')).'" data-confirm="Cabut akses share link sekarang?">'.csrf_field().'<input type="hidden" name="id" value="'.e($s['id']).'"><button class="link-danger">Cabut</button></form>';
        }else echo '—';echo '</td></tr>';}
        if(!$shares)echo '<tr><td colspan="7" class="muted">Belum ada link yang dibuat.</td></tr>';echo '</tbody></table></div></section>';layout_end();exit;
    }
    if($path==='/settings'){
        $logs=query('SELECT event,detail,created_at FROM audit_logs WHERE user_id=? ORDER BY id DESC LIMIT 20',[$uid])->fetchAll();
        layout_start('Pengaturan','settings');echo '<header class="page-header"><div><div class="eyebrow">SECURITY CENTER</div><h1>Pengaturan</h1><p>Konfigurasi keamanan akun Anda.</p></div></header>'.flash_render();
        echo '<div class="cols-2"><section class="panel"><h2>Ubah password</h2><p>Gunakan password yang panjang dan berbeda dari PIN share link.</p><form method="post" action="'.e(base_url('/settings/password')).'">'.csrf_field().'<label>Password lama</label><input type="password" name="old_password" required autocomplete="current-password"><label>Password baru (minimal 12 karakter)</label><input type="password" name="new_password" required minlength="12" autocomplete="new-password"><button class="btn primary">Perbarui password</button></form></section><section class="panel"><h2>Konfigurasi sistem</h2><p>Server menggunakan enkripsi AES-256-GCM; kunci disimpan di file konfigurasi private.</p><dl class="info-list"><dt>Waktu aplikasi</dt><dd>'.e(cfg('timezone')).'</dd><dt>Login admin</dt><dd>Password + pembatasan percobaan</dd><dt>PIN share</dt><dd>5 digit acak + limit percobaan per IP dan per link</dd><dt>Auto-lock admin</dt><dd>30 menit tidak aktif</dd><dt>HTTPS</dt><dd>Wajib</dd></dl><div class="helper">Cadangkan database bersama file config.php (terutama app_key). Kehilangan app_key membuat secret tidak bisa didekripsi.</div></section></div>';
        echo '<section class="panel table-panel"><h2>Log aktivitas terbaru</h2><div class="table-scroll"><table><thead><tr><th>Waktu</th><th>Aktivitas</th><th>Keterangan</th></tr></thead><tbody>';foreach($logs as $l){echo '<tr><td>'.e(printable_time((int)$l['created_at'])).'</td><td>'.e($l['event']).'</td><td>'.e($l['detail']?:'—').'</td></tr>';}if(!$logs)echo '<tr><td colspan="3">Belum ada log.</td></tr>';echo '</tbody></table></div></section>';layout_end();exit;
    }
    fail('Halaman tidak ditemukan.',404);
} catch(JsonException|InvalidArgumentException $ex){
    if(str_starts_with($path,'/api/'))json_out(['ok'=>false,'error'=>'Format masukan tidak valid.'],422);
    fail($ex->getMessage(),422);
} catch(Throwable $ex){
    error_log('TOTP Vault error '.get_class($ex).' at '.$ex->getFile().':'.$ex->getLine());
    fail('Terjadi kesalahan server. Periksa konfigurasi database dan error log hosting.',500);
}
