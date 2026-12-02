<?php
declare(strict_types=1);
require dirname(__DIR__).'/app/lib.php';
$GLOBALS['APP_CONFIG']=['app_key'=>base64_encode(str_repeat('x',32)),'timezone'=>'Asia/Jakarta','app_url'=>'https://example.test'];
function it(string $message,bool $result): void {if(!$result){fwrite(STDERR,"FAIL $message\n");exit(1);}echo "OK $message\n";}
function encode32(string $binary): string {
    $alpha='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$bits=0;$buf=0;$out='';
    foreach(str_split($binary) as $c){$buf=($buf<<8)|ord($c);$bits+=8;while($bits>=5){$bits-=5;$out.=$alpha[($buf>>$bits)&31];$buf &= (1<<$bits)-1;}}
    if($bits)$out.=$alpha[($buf<<(5-$bits))&31];return $out;
}
// RFC 6238 Appendix B vector tests (8 digits; SHA1/256/512).
$s1=encode32('12345678901234567890');
$s256=encode32('12345678901234567890123456789012');
$s512=encode32('1234567890123456789012345678901234567890123456789012345678901234');
$times=[59,1111111109,1111111111,1234567890,2000000000,20000000000];
$expect=[
 'SHA1'=>['94287082','07081804','14050471','89005924','69279037','65353130'],
 'SHA256'=>['46119246','68084774','67062674','91819424','90698825','77737706'],
 'SHA512'=>['90693936','25091201','99943326','93441116','38618901','47863826'],
];
foreach($expect as $algo=>$arr){foreach($times as $i=>$time){$secret=$algo==='SHA1'?$s1:($algo==='SHA256'?$s256:$s512);it("RFC6238 $algo $time",totp_code($secret,$algo,8,30,$time)===$arr[$i]);}}
it('Base32 decode',base32decode('JBSWY3DP')==='Hello');
it('AES-256-GCM roundtrip',decrypt_secret(encrypt_secret('SECRET-123'))==='SECRET-123');
$uri='otpauth://totp/GitHub:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60';
$r=parse_otpauth($uri);
it('Parse otpauth issuer/name/algorithm', $r['name']==='me@example.com'&&$r['issuer']==='GitHub'&&$r['algorithm']==='SHA256'&&$r['digits']===8&&$r['period']===60);
try {parse_otpauth('otpauth://hotp/user?secret=JBSWY3DPEHPK3PXP');it('Reject HOTP',false);} catch(InvalidArgumentException $e){it('Reject HOTP',true);}
try {normalize_secret('abcd!@#$');it('Reject malformed secret',false);} catch(InvalidArgumentException $e){it('Reject malformed secret',true);}
it('Password hash & verify',password_verify('correct-horse-battery-staple',pwd_hash('correct-horse-battery-staple')));
for($i=0;$i<100;$i++) { $pin=generate_share_pin(); it('Generate PIN 5 digit sample '.($i+1), preg_match('/^[0-9]{5}$/D',$pin)===1); }
it('New PIN format valid', share_pin_format_valid('01234')&&share_pin_format_valid('99999'));
it('Legacy PIN format valid', share_pin_format_valid('01234567'));
it('PIN rejects invalid lengths and letters', !share_pin_format_valid('1234')&&!share_pin_format_valid('123456')&&!share_pin_format_valid('1234a')&&!share_pin_format_valid('123456789'));
it('Share expiration time',share_active(['revoked_at'=>null,'expires_at'=>now()+30])&&!share_active(['revoked_at'=>null,'expires_at'=>now()-1])&&!share_active(['revoked_at'=>now(),'expires_at'=>now()+100]));
echo "\nSemua pengujian unit lulus.\n";
