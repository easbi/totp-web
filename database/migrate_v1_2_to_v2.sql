-- JALANKAN SEKALI SAJA pada database v1.2, setelah backup penuh dan sebelum upload kode v2.
-- JANGAN IMPORT schema.sql lagi saat upgrade.
-- ALTER TABLE pada MySQL DDL auto-commit; rollback via restore backup SQL.
ALTER TABLE users
 ADD COLUMN role ENUM('admin','member') NOT NULL DEFAULT 'member' AFTER password_hash,
 ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1 AFTER role;

-- Akun v1.2 tertua menjadi administrator. Akun lain (bila ada) tetap member.
-- Tidak memodifikasi kepemilikan data maupun secret.
UPDATE users SET is_active=1;
UPDATE users SET role='admin' WHERE id=(SELECT oldest_id FROM (SELECT MIN(id) AS oldest_id FROM users) AS earliest);

CREATE TABLE user_invitations (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 created_by BIGINT UNSIGNED NOT NULL,
 created_at BIGINT UNSIGNED NOT NULL,
 expires_at BIGINT UNSIGNED NOT NULL,
 used_at BIGINT UNSIGNED NULL,
 used_by BIGINT UNSIGNED NULL,
 revoked_at BIGINT UNSIGNED NULL,
 KEY idx_invite_active (expires_at,used_at,revoked_at),
 CONSTRAINT fk_invite_creator FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE,
 CONSTRAINT fk_invite_user FOREIGN KEY (used_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
