-- MySQL 5.7.8+ atau MariaDB 10.3+; InnoDB; UTF8MB4.
-- Buat database lewat cPanel dan pilih database tersebut di phpMyAdmin sebelum impor.
CREATE TABLE IF NOT EXISTS users (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 username VARCHAR(60) NOT NULL UNIQUE,
 password_hash VARCHAR(255) NOT NULL,
 role ENUM('admin','member') NOT NULL DEFAULT 'member',
 is_active TINYINT(1) NOT NULL DEFAULT 1,
 created_at BIGINT UNSIGNED NOT NULL,
 last_login_at BIGINT UNSIGNED NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS totp_accounts (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 user_id BIGINT UNSIGNED NOT NULL,
 name VARCHAR(160) NOT NULL,
 issuer VARCHAR(100) NOT NULL DEFAULT '',
 secret_enc TEXT NOT NULL,
 algorithm VARCHAR(8) NOT NULL DEFAULT 'SHA1',
 digits TINYINT UNSIGNED NOT NULL DEFAULT 6,
 period SMALLINT UNSIGNED NOT NULL DEFAULT 30,
 created_at BIGINT UNSIGNED NOT NULL,
 UNIQUE KEY idx_account_per_user (id, user_id),
 KEY idx_account_user (user_id),
 CONSTRAINT fk_account_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS share_links (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 user_id BIGINT UNSIGNED NOT NULL,
 account_id BIGINT UNSIGNED NOT NULL,
 token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 pin_hash VARCHAR(255) NOT NULL,
 label VARCHAR(120) NOT NULL DEFAULT '',
 created_at BIGINT UNSIGNED NOT NULL,
 expires_at BIGINT UNSIGNED NOT NULL,
 revoked_at BIGINT UNSIGNED NULL,
 views BIGINT UNSIGNED NOT NULL DEFAULT 0,
 last_view_at BIGINT UNSIGNED NULL,
 KEY idx_share_owner (user_id, expires_at),
 KEY idx_share_account (account_id),
 CONSTRAINT fk_share_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
 CONSTRAINT fk_share_account FOREIGN KEY (account_id) REFERENCES totp_accounts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS login_limits (
 key_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
 attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 window_start BIGINT UNSIGNED NOT NULL,
 blocked_until BIGINT UNSIGNED NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 user_id BIGINT UNSIGNED NULL,
 share_id BIGINT UNSIGNED NULL,
 event VARCHAR(40) NOT NULL,
 created_at BIGINT UNSIGNED NOT NULL,
 detail VARCHAR(180) NOT NULL DEFAULT '',
 KEY idx_log_user_time (user_id, created_at),
 KEY idx_log_share_time (share_id, created_at),
 CONSTRAINT fk_log_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
 CONSTRAINT fk_log_share FOREIGN KEY (share_id) REFERENCES share_links(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Invite-only registration. Store only SHA-256 hash of raw invite token.
CREATE TABLE IF NOT EXISTS user_invitations (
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
