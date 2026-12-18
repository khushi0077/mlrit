-- MySQL 8.0: key store + fast two-call HMAC-SHA256
-- ─────────────────────────────────────────────────────────────────────────────
-- apply.py computes the ipad/opad key blocks in Python (one-time, O(64 bytes))
-- and stores them here.  hmac_token then makes exactly two SHA2 calls:
--
--   inner = SHA2(UNHEX(ipad_hex || HEX(norm(value))), 256)
--   token = SHA2(UNHEX(opad_hex || inner),             256)
--
-- Identical to Python hmac.new(key, msg, sha256).hexdigest() and to pgcrypto
-- hmac(norm, key, 'sha256').  The 64-iteration WHILE loop is gone.
-- ─────────────────────────────────────────────────────────────────────────────

CREATE DATABASE IF NOT EXISTS saffron_masking
    CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS saffron_masking.hmac_key (
    id       INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    created  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    key_hex  VARCHAR(128) NOT NULL,
    ipad_hex CHAR(128)    NOT NULL DEFAULT '',
    opad_hex CHAR(128)    NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

DROP FUNCTION IF EXISTS saffron_masking.hmac_token;
CREATE FUNCTION saffron_masking.hmac_token(p_value TEXT)
RETURNS CHAR(64)
DETERMINISTIC
SQL SECURITY DEFINER
BEGIN
    DECLARE v_ipad  CHAR(128);
    DECLARE v_opad  CHAR(128);
    DECLARE v_norm  TEXT;
    DECLARE v_inner CHAR(64);
    IF p_value IS NULL THEN RETURN NULL; END IF;
    SELECT ipad_hex, opad_hex
      INTO v_ipad, v_opad
      FROM saffron_masking.hmac_key
     ORDER BY id DESC LIMIT 1;
    IF v_ipad IS NULL OR v_ipad = '' THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'saffron_masking: HMAC key not set. Run apply first.';
    END IF;
    SET v_norm  = LOWER(REGEXP_REPLACE(p_value, '[[:space:]\\-]+', ''));
    SET v_inner = SHA2(UNHEX(CONCAT(v_ipad, HEX(v_norm))), 256);
    RETURN LOWER(SHA2(UNHEX(CONCAT(v_opad, v_inner)), 256));
END;
