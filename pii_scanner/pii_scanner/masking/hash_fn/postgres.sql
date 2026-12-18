-- PostgreSQL: key store + SECURITY DEFINER HMAC token function
-- ─────────────────────────────────────────────────────────────────────────────
-- Reference SQL; the generator (masking/generators/postgres.py) emits these
-- statements plus one per-column tok_<table>_<col>(pk) function.  The
-- _masking schema is revoked from PUBLIC; restricted roles never receive
-- EXECUTE on _masking.hmac_token itself, so they cannot hash a chosen value.
-- The per-column wrappers take a row primary key and look the plaintext up
-- inside the function: an attacker can only obtain tokens for rows that
-- already exist, never for arbitrary strings.
-- Normalisation matches MySQL exactly: lowercase, strip spaces/dashes.
-- ─────────────────────────────────────────────────────────────────────────────

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE SCHEMA IF NOT EXISTS _masking;
REVOKE ALL ON SCHEMA _masking FROM PUBLIC;

CREATE TABLE IF NOT EXISTS _masking.hmac_key (
    id      SERIAL PRIMARY KEY,
    created TIMESTAMPTZ NOT NULL DEFAULT now(),
    key_hex TEXT NOT NULL
);
REVOKE ALL ON _masking.hmac_key FROM PUBLIC;

CREATE OR REPLACE FUNCTION _masking.set_key(p_key_hex TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = _masking, pg_catalog
AS $$
BEGIN
    DELETE FROM _masking.hmac_key;
    INSERT INTO _masking.hmac_key (key_hex) VALUES (p_key_hex);
END;
$$;
REVOKE ALL ON FUNCTION _masking.set_key(TEXT) FROM PUBLIC;

CREATE OR REPLACE FUNCTION _masking.hmac_token(p_value TEXT)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = _masking, public, pg_catalog
AS $$
DECLARE
    v_key  BYTEA;
    v_norm TEXT;
BEGIN
    SELECT decode(key_hex, 'hex') INTO v_key FROM _masking.hmac_key LIMIT 1;
    IF v_key IS NULL THEN
        RAISE EXCEPTION '_masking: HMAC key not set. Run apply first.';
    END IF;
    v_norm := lower(regexp_replace(p_value, '[\s\-]+', '', 'g'));
    RETURN encode(hmac(v_norm::bytea, v_key, 'sha256'), 'hex');
END;
$$;
REVOKE ALL ON FUNCTION _masking.hmac_token(TEXT) FROM PUBLIC;
