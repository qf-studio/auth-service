-- 000024_digest_email_tokens.up.sql
-- Email verify, change and revert tokens are now stored as SHA-256 hex digests
-- and looked up by digest (GH-531). Convert the pending ones so links already
-- mailed keep working: a verification or revert link cannot be re-issued.
-- Must match secretbox.Digest (lowercase hex of the token's bytes).
UPDATE users
SET email_verify_token = encode(sha256(convert_to(email_verify_token, 'UTF8')), 'hex'),
    email_change_token = encode(sha256(convert_to(email_change_token, 'UTF8')), 'hex'),
    email_revert_token = encode(sha256(convert_to(email_revert_token, 'UTF8')), 'hex')
WHERE email_verify_token IS NOT NULL
   OR email_change_token IS NOT NULL
   OR email_revert_token IS NOT NULL;
