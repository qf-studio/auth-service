-- 000024_digest_email_tokens.up.sql
-- Email verify, change and revert tokens are now stored as SHA-256 digests and
-- looked up by digest (GH-531). Convert the pending ones so links already
-- mailed keep working: a verification or revert link cannot be re-issued.
-- Must match secretbox.Digest ("sha256:" + lowercase hex of the token's bytes).
--
-- The AWS deploy rolls out the new release first and migrates after it, so
-- digests written by the new release can already be here. Skip them: a digest
-- of a digest matches no token.
UPDATE users
SET email_verify_token = CASE
        WHEN email_verify_token LIKE 'sha256:%' THEN email_verify_token
        ELSE 'sha256:' || encode(sha256(convert_to(email_verify_token, 'UTF8')), 'hex')
    END,
    email_change_token = CASE
        WHEN email_change_token LIKE 'sha256:%' THEN email_change_token
        ELSE 'sha256:' || encode(sha256(convert_to(email_change_token, 'UTF8')), 'hex')
    END,
    email_revert_token = CASE
        WHEN email_revert_token LIKE 'sha256:%' THEN email_revert_token
        ELSE 'sha256:' || encode(sha256(convert_to(email_revert_token, 'UTF8')), 'hex')
    END
WHERE email_verify_token NOT LIKE 'sha256:%'
   OR email_change_token NOT LIKE 'sha256:%'
   OR email_revert_token NOT LIKE 'sha256:%';
