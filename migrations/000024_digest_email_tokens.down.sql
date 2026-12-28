-- 000024_digest_email_tokens.down.sql
-- A digest cannot be turned back into its token, and releases before GH-531
-- compare the column with the presented token, so a digest left here would
-- itself be a usable token. Clear them; pending links stop working.
UPDATE users
SET email_verify_token = NULL,
    email_change_token = NULL,
    email_revert_token = NULL
WHERE email_verify_token IS NOT NULL
   OR email_change_token IS NOT NULL
   OR email_revert_token IS NOT NULL;
