PRAGMA foreign_keys = ON;

-- Developer ID release sessions (docs/APPLE_RELEASE_SESSIONS.md § Developer ID):
-- CI signs and notarizes macOS apps through the broker, which holds the
-- Developer ID private key and the App Store Connect key of the
-- `apple-developer-id` credential.

-- What a policy, and each session it allows, may do: 'testflight' (sign and
-- upload iOS builds, the apple-release credential) or 'developer-id' (sign and
-- notarize macOS apps, the apple-developer-id credential).
ALTER TABLE release_policies ADD COLUMN kind TEXT NOT NULL DEFAULT 'testflight';
ALTER TABLE release_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'testflight';

-- Developer ID signatures made in the session (capped), and the notary
-- submissions it created, the only ones it may read back.
ALTER TABLE release_sessions ADD COLUMN signature_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE release_sessions ADD COLUMN notary_submission_ids_json TEXT NOT NULL DEFAULT '[]';
