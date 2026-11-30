PRAGMA foreign_keys = ON;

-- Embedded frameworks a release may sign besides its bundles: exact
-- CodeDirectory identifiers (a framework's CFBundleIdentifier, such as
-- org.nativescript.NativeScript), which aren't bundle ids on the team and get
-- no provisioning profile. The policy lists them; a session copies the list
-- when it is created, so its approval shows and covers exactly what it may sign.
ALTER TABLE release_policies ADD COLUMN framework_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE release_sessions ADD COLUMN framework_ids_json TEXT NOT NULL DEFAULT '[]';
