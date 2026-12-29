-- One program in two versions on the same computer (two users, or 64 and 32 bit): the version belongs to the key, so
-- both are kept and compared. Before, only the first one reported was. The table is built anew, as SQLite cannot
-- change a primary key; the content stays.
CREATE TABLE agent_items_new (
    origin_ref TEXT NOT NULL,
    type      TEXT NOT NULL CHECK (type IN ('os', 'win', 'appx', 'snap', 'flatpak')),
    item_id   TEXT NOT NULL,
    item_key  TEXT NOT NULL,
    name      TEXT NOT NULL,
    version   TEXT NOT NULL,
    publisher TEXT NOT NULL,
    winget_id TEXT NOT NULL DEFAULT '',
    scope     TEXT NOT NULL DEFAULT 'machine' CHECK (scope IN ('machine', 'user')),
    PRIMARY KEY (origin_ref, type, item_id, version)
) STRICT;
INSERT INTO agent_items_new
    SELECT origin_ref, type, item_id, item_key, name, version, publisher, winget_id, scope FROM agent_items;
DROP TABLE agent_items;
ALTER TABLE agent_items_new RENAME TO agent_items;
CREATE INDEX agent_items_key ON agent_items (type, item_key);

-- The next report of every computer is stored in full, even if it equals the last one, so all versions are kept.
UPDATE agent_devices SET report_hash = '';
