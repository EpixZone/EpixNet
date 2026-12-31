-- The tables, indexes and triggers of a private channel file as a v0.7.0 node
-- leaves it (schema 8), read from the schema table of such a file. The cutover
-- tests start from this text, so that every step runs over the definitions
-- released nodes really have. Do not bring it up to date.

CREATE TABLE expected_tag (
    tag           BLOB PRIMARY KEY NOT NULL,
    session_id    INTEGER NOT NULL REFERENCES session(session_id) ON DELETE CASCADE,
    n             INTEGER NOT NULL);
CREATE TABLE identity (
    identity_id   INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    xid           TEXT NOT NULL,
    auth_address  TEXT NOT NULL,
    derive_index  INTEGER NOT NULL,
    bundle_json   TEXT,
    scan_cursor   INTEGER NOT NULL DEFAULT 0,
    -- Per-identity channel setup: the node publishes one key bundle per
    -- linked identity and tracks that job here (see the plugin's setup worker).
    enabled       INTEGER NOT NULL DEFAULT 1,
    setup_state   TEXT NOT NULL DEFAULT 'keys',
    setup_error   TEXT,
    setup_attempts INTEGER NOT NULL DEFAULT 0,
    setup_next_ms INTEGER NOT NULL DEFAULT 0,
    published_path TEXT,
    published_ms  INTEGER NOT NULL DEFAULT 0,
    published_peers INTEGER NOT NULL DEFAULT 0,
    UNIQUE(auth_address, derive_index));
CREATE TABLE mail_sync_cursor (
                 identity_id INTEGER NOT NULL REFERENCES identity(identity_id) ON DELETE CASCADE,
                 xid TEXT NOT NULL, peer_ik TEXT NOT NULL, through_msg_id INTEGER NOT NULL,
                 PRIMARY KEY(identity_id, xid, peer_ik));
CREATE TABLE mail_sync_retry_position (
    identity_id INTEGER NOT NULL REFERENCES identity(identity_id) ON DELETE CASCADE,
    xid TEXT NOT NULL, peer_ik TEXT NOT NULL, after_msg_id INTEGER NOT NULL,
    PRIMARY KEY(identity_id, xid, peer_ik));
CREATE TABLE mail_sync_staged (
                 msg_id INTEGER NOT NULL REFERENCES msg(msg_id) ON DELETE CASCADE,
                 peer_ik TEXT NOT NULL, PRIMARY KEY(peer_ik, msg_id));
CREATE TABLE mobile_mail_cursor (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    through_msg_id INTEGER NOT NULL);
CREATE TABLE msg (
                msg_id        INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
                thread_id     INTEGER NOT NULL REFERENCES thread(thread_id),
                conv_id       TEXT NOT NULL,
                dir           TEXT NOT NULL,
                sender_xid    TEXT,
                subject       TEXT,
                body          TEXT,
                enc           INTEGER NOT NULL DEFAULT 0,
                sent_ms       INTEGER NOT NULL DEFAULT 0,
                received_ms   INTEGER NOT NULL DEFAULT 0,
                epoch         INTEGER NOT NULL DEFAULT 0,
                read          INTEGER NOT NULL DEFAULT 0,
                sign_h        BLOB, source_id TEXT,
                UNIQUE(sign_h, identity_id));
CREATE TABLE outbound (
    outbox_id     INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    -- The local identity that sealed the record (0 = written before v7).
    identity_id   INTEGER NOT NULL DEFAULT 0,
    record_json  TEXT NOT NULL,
    shard_path   TEXT NOT NULL,
    created_ms   INTEGER NOT NULL,
    next_attempt_ms INTEGER NOT NULL,
    -- Throwaway pool-record author key, private and deleted on ack. It permits
    -- re-PoW/re-sign without touching the already-advanced pairwise ratchet.
    author_key    TEXT,
    key_enc       INTEGER NOT NULL DEFAULT 0,
    rln_first_unit INTEGER,
    rln_weight    INTEGER,
    rln_root      BLOB,
    last_error    TEXT);
CREATE TABLE outbound_dependency (
    outbox_id     INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
    dep_key       TEXT NOT NULL,
    PRIMARY KEY(outbox_id, dep_key));
CREATE TABLE outbound_route_cleanup (
    outbox_id     INTEGER NOT NULL REFERENCES outbound(outbox_id) ON DELETE CASCADE,
    shard_path    TEXT NOT NULL,
    PRIMARY KEY(outbox_id, shard_path));
CREATE TABLE pool_sync (
    xite          TEXT PRIMARY KEY NOT NULL,
    last_ms       INTEGER NOT NULL DEFAULT 0);
CREATE TABLE processed (
                sign_h        BLOB NOT NULL,
                identity_id   INTEGER NOT NULL,
                PRIMARY KEY(sign_h, identity_id));
CREATE TABLE revoked_device (
    xid           TEXT NOT NULL,
    auth_address  TEXT NOT NULL DEFAULT '',
    peer_ik       TEXT NOT NULL DEFAULT '',
    observed_ms   INTEGER NOT NULL,
    PRIMARY KEY(xid, auth_address, peer_ik));
CREATE TABLE "session" (
                session_id    INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
                conv_id       TEXT NOT NULL,
                peer_xid      TEXT,
                peer_ik       TEXT NOT NULL DEFAULT '',
                role          TEXT NOT NULL,
                ratchet       BLOB NOT NULL,
                enc           INTEGER NOT NULL DEFAULT 0,
                established_ms INTEGER NOT NULL, peer_auth TEXT,
                UNIQUE(identity_id, conv_id, peer_ik));
CREATE TABLE shard_cursor (
    shard_path    TEXT PRIMARY KEY NOT NULL,
    records       INTEGER NOT NULL DEFAULT 0,
    sealed        INTEGER NOT NULL DEFAULT 0,
    updated_ms    INTEGER NOT NULL DEFAULT 0);
CREATE TABLE thread (
    thread_id     INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    identity_id   INTEGER NOT NULL REFERENCES identity(identity_id),
    conv_id       TEXT NOT NULL,
    peer_xid      TEXT,
    members       TEXT,          -- JSON array of all participants (reply-all)
    subject       TEXT,
    snippet       TEXT,
    last_ms       INTEGER NOT NULL DEFAULT 0,
    msg_count     INTEGER NOT NULL DEFAULT 0,
    unread        INTEGER NOT NULL DEFAULT 0,
    starred       INTEGER NOT NULL DEFAULT 0,
    archived      INTEGER NOT NULL DEFAULT 0,
    enc           INTEGER NOT NULL DEFAULT 0,
    -- The client app a thread belongs to ('mail' by default); a xite that
    -- holds a scoped channel grant only sees its own app's threads.
    app           TEXT NOT NULL DEFAULT 'mail',
    UNIQUE(identity_id, conv_id));
CREATE VIRTUAL TABLE msg_fts USING fts5(subject, body, content='msg', content_rowid='msg_id');
CREATE INDEX expected_tag_session ON expected_tag(session_id);
CREATE INDEX msg_conv ON msg(identity_id, conv_id, sent_ms);
CREATE INDEX original_mail_cursor ON msg(identity_id, sender_xid, msg_id)
                 WHERE dir='out' AND sign_h IS NULL;
CREATE INDEX outbound_dependency_key
    ON outbound_dependency(dep_key, outbox_id);
CREATE INDEX outbound_due ON outbound(next_attempt_ms, outbox_id);
CREATE UNIQUE INDEX sent_source_id ON msg(identity_id, source_id)
                 WHERE dir='out' AND source_id IS NOT NULL;
CREATE INDEX thread_identity_app_last ON thread(identity_id, app, last_ms);
CREATE INDEX thread_identity_last ON thread(identity_id, last_ms);
CREATE TRIGGER msg_ad AFTER DELETE ON msg BEGIN
                INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
            END;
CREATE TRIGGER msg_ai AFTER INSERT ON msg BEGIN
                INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
            END;
CREATE TRIGGER msg_au AFTER UPDATE ON msg BEGIN
                INSERT INTO msg_fts(msg_fts, rowid, subject, body) VALUES('delete', old.msg_id, old.subject, old.body);
                INSERT INTO msg_fts(rowid, subject, body) VALUES (new.msg_id, new.subject, new.body);
            END;
