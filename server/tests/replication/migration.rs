use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use tempfile::tempdir;

const CLIENT_ID: &str = "11111111-1111-4111-8111-111111111111";

const ENTRY_ID: &str = "22222222-2222-4222-8222-222222222222";

const VAULT_ID: &str = "33333333-3333-4333-8333-333333333333";

#[tokio::test]
async fn legacy_database_is_migrated_without_data_loss() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.sqlite");

    let url = format!("sqlite://{}?mode=rwc", path.display());

    let db = Database::connect(&url).await.unwrap();

    // Create the original database schema.
    for ddl in [
        "PRAGMA foreign_keys = ON",
        "CREATE TABLE vault (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            vault_id TEXT NOT NULL,
            public_key BLOB NOT NULL
        )",
        "CREATE TABLE clients (
            client_id TEXT PRIMARY KEY NOT NULL
        )",
        "CREATE TABLE entries (
            id TEXT PRIMARY KEY NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL,
            format INTEGER,
            envelope BLOB
        )",
        "CREATE TABLE client_queue (
            client_id TEXT NOT NULL
                REFERENCES clients(client_id) ON DELETE CASCADE,
            entry_id TEXT NOT NULL,
            PRIMARY KEY (client_id, entry_id)
        )",
        "CREATE TABLE challenges (
            nonce BLOB PRIMARY KEY NOT NULL,
            expiry INTEGER NOT NULL
        )",
    ] {
        db.execute_unprepared(ddl).await.unwrap();
    }

    // Insert an existing vault.
    let public_key = vec![7u8; 32];

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO vault (
            singleton, vault_id, public_key
        ) VALUES (1, ?, ?)",
        [VAULT_ID.into(), public_key.clone().into()],
    ))
    .await
    .unwrap();

    // Insert an existing device.
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO clients (client_id) VALUES (?)",
        [CLIENT_ID.into()],
    ))
    .await
    .unwrap();

    // Insert an existing encrypted entry.
    let envelope = vec![42u8; 32];

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO entries (
            id, updated_at, updated_by, format, envelope
        ) VALUES (?, ?, ?, ?, ?)",
        [
            ENTRY_ID.into(),
            12345i64.into(),
            CLIENT_ID.into(),
            1i32.into(),
            envelope.clone().into(),
        ],
    ))
    .await
    .unwrap();

    // Insert a pending synchronization update.
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO client_queue (
            client_id, entry_id
        ) VALUES (?, ?)",
        [CLIENT_ID.into(), ENTRY_ID.into()],
    ))
    .await
    .unwrap();

    db.close().await.unwrap();

    // Opening the database with the new server
    // must automatically execute the migration.
    let app = pwdwallet_server::app(&path).await.unwrap();

    drop(app);

    let db = Database::connect(&url).await.unwrap();

    // Verify that both new columns exist.
    let columns = db
        .query_all(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA table_info(clients)".to_string(),
        ))
        .await
        .unwrap();

    let column_names: Vec<String> = columns
        .iter()
        .map(|row| row.try_get("", "name").unwrap())
        .collect();

    assert_eq!(
        column_names,
        vec![
            "client_id",
            "device_name",
            "last_seen",
            "public_key",
            "status",
            "role",
            "approved_at",
            "revoked_at",
        ]
    );

    // Verify that the original device was preserved.
    let device = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT client_id, device_name, last_seen
             FROM clients WHERE client_id = ?",
            [CLIENT_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    let client_id: String = device.try_get("", "client_id").unwrap();

    let device_name: String = device.try_get("", "device_name").unwrap();

    let last_seen: Option<i64> = device.try_get("", "last_seen").unwrap();

    assert_eq!(client_id, CLIENT_ID);
    assert_eq!(device_name, "Unknown device");
    assert_eq!(last_seen, None);

    // Legacy devices must not automatically receive
    // a trusted individual device identity.
    let security = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT public_key, status, role,
                    approved_at, revoked_at
             FROM clients WHERE client_id = ?",
            [CLIENT_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    let device_key: Option<Vec<u8>> = security.try_get("", "public_key").unwrap();

    let status: String = security.try_get("", "status").unwrap();

    let role: String = security.try_get("", "role").unwrap();

    let approved_at: Option<i64> = security.try_get("", "approved_at").unwrap();

    let revoked_at: Option<i64> = security.try_get("", "revoked_at").unwrap();

    assert_eq!(device_key, None);
    assert_eq!(status, "legacy");
    assert_eq!(role, "member");
    assert_eq!(approved_at, None);
    assert_eq!(revoked_at, None);

    // Verify that vault metadata was preserved.
    let vault = db
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT vault_id, public_key FROM vault".to_string(),
        ))
        .await
        .unwrap()
        .unwrap();

    let stored_vault_id: String = vault.try_get("", "vault_id").unwrap();

    let stored_public_key: Vec<u8> = vault.try_get("", "public_key").unwrap();

    assert_eq!(stored_vault_id, VAULT_ID);
    assert_eq!(stored_public_key, public_key);

    // Verify that the encrypted entry was preserved.
    let entry = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT updated_at, updated_by, format, envelope
             FROM entries WHERE id = ?",
            [ENTRY_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    let stored_envelope: Vec<u8> = entry.try_get("", "envelope").unwrap();

    let updated_at: i64 = entry.try_get("", "updated_at").unwrap();

    let updated_by: String = entry.try_get("", "updated_by").unwrap();

    let format: i32 = entry.try_get("", "format").unwrap();

    assert_eq!(stored_envelope, envelope);
    assert_eq!(updated_at, 12345);
    assert_eq!(updated_by, CLIENT_ID);
    assert_eq!(format, 1);

    // Verify that the pending queue was preserved.
    let queue = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT count(*) AS c FROM client_queue
             WHERE client_id = ? AND entry_id = ?",
            [CLIENT_ID.into(), ENTRY_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    let queued: i64 = queue.try_get("", "c").unwrap();

    assert_eq!(queued, 1);

    // Set device metadata before restarting.
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE clients
         SET device_name = ?, last_seen = ?
         WHERE client_id = ?",
        ["Legacy MacBook".into(), 123456i64.into(), CLIENT_ID.into()],
    ))
    .await
    .unwrap();

    db.close().await.unwrap();

    // A second startup must not repeat the migration
    // or overwrite existing device metadata.
    let app = pwdwallet_server::app(&path).await.unwrap();

    drop(app);

    let db = Database::connect(&url).await.unwrap();

    let device = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT device_name, last_seen
             FROM clients WHERE client_id = ?",
            [CLIENT_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    let device_name: String = device.try_get("", "device_name").unwrap();

    let last_seen: Option<i64> = device.try_get("", "last_seen").unwrap();

    assert_eq!(device_name, "Legacy MacBook");
    assert_eq!(last_seen, Some(123456));

    db.close().await.unwrap();
}
