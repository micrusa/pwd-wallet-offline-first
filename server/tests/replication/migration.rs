use sea_orm::{ConnectionTrait, DbBackend, Statement};
use tempfile::tempdir;

const CLIENT_ID: &str = "11111111-1111-4111-8111-111111111111";

const ENTRY_ID: &str = "22222222-2222-4222-8222-222222222222";

const VAULT_ID: &str = "33333333-3333-4333-8333-333333333333";

#[tokio::test]
async fn legacy_database_is_migrated_without_data_loss() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.sqlite");

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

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

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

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

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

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

#[tokio::test]
async fn device_security_migration_preserves_existing_data() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("device-security.sqlite");

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

    // Reproduce the previous device security schema.
    for ddl in [
        "PRAGMA foreign_keys = ON",
        "CREATE TABLE vault (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            vault_id TEXT NOT NULL,
            public_key BLOB NOT NULL
        )",
        "CREATE TABLE clients (
            client_id TEXT PRIMARY KEY NOT NULL,
            device_name TEXT NOT NULL DEFAULT 'Unknown device',
            last_seen INTEGER,
            public_key BLOB
                CHECK (public_key IS NULL OR length(public_key) = 32),
            status TEXT NOT NULL DEFAULT 'legacy'
                CHECK (status IN (
                    'legacy', 'pending', 'approved', 'revoked'
                )),
            role TEXT NOT NULL DEFAULT 'member'
                CHECK (role IN ('owner', 'member')),
            approved_at INTEGER,
            revoked_at INTEGER
        )",
        "CREATE UNIQUE INDEX clients_public_key_unique
         ON clients(public_key)
         WHERE public_key IS NOT NULL",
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

    let owner = "11111111-1111-4111-8111-111111111111";
    let member = "22222222-2222-4222-8222-222222222222";
    let pending = "44444444-4444-4444-8444-444444444444";
    let revoked = "55555555-5555-4555-8555-555555555555";
    let legacy = "66666666-6666-4666-8666-666666666666";

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO vault (singleton, vault_id, public_key)
         VALUES (1, ?, ?)",
        [VAULT_ID.into(), vec![7u8; 32].into()],
    ))
    .await
    .unwrap();

    let devices = [
        (
            owner,
            "Owner MacBook",
            Some(vec![10u8; 32]),
            "approved",
            "owner",
            Some(100i64),
            None,
        ),
        (
            member,
            "Member Laptop",
            Some(vec![11u8; 32]),
            "approved",
            "member",
            Some(200i64),
            None,
        ),
        (
            pending,
            "Pending Phone",
            Some(vec![12u8; 32]),
            "pending",
            "member",
            None,
            None,
        ),
        (
            revoked,
            "Revoked Laptop",
            Some(vec![13u8; 32]),
            "revoked",
            "member",
            None,
            Some(300i64),
        ),
        (
            legacy,
            "Legacy Device",
            None,
            "legacy",
            "member",
            None,
            None,
        ),
    ];

    for (id, name, key, status, role, approved_at, revoked_at) in &devices {
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO clients (
                client_id, device_name, last_seen,
                public_key, status, role,
                approved_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (*id).into(),
                (*name).into(),
                999i64.into(),
                key.clone().into(),
                (*status).into(),
                (*role).into(),
                (*approved_at).into(),
                (*revoked_at).into(),
            ],
        ))
        .await
        .unwrap();
    }

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO entries (
            id, updated_at, updated_by, format, envelope
        ) VALUES (?, ?, ?, ?, ?)",
        [
            ENTRY_ID.into(),
            12345i64.into(),
            owner.into(),
            1i32.into(),
            vec![42u8; 32].into(),
        ],
    ))
    .await
    .unwrap();

    for client in [owner, member, legacy] {
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO client_queue (client_id, entry_id)
             VALUES (?, ?)",
            [client.into(), ENTRY_ID.into()],
        ))
        .await
        .unwrap();
    }

    db.close().await.unwrap();

    // Migrate and restart twice.
    for _ in 0..2 {
        let app = pwdwallet_server::app(&path).await.unwrap();
        drop(app);
    }

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

    // Verify all existing device metadata.
    for (id, name, key, status, role, approved_at, revoked_at) in &devices {
        let row = db
            .query_one(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT * FROM clients WHERE client_id = ?",
                [(*id).into()],
            ))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(row.try_get::<String>("", "device_name").unwrap(), *name);

        assert_eq!(
            row.try_get::<Option<Vec<u8>>>("", "public_key").unwrap(),
            key.clone()
        );

        assert_eq!(row.try_get::<String>("", "status").unwrap(), *status);

        assert_eq!(row.try_get::<String>("", "role").unwrap(), *role);

        assert_eq!(
            row.try_get::<Option<i64>>("", "approved_at").unwrap(),
            *approved_at
        );

        assert_eq!(
            row.try_get::<Option<i64>>("", "revoked_at").unwrap(),
            *revoked_at
        );

        assert_eq!(
            row.try_get::<Option<i64>>("", "last_seen").unwrap(),
            Some(999)
        );
    }

    // Verify all synchronization queues.
    let queues = db
        .query_all(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT client_id, entry_id FROM client_queue".to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(queues.len(), 3);

    for client in [owner, member, legacy] {
        assert!(queues.iter().any(|row| {
            row.try_get::<String>("", "client_id").unwrap() == client
                && row.try_get::<String>("", "entry_id").unwrap() == ENTRY_ID
        }));
    }

    // Verify encrypted entry data.
    let entry = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT * FROM entries WHERE id = ?",
            [ENTRY_ID.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        entry.try_get::<Vec<u8>>("", "envelope").unwrap(),
        vec![42u8; 32]
    );

    assert_eq!(entry.try_get::<i64>("", "updated_at").unwrap(), 12345);

    assert_eq!(entry.try_get::<String>("", "updated_by").unwrap(), owner);

    assert_eq!(entry.try_get::<i32>("", "format").unwrap(), 1);

    // Verify vault metadata.
    let vault = db
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT vault_id, public_key FROM vault".to_string(),
        ))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(vault.try_get::<String>("", "vault_id").unwrap(), VAULT_ID);

    assert_eq!(
        vault.try_get::<Vec<u8>>("", "public_key").unwrap(),
        vec![7u8; 32]
    );

    // Verify that the new removed status is accepted.
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE clients SET status = 'removed'
         WHERE client_id = ?",
        [member.into()],
    ))
    .await
    .unwrap();

    // Invalid statuses must still be rejected.
    assert!(
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE clients SET status = 'invalid'
             WHERE client_id = ?",
            [member.into()],
        ))
        .await
        .is_err()
    );

    // Revoked public keys must remain unique.
    assert!(
        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO clients (client_id, public_key)
             VALUES (?, ?)",
            [
                "77777777-7777-4777-8777-777777777777".into(),
                vec![13u8; 32].into(),
            ],
        ))
        .await
        .is_err()
    );

    // Verify foreign key consistency.
    let violations = db
        .query_all(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA foreign_key_check".to_string(),
        ))
        .await
        .unwrap();

    assert!(violations.is_empty());

    db.close().await.unwrap();

    // Verify that removed status survives another restart.
    let app = pwdwallet_server::app(&path).await.unwrap();
    drop(app);

    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sea_orm::sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap(),
    );

    let row = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT status FROM clients WHERE client_id = ?",
            [member.into()],
        ))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(row.try_get::<String>("", "status").unwrap(), "removed");

    db.close().await.unwrap();
}
