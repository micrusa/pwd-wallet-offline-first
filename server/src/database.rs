use std::{path::Path, time::Duration};

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, SqlxSqliteConnector, Statement,
    TransactionTrait, Value,
    sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use crate::error::{ResultApi, not_found};

pub(crate) async fn open(path: &Path) -> Result<DatabaseConnection, DbErr> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|error| DbErr::Conn(sea_orm::RuntimeErr::SqlxError(error)))?;

    let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);

    for ddl in [
        "PRAGMA foreign_keys = ON",
        "CREATE TABLE IF NOT EXISTS vault (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            vault_id TEXT NOT NULL,
            public_key BLOB NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS clients (
            client_id TEXT PRIMARY KEY NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS entries (
            id TEXT PRIMARY KEY NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL,
            format INTEGER,
            envelope BLOB
        )",
        "CREATE TABLE IF NOT EXISTS client_queue (
            client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
            entry_id TEXT NOT NULL,
            PRIMARY KEY (client_id, entry_id)
        )",
        "CREATE TABLE IF NOT EXISTS challenges (
            nonce BLOB PRIMARY KEY NOT NULL,
            expiry INTEGER NOT NULL
        )",
    ] {
        db.execute_unprepared(ddl).await?;
    }

    // Device management migration
    let columns = db.query_all(sql("PRAGMA table_info(clients)", [])).await?;

    let mut has_device_name = false;
    let mut has_last_seen = false;

    for column in columns {
        let name: String = column.try_get("", "name")?;

        match name.as_str() {
            "device_name" => has_device_name = true,
            "last_seen" => has_last_seen = true,
            _ => {}
        }
    }

    if !has_device_name {
        db.execute_unprepared(
            "ALTER TABLE clients ADD COLUMN device_name TEXT NOT NULL DEFAULT 'Unknown device'",
        )
        .await?;
    }

    if !has_last_seen {
        db.execute_unprepared("ALTER TABLE clients ADD COLUMN last_seen INTEGER")
            .await?;
    }

    // Device security migration.
    let columns = db.query_all(sql("PRAGMA table_info(clients)", [])).await?;

    let mut column_names = Vec::new();

    for column in columns {
        let name: String = column.try_get("", "name")?;
        column_names.push(name);
    }

    for (name, ddl) in [
        (
            "public_key",
            "ALTER TABLE clients ADD COLUMN public_key BLOB
             CHECK (public_key IS NULL OR length(public_key) = 32)",
        ),
        (
            "status",
            "ALTER TABLE clients ADD COLUMN status TEXT NOT NULL
             DEFAULT 'legacy'
             CHECK (status IN ('legacy', 'pending', 'approved', 'revoked'))",
        ),
        (
            "role",
            "ALTER TABLE clients ADD COLUMN role TEXT NOT NULL
             DEFAULT 'member'
             CHECK (role IN ('owner', 'member'))",
        ),
        (
            "approved_at",
            "ALTER TABLE clients ADD COLUMN approved_at INTEGER",
        ),
        (
            "revoked_at",
            "ALTER TABLE clients ADD COLUMN revoked_at INTEGER",
        ),
    ] {
        if !column_names.iter().any(|column| column == name) {
            db.execute_unprepared(ddl).await?;
        }
    }

    db.execute_unprepared(
        "CREATE UNIQUE INDEX IF NOT EXISTS clients_public_key_unique
         ON clients(public_key)
         WHERE public_key IS NOT NULL",
    )
    .await?;

    migrate_removed_status(&db).await?;

    let tx = db.begin().await?;

    let columns = tx.query_all(sql("PRAGMA table_info(entries)", [])).await?;

    let mut has_version_vector = false;

    for column in columns {
        let name: String = column.try_get("", "name")?;
        if name == "version_vector" {
            has_version_vector = true;
        }
    }

    if !has_version_vector {
        tx.execute_unprepared(
            "ALTER TABLE entries ADD COLUMN version_vector TEXT NOT NULL DEFAULT '{}'",
        )
        .await?;
    }

    tx.execute_unprepared(
        "CREATE TABLE IF NOT EXISTS entry_conflicts (
            entry_id TEXT NOT NULL,
            version_vector TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL,
            format INTEGER,
            envelope BLOB,
            PRIMARY KEY (entry_id, version_vector)
        )",
    )
    .await?;

    tx.commit().await?;

    Ok(db)
}

async fn migrate_removed_status(db: &DatabaseConnection) -> Result<(), DbErr> {
    let tx = db.begin().await?;

    let row = tx
        .query_one(sql(
            "SELECT sql FROM sqlite_master
             WHERE type = 'table' AND name = 'clients'",
            [],
        ))
        .await?
        .ok_or_else(|| DbErr::Custom("Missing clients table".into()))?;

    let schema: String = row.try_get("", "sql")?;

    // Already migrated.
    if schema.contains("'removed'") {
        tx.commit().await?;
        return Ok(());
    }

    for ddl in [
        "CREATE TABLE clients_new (
            client_id TEXT PRIMARY KEY NOT NULL,
            device_name TEXT NOT NULL DEFAULT 'Unknown device',
            last_seen INTEGER,
            public_key BLOB
                CHECK (public_key IS NULL OR length(public_key) = 32),
            status TEXT NOT NULL DEFAULT 'legacy'
                CHECK (status IN (
                    'legacy', 'pending', 'approved',
                    'removed', 'revoked'
                )),
            role TEXT NOT NULL DEFAULT 'member'
                CHECK (role IN ('owner', 'member')),
            approved_at INTEGER,
            revoked_at INTEGER
        )",
        "INSERT INTO clients_new (
            client_id, device_name, last_seen,
            public_key, status, role,
            approved_at, revoked_at
        )
        SELECT
            client_id, device_name, last_seen,
            public_key, status, role,
            approved_at, revoked_at
        FROM clients",
        "CREATE TABLE client_queue_new (
            client_id TEXT NOT NULL
                REFERENCES clients_new(client_id)
                ON DELETE CASCADE,
            entry_id TEXT NOT NULL,
            PRIMARY KEY (client_id, entry_id)
        )",
        "INSERT INTO client_queue_new (client_id, entry_id)
         SELECT client_id, entry_id FROM client_queue",
        "DROP TABLE client_queue",
        "DROP TABLE clients",
        "ALTER TABLE clients_new RENAME TO clients",
        "ALTER TABLE client_queue_new RENAME TO client_queue",
        "CREATE UNIQUE INDEX clients_public_key_unique
         ON clients(public_key)
         WHERE public_key IS NOT NULL",
    ] {
        tx.execute_unprepared(ddl).await?;
    }

    let violations = tx.query_all(sql("PRAGMA foreign_key_check", [])).await?;

    if !violations.is_empty() {
        tx.rollback().await?;
        return Err(DbErr::Custom(
            "Device migration violates foreign keys".into(),
        ));
    }

    tx.commit().await?;

    Ok(())
}

pub(crate) async fn load_vault(db: &impl ConnectionTrait) -> ResultApi<(String, Vec<u8>)> {
    let row = db
        .query_one(sql("SELECT vault_id, public_key FROM vault", []))
        .await?
        .ok_or_else(not_found)?;

    Ok((row.try_get("", "vault_id")?, row.try_get("", "public_key")?))
}

pub(crate) fn sql(query: &str, values: impl IntoIterator<Item = Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Sqlite, query, values)
}
