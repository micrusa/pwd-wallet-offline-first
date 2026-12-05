use std::path::Path;

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, SqlxSqliteConnector, Statement,
    TransactionTrait, Value,
    sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

use crate::{Error, Result, protocol::Header};

pub struct VaultStore {
    pub(crate) db: DatabaseConnection,
}

impl VaultStore {
    pub async fn open(path: &Path) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .pragma("secure_delete", "ON")
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(|error| DbErr::Conn(sea_orm::RuntimeErr::SqlxError(error)))?;
        let db = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool);
        let tx = db.begin().await?;
        for ddl in [
            "CREATE TABLE IF NOT EXISTS vault_header (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                vault_id TEXT NOT NULL,
                client_id TEXT NOT NULL,
                format INTEGER NOT NULL,
                salt BLOB NOT NULL,
                wrapped_secret BLOB NOT NULL,
                public_key BLOB NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS device_identity (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                public_key BLOB NOT NULL,
                wrapped_private_key BLOB NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS entries (
                id TEXT PRIMARY KEY NOT NULL,
                updated_at INTEGER NOT NULL,
                updated_by TEXT NOT NULL,
                format INTEGER,
                envelope BLOB
            )",
            "CREATE TABLE IF NOT EXISTS sync_config (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                url TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS outbox (
                entry_id TEXT PRIMARY KEY NOT NULL
            )",
        ] {
            tx.execute_unprepared(ddl).await?;
        }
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
        Ok(Self { db })
    }

    pub async fn close(self) -> Result<()> {
        self.db.close().await?;
        Ok(())
    }

    pub async fn exists(&self) -> Result<bool> {
        Ok(self
            .db
            .query_one(sql("SELECT 1 FROM vault_header", []))
            .await?
            .is_some())
    }

    /// Remove this device's vault and sync state without syncing any deletions.
    pub async fn delete_local(&self) -> Result<()> {
        let tx = self.db.begin().await?;
        for statement in [
            "DELETE FROM outbox",
            "DELETE FROM sync_config",
            "DELETE FROM entry_conflicts",
            "DELETE FROM entries",
            "DELETE FROM device_identity",
            "DELETE FROM vault_header",
        ] {
            tx.execute_unprepared(statement).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

pub(crate) async fn insert_header(
    db: &impl ConnectionTrait,
    header: &Header,
    client_id: &str,
    public_key: &[u8],
) -> Result<()> {
    let result = db
        .execute(sql(
            "INSERT INTO vault_header VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(singleton) DO NOTHING",
            [
                header.vault_id.as_str().into(),
                client_id.into(),
                header.format.into(),
                header.salt.clone().into(),
                header.wrapped_secret.clone().into(),
                public_key.to_vec().into(),
            ],
        ))
        .await?;
    if result.rows_affected() == 0 {
        return Err(Error::AlreadyExists);
    }
    Ok(())
}

#[cfg(feature = "sync")]
pub(crate) async fn replace_header(db: &impl ConnectionTrait, header: &Header) -> Result<()> {
    let result = db
        .execute(sql(
            "UPDATE vault_header SET format = ?, salt = ?, wrapped_secret = ? WHERE vault_id = ?",
            [
                header.format.into(),
                header.salt.clone().into(),
                header.wrapped_secret.clone().into(),
                header.vault_id.as_str().into(),
            ],
        ))
        .await?;
    if result.rows_affected() != 1 {
        return Err(Error::NotInitialized);
    }
    Ok(())
}

pub(crate) fn sql(query: &str, values: impl IntoIterator<Item = Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Sqlite, query, values)
}

#[cfg(feature = "sync")]
pub(crate) async fn load_or_create_device_signer(
    db: &impl ConnectionTrait,
    secret: &[u8],
    client_id: &str,
) -> Result<ed25519_dalek::SigningKey> {
    use crate::crypto;

    let signer = crypto::generate_device_signing_key()?;

    let public_key = signer.verifying_key().to_bytes();

    let wrapped = crypto::wrap_device_signing_key(secret, client_id, &signer)?;

    db.execute(sql(
        "INSERT INTO device_identity
         (singleton, public_key, wrapped_private_key)
         VALUES (1, ?, ?)
         ON CONFLICT(singleton) DO NOTHING",
        [public_key.to_vec().into(), wrapped.into()],
    ))
    .await?;

    let row = db
        .query_one(sql(
            "SELECT public_key, wrapped_private_key
             FROM device_identity WHERE singleton = 1",
            [],
        ))
        .await?
        .ok_or(Error::Crypto)?;

    let stored_public: Vec<u8> = row.try_get("", "public_key")?;

    let wrapped: Vec<u8> = row.try_get("", "wrapped_private_key")?;

    let signer = crypto::unwrap_device_signing_key(secret, client_id, &wrapped)?;

    if stored_public.as_slice() != signer.verifying_key().to_bytes().as_slice() {
        return Err(Error::Crypto);
    }

    Ok(signer)
}
