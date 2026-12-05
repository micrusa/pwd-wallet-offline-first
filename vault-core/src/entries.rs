use std::time::{SystemTime, UNIX_EPOCH};

use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error, Result, Vault, crypto,
    protocol::{Ciphertext, MAX_ENTRY_BYTES},
    storage::sql,
    vault::check_format,
    version_vector::VersionVector,
};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntryFields {
    pub title: String,
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub username: String,
}

#[derive(Serialize)]
pub struct EditableEntry {
    pub fields: EntryFields,
    pub version: String,
}

impl Vault {
    pub async fn list(&self) -> Result<Vec<EntrySummary>> {
        let mut entries = Vec::new();
        for row in self
            .db
            .query_all(sql(
                "SELECT id, format, envelope FROM entries WHERE envelope IS NOT NULL",
                [],
            ))
            .await?
        {
            let id: String = row.try_get("", "id")?;
            let fields = self.decode(&id, &row)?;
            entries.push(EntrySummary {
                id,
                title: fields.title.clone(),
                username: fields.username.clone(),
            });
        }
        entries.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then(a.title.cmp(&b.title))
                .then(a.id.cmp(&b.id))
        });
        Ok(entries)
    }

    pub async fn get(&self, id: &str) -> Result<EntryFields> {
        Ok(self.editable(id).await?.fields)
    }

    pub async fn editable(&self, id: &str) -> Result<EditableEntry> {
        let row = self
            .db
            .query_one(sql(
                "SELECT format, envelope FROM entries WHERE id = ? AND envelope IS NOT NULL",
                [id.into()],
            ))
            .await?
            .ok_or(Error::EntryMissing)?;
        let ciphertext = ciphertext_from_row(&row)?;
        Ok(EditableEntry {
            version: entry_version(&ciphertext.envelope),
            fields: self.decode_value(id, &ciphertext)?,
        })
    }

    pub async fn add(&self, fields: &EntryFields) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let envelope = self.encode(&id, fields)?;
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;
        check_sync_size(&tx, envelope.len()).await?;
        let ts = now_ms();
        let mut vector = VersionVector::default();
        vector.increment(&self.client_id);
        let vector_json = serde_json::to_string(&vector)?;

        tx.execute(sql(
            "INSERT INTO entries (id, updated_at, updated_by, format, envelope, version_vector)
             VALUES (?, ?, ?, ?, ?, ?)",
            [
                id.clone().into(),
                ts.into(),
                self.client_id.as_str().into(),
                crypto::FORMAT.into(),
                envelope.into(),
                vector_json.into(),
            ],
        ))
        .await?;
        queue(&tx, &id).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn update(&self, id: &str, fields: &EntryFields) -> Result<()> {
        self.update_checked(id, fields, None).await
    }

    pub async fn update_checked(
        &self,
        id: &str,
        fields: &EntryFields,
        version: Option<&str>,
    ) -> Result<()> {
        let envelope = self.encode(id, fields)?;
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;
        check_sync_size(&tx, envelope.len()).await?;
        check_entry_version(&tx, id, version).await?;
        let ts = next_timestamp(&tx, id).await?;
        let vector_json = next_version_vector(&tx, id, &self.client_id).await?;
        let result = tx
            .execute(sql(
                "UPDATE entries SET updated_at = ?, updated_by = ?, format = ?, envelope = ?, version_vector = ?
                 WHERE id = ? AND envelope IS NOT NULL",
                [
                    ts.into(),
                    self.client_id.as_str().into(),
                    crypto::FORMAT.into(),
                    envelope.into(),
                    vector_json.into(),
                    id.into(),
                ],
            ))
            .await?;
        require_entry(result)?;
        queue(&tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete(&self, id: &str) -> Result<()> {
        self.delete_checked(id, None).await
    }

    pub async fn delete_checked(&self, id: &str, version: Option<&str>) -> Result<()> {
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;
        check_entry_version(&tx, id, version).await?;
        let ts = next_timestamp(&tx, id).await?;
        let vector_json = next_version_vector(&tx, id, &self.client_id).await?;
        let result = tx
            .execute(sql(
                "UPDATE entries SET updated_at = ?, updated_by = ?, format = NULL, envelope = NULL, version_vector = ?
                 WHERE id = ? AND envelope IS NOT NULL",
                [
                    ts.into(),
                    self.client_id.as_str().into(),
                    vector_json.into(),
                    id.into(),
                ],
            ))
            .await?;
        require_entry(result)?;
        queue(&tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    fn encode(&self, id: &str, fields: &EntryFields) -> Result<Vec<u8>> {
        if fields.title.trim().is_empty() || fields.password.is_empty() {
            return Err(Error::InvalidEntry);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(fields)?);
        crypto::seal(&self.key, &self.entry_aad(id), &bytes)
    }

    fn decode(&self, id: &str, row: &sea_orm::QueryResult) -> Result<EntryFields> {
        self.decode_value(id, &ciphertext_from_row(row)?)
    }

    pub(crate) fn decode_value(&self, id: &str, value: &Ciphertext) -> Result<EntryFields> {
        check_format(value.format)?;
        let bytes = crypto::open(&self.key, &self.entry_aad(id), &value.envelope)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn entry_aad(&self, id: &str) -> Vec<u8> {
        format!("pwdwallet/v1/entry/{}/{id}", self.header.vault_id).into_bytes()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1)
        .max(1)
}

async fn next_timestamp(db: &impl ConnectionTrait, id: &str) -> Result<i64> {
    let existing = db
        .query_one(sql(
            "SELECT updated_at FROM entries WHERE id = ?",
            [id.into()],
        ))
        .await?
        .map(|row| row.try_get::<i64>("", "updated_at"))
        .transpose()?
        .unwrap_or(0);
    Ok(now_ms().max(existing + 1))
}

fn ciphertext_from_row(row: &sea_orm::QueryResult) -> Result<Ciphertext> {
    Ok(Ciphertext {
        format: row.try_get("", "format")?,
        envelope: row.try_get("", "envelope")?,
    })
}

fn entry_version(envelope: &[u8]) -> String {
    format!("{:x}", Sha256::digest(envelope))
}

async fn check_sync_size(db: &impl ConnectionTrait, size: usize) -> Result<()> {
    if size > MAX_ENTRY_BYTES
        && db
            .query_one(sql("SELECT 1 FROM sync_config", []))
            .await?
            .is_some()
    {
        return Err(Error::EntryTooLarge);
    }
    Ok(())
}

async fn check_entry_version(
    db: &impl ConnectionTrait,
    id: &str,
    version: Option<&str>,
) -> Result<()> {
    if let Some(version) = version {
        let row = db
            .query_one(sql(
                "SELECT envelope FROM entries WHERE id = ? AND envelope IS NOT NULL",
                [id.into()],
            ))
            .await?
            .ok_or(Error::EntryChanged)?;
        let envelope: Vec<u8> = row.try_get("", "envelope")?;
        if entry_version(&envelope) != version {
            return Err(Error::EntryChanged);
        }
    }
    Ok(())
}

async fn queue(db: &impl ConnectionTrait, id: &str) -> Result<()> {
    db.execute(sql(
        "INSERT OR IGNORE INTO outbox (entry_id) VALUES (?)",
        [id.into()],
    ))
    .await?;
    Ok(())
}

fn require_entry(result: sea_orm::ExecResult) -> Result<()> {
    if result.rows_affected() == 0 {
        return Err(Error::EntryMissing);
    }
    Ok(())
}

async fn next_version_vector(
    db: &impl ConnectionTrait,
    id: &str,
    device_id: &str,
) -> Result<String> {
    let row = db
        .query_one(sql(
            "SELECT version_vector FROM entries WHERE id = ?",
            [id.into()],
        ))
        .await?
        .ok_or(Error::EntryMissing)?;

    let json: String = row.try_get("", "version_vector")?;
    let mut vector: VersionVector = serde_json::from_str(&json)?;

    vector.increment(device_id);

    Ok(serde_json::to_string(&vector)?)
}
