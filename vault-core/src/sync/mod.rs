mod devices;
mod recovery;
mod remote;

use reqwest::Url;
use sea_orm::{ConnectionTrait, TransactionTrait};
use serde::Serialize;

use crate::{
    Error, Result, Vault,
    protocol::{AckItem, EntryUpdate, MAX_ENTRY_BYTES},
    storage::sql,
};
use remote::Remote;

#[derive(Serialize)]
pub struct SyncState {
    pub url: Option<String>,
    pub pending: i64,
}

impl Vault {
    pub async fn enable_sync(&self, url: &str) -> Result<()> {
        let _gate = self.sync_gate.lock().await;
        let remote = Remote::new(url)?;
        if let Some(current) = configured_url(&self.db).await? {
            return if current == remote.url.as_str() {
                Ok(())
            } else {
                Err(Error::SyncConfigured)
            };
        }
        check_existing_entry_sizes(&self.db).await?;
        remote.register(self, true).await?;
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;
        check_existing_entry_sizes(&tx).await?;
        store_url(&tx, &remote.url).await?;
        tx.execute_unprepared("INSERT OR IGNORE INTO outbox (entry_id) SELECT id FROM entries")
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn sync_state(&self) -> Result<SyncState> {
        let row = self
            .db
            .query_one(sql(
                "SELECT (SELECT url FROM sync_config) AS url,
                        (SELECT count(*) FROM outbox) AS pending",
                [],
            ))
            .await?
            .ok_or(Error::InvalidSnapshot)?;
        Ok(SyncState {
            url: row.try_get("", "url")?,
            pending: row.try_get("", "pending")?,
        })
    }

    pub async fn sync(&self) -> Result<SyncState> {
        let _gate = self.sync_gate.lock().await;
        if let Some(url) = configured_url(&self.db).await? {
            let remote = Remote::new(&url)?;

            let registration = remote.register(self, false).await?;

            if registration.status != crate::protocol::DeviceStatus::Approved {
                return Err(Error::DevicePending);
            }

            let pending = self.load_outbox().await?;
            let reply = remote.sync(self, pending.clone()).await?;
            self.validate_updates(&reply.updates)?;
            let acks = self.commit_sync(&pending, &reply.updates).await?;
            if !acks.is_empty() {
                remote.ack(self, acks).await?;
            }
        }
        self.sync_state().await
    }

    async fn load_outbox(&self) -> Result<Vec<EntryUpdate>> {
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;

        let rows = tx
            .query_all(sql("SELECT entry_id FROM outbox ORDER BY entry_id", []))
            .await?;

        let mut updates = Vec::new();

        for row in rows {
            let id: String = row.try_get("", "entry_id")?;

            for update in crate::conflicts::load_versions(&tx, &id).await? {
                if !update.valid() {
                    return Err(Error::InvalidSnapshot);
                }

                updates.push(update);
            }
        }

        tx.commit().await?;
        Ok(updates)
    }

    pub(super) fn validate_updates(&self, updates: &[EntryUpdate]) -> Result<()> {
        for update in updates {
            if !update.valid() {
                return Err(Error::InvalidSnapshot);
            }
            if let Some(value) = &update.value {
                self.decode_value(&update.id, value)?;
            }
        }
        Ok(())
    }

    async fn commit_sync(
        &self,
        sent: &[EntryUpdate],
        received: &[EntryUpdate],
    ) -> Result<Vec<AckItem>> {
        let tx = self.db.begin().await?;
        self.check_local_vault(&tx).await?;

        // Clear only entries whose complete local state was sent.
        let ids: std::collections::BTreeSet<&str> =
            sent.iter().map(|item| item.id.as_str()).collect();

        for id in ids {
            let current = crate::conflicts::load_versions(&tx, id).await?;

            let sent_versions: Vec<&EntryUpdate> =
                sent.iter().filter(|item| item.id == id).collect();

            let unchanged = current.len() == sent_versions.len()
                && current
                    .iter()
                    .all(|version| sent_versions.contains(&version));

            if unchanged {
                tx.execute(sql("DELETE FROM outbox WHERE entry_id = ?", [id.into()]))
                    .await?;
            }
        }

        // Merge every received version without discarding local edits.
        let mut acks = Vec::with_capacity(received.len());

        for update in received {
            crate::conflicts::merge_and_store(&tx, update.clone())
                .await
                .map_err(|error| match error {
                    crate::conflicts::MergeError::VersionConflict => Error::InvalidSnapshot,
                    crate::conflicts::MergeError::Database(err) => Error::Database(err),
                })?;

            acks.push(AckItem {
                version_vector: update.version_vector.clone(),
                id: update.id.clone(),
                updated_at: update.updated_at,
                updated_by: update.updated_by.clone(),
            });
        }

        tx.commit().await?;
        Ok(acks)
    }
}

async fn check_existing_entry_sizes(db: &impl ConnectionTrait) -> Result<()> {
    if db
        .query_one(sql(
            "SELECT 1 FROM entries WHERE envelope IS NOT NULL AND length(envelope) > ? LIMIT 1",
            [(MAX_ENTRY_BYTES as i64).into()],
        ))
        .await?
        .is_some()
    {
        return Err(Error::EntryTooLarge);
    }
    Ok(())
}

async fn configured_url(db: &impl ConnectionTrait) -> Result<Option<String>> {
    db.query_one(sql("SELECT url FROM sync_config", []))
        .await?
        .map(|row| row.try_get("", "url").map_err(Error::from))
        .transpose()
}

pub(super) async fn store_url(db: &impl ConnectionTrait, url: &Url) -> Result<()> {
    db.execute(sql(
        "INSERT INTO sync_config VALUES (1, ?) ON CONFLICT(singleton) DO UPDATE SET url = excluded.url",
        [url.as_str().into()],
    ))
    .await?;
    Ok(())
}
