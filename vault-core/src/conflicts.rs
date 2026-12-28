use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement};

use crate::{
    protocol::{Ciphertext, EntryUpdate},
    version_vector::{CausalOrder, MergeDecision, merge_decision},
};

#[derive(Debug, thiserror::Error)]
pub enum MergeError {
    #[error("Different contents for identical version vector")]
    VersionConflict,
    #[error(transparent)]
    Database(#[from] DbErr),
}

pub async fn load_versions(db: &impl ConnectionTrait, id: &str) -> Result<Vec<EntryUpdate>, DbErr> {
    let rows = db
        .query_all(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT id, updated_at, updated_by, format,
                envelope, version_vector
         FROM entries WHERE id = ?
         UNION ALL
         SELECT entry_id AS id, updated_at, updated_by,
                format, envelope, version_vector
         FROM entry_conflicts WHERE entry_id = ?",
            [id.into(), id.into()],
        ))
        .await?;

    let mut versions = Vec::new();

    for row in rows {
        let envelope: Option<Vec<u8>> = row.try_get("", "envelope")?;

        let value = match envelope {
            Some(envelope) => Some(Ciphertext {
                format: row.try_get("", "format")?,
                envelope,
            }),
            None => None,
        };

        let json: String = row.try_get("", "version_vector")?;

        versions.push(EntryUpdate {
            id: row.try_get("", "id")?,
            updated_at: row.try_get("", "updated_at")?,
            updated_by: row.try_get("", "updated_by")?,
            version_vector: serde_json::from_str(&json)
                .map_err(|e| DbErr::Custom(e.to_string()))?,
            value,
        });
    }

    Ok(versions)
}

pub fn merge_versions(
    mut existing: Vec<EntryUpdate>,
    incoming: EntryUpdate,
) -> Result<Option<Vec<EntryUpdate>>, MergeError> {
    for current in &existing {
        if incoming.version_vector.compare(&current.version_vector) == CausalOrder::Equal {
            if current != &incoming {
                return Err(MergeError::VersionConflict);
            }

            return Ok(None);
        }
    }

    let vectors = existing
        .iter()
        .map(|v| v.version_vector.clone())
        .collect::<Vec<_>>();

    match merge_decision(&incoming.version_vector, &vectors) {
        MergeDecision::Ignore => Ok(None),

        MergeDecision::Accept { superseded } => {
            for index in superseded.into_iter().rev() {
                existing.remove(index);
            }

            existing.push(incoming);

            // Deterministic primary version.
            // Prefer a visible entry over a tombstone.
            existing.sort_by(|a, b| {
                b.value
                    .is_some()
                    .cmp(&a.value.is_some())
                    .then(b.updated_at.cmp(&a.updated_at))
                    .then(b.updated_by.cmp(&a.updated_by))
                    .then(b.version_vector.0.cmp(&a.version_vector.0))
            });

            Ok(Some(existing))
        }
    }
}

/// Stores the current maximal versions of an entry.
/// The caller must provide a database transaction.
pub async fn store_versions(
    db: &impl ConnectionTrait,
    versions: &[EntryUpdate],
) -> Result<(), DbErr> {
    let primary = versions
        .first()
        .ok_or_else(|| DbErr::Custom("Cannot store empty version set".into()))?;

    let format = primary.value.as_ref().map(|v| v.format);
    let envelope = primary.value.as_ref().map(|v| v.envelope.clone());

    let vector =
        serde_json::to_string(&primary.version_vector).map_err(|e| DbErr::Custom(e.to_string()))?;

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO entries
         (id, updated_at, updated_by, format, envelope, version_vector)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
             updated_at = excluded.updated_at,
             updated_by = excluded.updated_by,
             format = excluded.format,
             envelope = excluded.envelope,
             version_vector = excluded.version_vector",
        [
            primary.id.as_str().into(),
            primary.updated_at.into(),
            primary.updated_by.as_str().into(),
            format.into(),
            envelope.into(),
            vector.into(),
        ],
    ))
    .await?;

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "DELETE FROM entry_conflicts WHERE entry_id = ?",
        [primary.id.as_str().into()],
    ))
    .await?;

    for version in versions.iter().skip(1) {
        let format = version.value.as_ref().map(|v| v.format);
        let envelope = version.value.as_ref().map(|v| v.envelope.clone());

        let vector = serde_json::to_string(&version.version_vector)
            .map_err(|e| DbErr::Custom(e.to_string()))?;

        db.execute(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO entry_conflicts
             (entry_id, version_vector, updated_at,
              updated_by, format, envelope)
             VALUES (?, ?, ?, ?, ?, ?)",
            [
                version.id.as_str().into(),
                vector.into(),
                version.updated_at.into(),
                version.updated_by.as_str().into(),
                format.into(),
                envelope.into(),
            ],
        ))
        .await?;
    }

    Ok(())
}

/// Merges an incoming version into the stored version set.
/// Returns true if the stored state changed.
/// Must be called inside a database transaction.
pub async fn merge_and_store(
    db: &impl ConnectionTrait,
    incoming: EntryUpdate,
) -> Result<bool, MergeError> {
    let existing = load_versions(db, &incoming.id).await?;

    match merge_versions(existing, incoming)? {
        Some(versions) => {
            store_versions(db, &versions).await?;
            Ok(true)
        }
        None => Ok(false),
    }
}
