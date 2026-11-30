use axum::{Json, extract::State, http::StatusCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, QueryResult, TransactionTrait};
use vault_core::protocol::{
    AckRequest, Ciphertext, EntryUpdate, SnapshotReply, SnapshotRequest, SyncReply, SyncRequest,
    ack_message, lww_wins, snapshot_message, sync_message,
};

use crate::{
    auth::{consume_challenge, verify},
    database::{load_vault, sql},
    error::{ResultApi, bad_request, conflict},
};

pub(crate) async fn snapshot(
    State(db): State<DatabaseConnection>,
    Json(request): Json<SnapshotRequest>,
) -> ResultApi<Json<SnapshotReply>> {
    if request.client_id.is_empty() || request.vault_id.is_empty() {
        return Err(bad_request());
    }
    let tx = db.begin().await?;
    let (vault_id, public_key) = load_vault(&tx).await?;
    if request.vault_id != vault_id {
        return Err(conflict("The server contains a different vault"));
    }
    verify(
        &public_key,
        &snapshot_message(&vault_id, &request.client_id, &request.nonce)?,
        &request.signature,
    )?;
    consume_challenge(&tx, &request.nonce).await?;

    // Register client or update its last seen timestamp.
    tx.execute(sql(
        "INSERT INTO clients (client_id, last_seen)
         VALUES (?, unixepoch())
         ON CONFLICT(client_id) DO UPDATE SET
             last_seen = excluded.last_seen",
        [request.client_id.as_str().into()],
    ))
    .await?;

    tx.execute(sql(
        "DELETE FROM client_queue WHERE client_id = ?",
        [request.client_id.as_str().into()],
    ))
    .await?;

    let rows = tx
        .query_all(sql(
            "SELECT id, updated_at, updated_by, format, envelope FROM entries",
            [],
        ))
        .await?;
    let entries = rows
        .into_iter()
        .map(entry_from_row)
        .collect::<Result<Vec<_>, DbErr>>()?;
    tx.commit().await?;
    Ok(Json(SnapshotReply { entries }))
}

pub(crate) async fn sync(
    State(db): State<DatabaseConnection>,
    Json(request): Json<SyncRequest>,
) -> ResultApi<Json<SyncReply>> {
    if request.client_id.is_empty()
        || request.vault_id.is_empty()
        || request.updates.iter().any(|u| !u.valid())
    {
        return Err(bad_request());
    }
    let tx = db.begin().await?;
    let (vault_id, public_key) = load_vault(&tx).await?;
    if request.vault_id != vault_id {
        return Err(conflict("The server contains a different vault"));
    }
    verify(
        &public_key,
        &sync_message(
            &vault_id,
            &request.client_id,
            &request.nonce,
            &request.updates,
        )?,
        &request.signature,
    )?;
    consume_challenge(&tx, &request.nonce).await?;

    // Register client or update its last seen timestamp.
    tx.execute(sql(
        "INSERT INTO clients (client_id, last_seen)
         VALUES (?, unixepoch())
         ON CONFLICT(client_id) DO UPDATE SET
             last_seen = excluded.last_seen",
        [request.client_id.as_str().into()],
    ))
    .await?;

    for update in request.updates {
        apply_update(&tx, &request.client_id, update).await?;
    }

    let rows = tx
        .query_all(sql(
            "SELECT e.id, e.updated_at, e.updated_by, e.format, e.envelope
             FROM client_queue q JOIN entries e ON e.id = q.entry_id
             WHERE q.client_id = ?
             ORDER BY e.updated_at, e.id",
            [request.client_id.as_str().into()],
        ))
        .await?;
    let updates = rows
        .into_iter()
        .map(entry_from_row)
        .collect::<Result<Vec<_>, DbErr>>()?;
    tx.commit().await?;
    Ok(Json(SyncReply { updates }))
}

pub(crate) async fn ack(
    State(db): State<DatabaseConnection>,
    Json(request): Json<AckRequest>,
) -> ResultApi<StatusCode> {
    if request.client_id.is_empty() || request.acks.iter().any(|a| !a.valid()) {
        return Err(bad_request());
    }
    let tx = db.begin().await?;
    let (vault_id, public_key) = load_vault(&tx).await?;
    verify(
        &public_key,
        &ack_message(&vault_id, &request.client_id, &request.nonce, &request.acks)?,
        &request.signature,
    )?;
    consume_challenge(&tx, &request.nonce).await?;

    // Update the last seen timestamp of the acknowledging client.
    tx.execute(sql(
        "UPDATE clients
         SET last_seen = unixepoch()
         WHERE client_id = ?",
        [request.client_id.as_str().into()],
    ))
    .await?;

    for ack in request.acks {
        // Only remove from queue if the server doesn't have an even newer version.
        tx.execute(sql(
            "DELETE FROM client_queue
             WHERE client_id = ? AND entry_id = ?
             AND EXISTS (
                 SELECT 1 FROM entries
                 WHERE id = ?
                   AND (updated_at < ? OR (updated_at = ? AND updated_by <= ?))
             )",
            [
                request.client_id.as_str().into(),
                ack.id.as_str().into(),
                ack.id.as_str().into(),
                ack.updated_at.into(),
                ack.updated_at.into(),
                ack.updated_by.as_str().into(),
            ],
        ))
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn apply_update(
    db: &impl ConnectionTrait,
    sender_id: &str,
    update: EntryUpdate,
) -> ResultApi<()> {
    let existing = db
        .query_one(sql(
            "SELECT updated_at, updated_by FROM entries WHERE id = ?",
            [update.id.as_str().into()],
        ))
        .await?;

    let wins = match existing {
        None => true,
        Some(row) => {
            let current_at: i64 = row.try_get("", "updated_at")?;
            let current_by: String = row.try_get("", "updated_by")?;
            if current_at == update.updated_at && current_by == update.updated_by {
                // Idempotent retry of the exact same update: nothing to do.
                return Ok(());
            }
            lww_wins(
                update.updated_at,
                &update.updated_by,
                current_at,
                &current_by,
            )
        }
    };

    if wins {
        let format = update.value.as_ref().map(|v| v.format);
        let envelope = update.value.map(|v| v.envelope);
        db.execute(sql(
            "INSERT INTO entries (id, updated_at, updated_by, format, envelope)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               updated_at = excluded.updated_at,
               updated_by = excluded.updated_by,
               format = excluded.format,
               envelope = excluded.envelope",
            [
                update.id.as_str().into(),
                update.updated_at.into(),
                update.updated_by.as_str().into(),
                format.into(),
                envelope.into(),
            ],
        ))
        .await?;
        // Sender already has this winning version; remove from sender's queue.
        db.execute(sql(
            "DELETE FROM client_queue WHERE client_id = ? AND entry_id = ?",
            [sender_id.into(), update.id.as_str().into()],
        ))
        .await?;
        // Enqueue for all other registered clients.
        db.execute(sql(
            "INSERT OR IGNORE INTO client_queue (client_id, entry_id)
             SELECT client_id, ? FROM clients WHERE client_id != ?",
            [update.id.as_str().into(), sender_id.into()],
        ))
        .await?;
    } else {
        // Server's version is newer; ensure the sender receives it in this reply.
        db.execute(sql(
            "INSERT OR IGNORE INTO client_queue (client_id, entry_id) VALUES (?, ?)",
            [sender_id.into(), update.id.as_str().into()],
        ))
        .await?;
    }
    Ok(())
}

fn entry_from_row(row: QueryResult) -> Result<EntryUpdate, DbErr> {
    let envelope: Option<Vec<u8>> = row.try_get("", "envelope")?;
    let value = envelope
        .map(|envelope| {
            Ok::<_, DbErr>(Ciphertext {
                format: row.try_get("", "format")?,
                envelope,
            })
        })
        .transpose()?;
    Ok(EntryUpdate {
        id: row.try_get("", "id")?,
        updated_at: row.try_get("", "updated_at")?,
        updated_by: row.try_get("", "updated_by")?,
        value,
    })
}
