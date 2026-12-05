use axum::{Json, extract::State, http::StatusCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, QueryResult, TransactionTrait};
use vault_core::protocol::{
    AckRequest, Ciphertext, EntryUpdate, SnapshotReply, SnapshotRequest, SyncReply, SyncRequest,
    ack_message, snapshot_message, sync_message,
};

use crate::{
    accounts::register_client,
    auth::{authenticate_device, consume_challenge, verify},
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

    register_client(&tx, &request.client_id).await?;

    tx.execute(sql(
        "DELETE FROM client_queue WHERE client_id = ?",
        [request.client_id.as_str().into()],
    ))
    .await?;

    let rows = tx
        .query_all(sql(
            "SELECT id, updated_at, updated_by, format, envelope, version_vector FROM entries",
            [],
        ))
        .await?;

    let mut entries = Vec::new();

    for row in rows {
        let id: String = row.try_get("", "id")?;

        entries.extend(vault_core::conflicts::load_versions(&tx, &id).await?);
    }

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

    // New or previously removed clients receive the full current state.
    // Existing clients retain their pending queues.
    register_client(&tx, &request.client_id).await?;

    for update in request.updates {
        apply_update(&tx, &request.client_id, update).await?;
    }

    let rows = tx
        .query_all(sql(
            "SELECT e.id, e.updated_at, e.updated_by, e.format, e.envelope, e.version_vector
             FROM client_queue q JOIN entries e ON e.id = q.entry_id
             WHERE q.client_id = ?
             ORDER BY e.updated_at, e.id",
            [request.client_id.as_str().into()],
        ))
        .await?;

    let mut updates = Vec::new();

    for row in rows {
        let id: String = row.try_get("", "id")?;

        updates.extend(vault_core::conflicts::load_versions(&tx, &id).await?);
    }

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
    let id = update.id.clone();

    let changed = vault_core::conflicts::merge_and_store(db, update).await?;

    if changed {
        db.execute(sql(
            "INSERT OR IGNORE INTO client_queue (client_id, entry_id)
             SELECT client_id, ? FROM clients
             WHERE status = 'approved'",
            [id.as_str().into()],
        ))
        .await?;
    }

    // Return the complete current version set to the sender.
    db.execute(sql(
        "INSERT OR IGNORE INTO client_queue (client_id, entry_id)
         VALUES (?, ?)",
        [sender_id.into(), id.as_str().into()],
    ))
    .await?;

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
        version_vector: serde_json::from_str(&row.try_get::<String>("", "version_vector")?)
            .map_err(|error| DbErr::Custom(error.to_string()))?,
        id: row.try_get("", "id")?,
        updated_at: row.try_get("", "updated_at")?,
        updated_by: row.try_get("", "updated_by")?,
        value,
    })
}

// Individual device authentication.

pub(crate) async fn secure_snapshot(
    State(db): State<DatabaseConnection>,
    Json(request): Json<SnapshotRequest>,
) -> ResultApi<Json<SnapshotReply>> {
    if request.client_id.is_empty() || request.vault_id.is_empty() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;
    let message = snapshot_message(&request.vault_id, &request.client_id, &request.nonce)?;

    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        false,
    )
    .await?;

    let rows = tx
        .query_all(sql(
            "SELECT id, updated_at, updated_by, format, envelope, version_vector FROM entries",
            [],
        ))
        .await?;

    let mut entries = Vec::new();

    for row in rows {
        let id: String = row.try_get("", "id")?;

        entries.extend(vault_core::conflicts::load_versions(&tx, &id).await?);
    }

    tx.commit().await?;

    Ok(Json(SnapshotReply { entries }))
}

pub(crate) async fn secure_sync(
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
    let message = sync_message(
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.updates,
    )?;

    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        false,
    )
    .await?;

    for update in request.updates {
        apply_update(&tx, &request.client_id, update).await?;
    }

    let rows = tx
        .query_all(sql(
            "SELECT e.id, e.updated_at, e.updated_by, e.format, e.envelope, e.version_vector
             FROM client_queue q JOIN entries e ON e.id = q.entry_id
             WHERE q.client_id = ?
             ORDER BY e.updated_at, e.id",
            [request.client_id.as_str().into()],
        ))
        .await?;

    let mut updates = Vec::new();

    for row in rows {
        let id: String = row.try_get("", "id")?;

        updates.extend(vault_core::conflicts::load_versions(&tx, &id).await?);
    }

    tx.commit().await?;

    Ok(Json(SyncReply { updates }))
}

pub(crate) async fn secure_ack(
    State(db): State<DatabaseConnection>,
    Json(request): Json<AckRequest>,
) -> ResultApi<StatusCode> {
    if request.client_id.is_empty() || request.acks.iter().any(|a| !a.valid()) {
        return Err(bad_request());
    }

    let tx = db.begin().await?;
    let (vault_id, _) = load_vault(&tx).await?;

    let message = ack_message(&vault_id, &request.client_id, &request.nonce, &request.acks)?;

    authenticate_device(
        &tx,
        &vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        false,
    )
    .await?;

    let ids: std::collections::BTreeSet<&str> =
        request.acks.iter().map(|ack| ack.id.as_str()).collect();

    for id in ids {
        let versions = vault_core::conflicts::load_versions(&tx, id).await?;

        let fully_acknowledged = !versions.is_empty()
            && versions.iter().all(|version| {
                request.acks.iter().any(|ack| {
                    ack.id == version.id
                        && ack.version_vector == version.version_vector
                        && ack.updated_at == version.updated_at
                        && ack.updated_by == version.updated_by
                })
            });

        if fully_acknowledged {
            tx.execute(sql(
                "DELETE FROM client_queue
                 WHERE client_id = ? AND entry_id = ?",
                [request.client_id.as_str().into(), id.into()],
            ))
            .await?;
        }
    }

    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod secure_replication_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    const DEVICE: &str = "22222222-2222-4222-8222-222222222222";

    async fn nonce(db: &DatabaseConnection) -> [u8; 32] {
        crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce
    }

    async fn check_access(status: &str, role: &str, signing_seed: u8, allowed: bool) {
        let dir = tempfile::tempdir().unwrap();

        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let account = SigningKey::from_bytes(&[7; 32]);
        let device = SigningKey::from_bytes(&[10; 32]);

        db.execute(sql(
            "INSERT INTO vault
             (singleton, vault_id, public_key)
             VALUES (1, ?, ?)",
            [
                VAULT.into(),
                account.verifying_key().to_bytes().to_vec().into(),
            ],
        ))
        .await
        .unwrap();

        if status != "unknown" {
            let public_key = if status == "legacy" {
                None
            } else {
                Some(device.verifying_key().to_bytes().to_vec())
            };

            db.execute(sql(
                "INSERT INTO clients
                 (client_id, public_key, status, role)
                 VALUES (?, ?, ?, ?)",
                [DEVICE.into(), public_key.into(), status.into(), role.into()],
            ))
            .await
            .unwrap();
        }

        let signer = SigningKey::from_bytes(&[signing_seed; 32]);

        // Snapshot authentication.
        let n = nonce(&db).await;

        let message = snapshot_message(VAULT, DEVICE, &n).unwrap();

        let snapshot = secure_snapshot(
            State(db.clone()),
            Json(SnapshotRequest {
                vault_id: VAULT.into(),
                client_id: DEVICE.into(),
                nonce: n,
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await;

        if allowed {
            assert!(snapshot.is_ok());
        } else {
            assert_eq!(snapshot.err().unwrap().0, StatusCode::UNAUTHORIZED);
        }

        // Sync authentication.
        let n = nonce(&db).await;

        let message = sync_message(VAULT, DEVICE, &n, &[]).unwrap();

        let sync = secure_sync(
            State(db.clone()),
            Json(SyncRequest {
                vault_id: VAULT.into(),
                client_id: DEVICE.into(),
                nonce: n,
                updates: vec![],
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await;

        if allowed {
            assert!(sync.is_ok());
        } else {
            assert_eq!(sync.err().unwrap().0, StatusCode::UNAUTHORIZED);
        }

        // Ack authentication.
        let n = nonce(&db).await;

        let message = ack_message(VAULT, DEVICE, &n, &[]).unwrap();

        let ack = secure_ack(
            State(db.clone()),
            Json(AckRequest {
                client_id: DEVICE.into(),
                nonce: n,
                acks: vec![],
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await;

        if allowed {
            assert_eq!(ack.ok().unwrap(), StatusCode::NO_CONTENT);
        } else {
            assert_eq!(ack.err().unwrap().0, StatusCode::UNAUTHORIZED);
        }

        // Rejected requests must not register new devices.
        let count: i64 = db
            .query_one(sql("SELECT count(*) AS c FROM clients", []))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "c")
            .unwrap();

        assert_eq!(count, if status == "unknown" { 0 } else { 1 });
    }

    #[tokio::test]
    async fn approved_owner_can_synchronize() {
        check_access("approved", "owner", 10, true).await;
    }

    #[tokio::test]
    async fn approved_member_can_synchronize() {
        check_access("approved", "member", 10, true).await;
    }

    #[tokio::test]
    async fn pending_device_cannot_synchronize() {
        check_access("pending", "member", 10, false).await;
    }

    #[tokio::test]
    async fn removed_device_cannot_synchronize() {
        check_access("removed", "member", 10, false).await;
    }

    #[tokio::test]
    async fn revoked_device_cannot_synchronize() {
        check_access("revoked", "member", 10, false).await;
    }

    #[tokio::test]
    async fn legacy_device_cannot_synchronize() {
        check_access("legacy", "member", 10, false).await;
    }

    #[tokio::test]
    async fn unknown_device_cannot_synchronize() {
        check_access("unknown", "member", 10, false).await;
    }

    #[tokio::test]
    async fn shared_account_key_cannot_synchronize() {
        check_access("approved", "owner", 7, false).await;
    }
}

#[cfg(test)]
mod secure_queue_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use vault_core::protocol::AckItem;

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";
    const OWNER: &str = "22222222-2222-4222-8222-222222222222";
    const MEMBER: &str = "33333333-3333-4333-8333-333333333333";
    const PENDING: &str = "44444444-4444-4444-8444-444444444444";
    const REVOKED: &str = "55555555-5555-4555-8555-555555555555";
    const LEGACY: &str = "66666666-6666-4666-8666-666666666666";
    const ENTRY: &str = "77777777-7777-4777-8777-777777777777";

    async fn setup() -> (tempfile::TempDir, DatabaseConnection) {
        let dir = tempfile::tempdir().unwrap();

        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let account = SigningKey::from_bytes(&[7; 32]);

        db.execute(sql(
            "INSERT INTO vault
             (singleton, vault_id, public_key)
             VALUES (1, ?, ?)",
            [
                VAULT.into(),
                account.verifying_key().to_bytes().to_vec().into(),
            ],
        ))
        .await
        .unwrap();

        for (id, seed, status, role) in [
            (OWNER, 10, "approved", "owner"),
            (MEMBER, 11, "approved", "member"),
            (PENDING, 12, "pending", "member"),
            (REVOKED, 13, "revoked", "member"),
            (LEGACY, 14, "legacy", "member"),
        ] {
            let public_key = if status == "legacy" {
                None
            } else {
                Some(
                    SigningKey::from_bytes(&[seed; 32])
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                )
            };

            db.execute(sql(
                "INSERT INTO clients
                 (client_id, public_key, status, role)
                 VALUES (?, ?, ?, ?)",
                [id.into(), public_key.into(), status.into(), role.into()],
            ))
            .await
            .unwrap();
        }

        (dir, db)
    }

    async fn nonce(db: &DatabaseConnection) -> [u8; 32] {
        crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce
    }

    fn update(author: &str, timestamp: i64) -> EntryUpdate {
        EntryUpdate {
            version_vector: vault_core::version_vector::VersionVector(
                std::collections::BTreeMap::from([(author.to_string(), timestamp as u64)]),
            ),
            id: ENTRY.into(),
            updated_at: timestamp,
            updated_by: author.into(),
            value: Some(Ciphertext {
                format: 1,
                envelope: vec![42; 32],
            }),
        }
    }

    async fn push(
        db: &DatabaseConnection,
        client: &str,
        seed: u8,
        updates: Vec<EntryUpdate>,
    ) -> ResultApi<Json<SyncReply>> {
        let n = nonce(db).await;
        let signer = SigningKey::from_bytes(&[seed; 32]);

        let message = sync_message(VAULT, client, &n, &updates).unwrap();

        secure_sync(
            State(db.clone()),
            Json(SyncRequest {
                vault_id: VAULT.into(),
                client_id: client.into(),
                nonce: n,
                updates,
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await
    }

    async fn snapshot_for(
        db: &DatabaseConnection,
        client: &str,
        seed: u8,
    ) -> ResultApi<Json<SnapshotReply>> {
        let n = nonce(db).await;
        let signer = SigningKey::from_bytes(&[seed; 32]);

        let message = snapshot_message(VAULT, client, &n).unwrap();

        secure_snapshot(
            State(db.clone()),
            Json(SnapshotRequest {
                vault_id: VAULT.into(),
                client_id: client.into(),
                nonce: n,
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await
    }

    async fn acknowledge(
        db: &DatabaseConnection,
        client: &str,
        seed: u8,
        entry: &EntryUpdate,
    ) -> ResultApi<StatusCode> {
        let n = nonce(db).await;
        let signer = SigningKey::from_bytes(&[seed; 32]);

        let acks = vec![AckItem {
            version_vector: entry.version_vector.clone(),
            id: entry.id.clone(),
            updated_at: entry.updated_at,
            updated_by: entry.updated_by.clone(),
        }];

        let message = ack_message(VAULT, client, &n, &acks).unwrap();

        secure_ack(
            State(db.clone()),
            Json(AckRequest {
                client_id: client.into(),
                nonce: n,
                acks,
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await
    }

    async fn queued(db: &DatabaseConnection, client: &str) -> i64 {
        db.query_one(sql(
            "SELECT count(*) AS c
             FROM client_queue
             WHERE client_id = ?",
            [client.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "c")
        .unwrap()
    }

    #[tokio::test]
    async fn approved_device_receives_update() {
        let (_dir, db) = setup().await;

        let entry = update(OWNER, 100);

        assert!(push(&db, OWNER, 10, vec![entry.clone()]).await.is_ok());

        assert_eq!(queued(&db, OWNER).await, 1);
        assert_eq!(queued(&db, MEMBER).await, 1);

        let reply = push(&db, MEMBER, 11, vec![]).await.ok().unwrap().0;

        assert_eq!(reply.updates.len(), 1);
        assert!(reply.updates[0] == entry);

        // Receiving an update is not an acknowledgement.
        assert_eq!(queued(&db, MEMBER).await, 1);
    }

    #[tokio::test]
    async fn pending_device_receives_no_queue_entries() {
        let (_dir, db) = setup().await;

        assert!(push(&db, OWNER, 10, vec![update(OWNER, 100)]).await.is_ok());

        assert_eq!(queued(&db, PENDING).await, 0);
    }

    #[tokio::test]
    async fn removed_device_receives_no_queue_entries() {
        let (_dir, db) = setup().await;

        db.execute(sql(
            "UPDATE clients SET status = 'removed'
             WHERE client_id = ?",
            [MEMBER.into()],
        ))
        .await
        .unwrap();

        assert!(push(&db, OWNER, 10, vec![update(OWNER, 100)]).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 0);
    }

    #[tokio::test]
    async fn revoked_device_receives_no_queue_entries() {
        let (_dir, db) = setup().await;

        assert!(push(&db, OWNER, 10, vec![update(OWNER, 100)]).await.is_ok());

        assert_eq!(queued(&db, REVOKED).await, 0);
    }

    #[tokio::test]
    async fn legacy_device_receives_no_new_queue_entries() {
        let (_dir, db) = setup().await;

        assert!(push(&db, OWNER, 10, vec![update(OWNER, 100)]).await.is_ok());

        assert_eq!(queued(&db, LEGACY).await, 0);
    }

    #[tokio::test]
    async fn snapshot_does_not_clear_queue() {
        let (_dir, db) = setup().await;
        let entry = update(OWNER, 100);

        assert!(push(&db, OWNER, 10, vec![entry.clone()]).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 1);

        let reply = snapshot_for(&db, MEMBER, 11).await.ok().unwrap().0;

        assert_eq!(reply.entries.len(), 1);
        assert!(reply.entries[0] == entry);
        assert_eq!(queued(&db, MEMBER).await, 1);
    }

    #[tokio::test]
    async fn acknowledgement_clears_only_own_queue() {
        let (_dir, db) = setup().await;
        let entry = update(OWNER, 100);

        assert!(push(&db, OWNER, 10, vec![entry.clone()]).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 1);

        assert_eq!(
            acknowledge(&db, MEMBER, 11, &entry).await.ok().unwrap(),
            StatusCode::NO_CONTENT
        );

        assert_eq!(queued(&db, MEMBER).await, 0);
        assert_eq!(queued(&db, LEGACY).await, 0);
    }

    #[tokio::test]
    async fn stale_ack_preserves_newer_update() {
        let (_dir, db) = setup().await;

        let old = update(OWNER, 100);
        let new = update(OWNER, 200);

        assert!(push(&db, OWNER, 10, vec![old.clone()]).await.is_ok());

        assert!(push(&db, OWNER, 10, vec![new.clone()]).await.is_ok());

        assert!(acknowledge(&db, MEMBER, 11, &old).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 1);

        let reply = push(&db, MEMBER, 11, vec![]).await.ok().unwrap().0;

        assert_eq!(reply.updates.len(), 1);
        assert!(reply.updates[0] == new);

        assert!(acknowledge(&db, MEMBER, 11, &new).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 0);
    }

    #[tokio::test]
    async fn rejected_updates_do_not_modify_server_data() {
        let (_dir, db) = setup().await;
        let original = update(OWNER, 100);

        assert!(push(&db, OWNER, 10, vec![original.clone()]).await.is_ok());

        for (client, seed) in [(PENDING, 12), (REVOKED, 13), (OWNER, 7)] {
            let result = push(&db, client, seed, vec![update(client, 999)]).await;

            assert_eq!(result.err().unwrap().0, StatusCode::UNAUTHORIZED);
        }

        let reply = snapshot_for(&db, OWNER, 10).await.ok().unwrap().0;

        assert_eq!(reply.entries.len(), 1);
        assert!(reply.entries[0] == original);

        assert_eq!(queued(&db, OWNER).await, 1);
        assert_eq!(queued(&db, MEMBER).await, 1);
        assert_eq!(queued(&db, PENDING).await, 0);
        assert_eq!(queued(&db, REVOKED).await, 0);
        assert_eq!(queued(&db, LEGACY).await, 0);
    }

    #[tokio::test]
    async fn concurrent_updates_are_preserved() {
        let (_dir, db) = setup().await;

        let a = update(OWNER, 100);
        let mut b = update(MEMBER, 200);

        b.value.as_mut().unwrap().envelope = vec![43; 32];

        assert!(push(&db, OWNER, 10, vec![a.clone()]).await.is_ok());

        assert!(push(&db, MEMBER, 11, vec![b.clone()]).await.is_ok());

        let snapshot = snapshot_for(&db, OWNER, 10).await.ok().unwrap().0;

        assert_eq!(snapshot.entries.len(), 2);
        assert!(snapshot.entries.contains(&a));
        assert!(snapshot.entries.contains(&b));

        // Acknowledging only one version must not clear the queue.
        assert!(acknowledge(&db, MEMBER, 11, &a).await.is_ok());

        assert_eq!(queued(&db, MEMBER).await, 1);

        // Both versions must be returned to the client.
        let reply = push(&db, MEMBER, 11, vec![]).await.ok().unwrap().0;

        assert_eq!(reply.updates.len(), 2);
        assert!(reply.updates.contains(&a));
        assert!(reply.updates.contains(&b));

        // Acknowledge the complete version set.
        let n = nonce(&db).await;
        let signer = SigningKey::from_bytes(&[11; 32]);

        let acks: Vec<AckItem> = reply
            .updates
            .iter()
            .map(|entry| AckItem {
                id: entry.id.clone(),
                updated_at: entry.updated_at,
                updated_by: entry.updated_by.clone(),
                version_vector: entry.version_vector.clone(),
            })
            .collect();

        let message = ack_message(VAULT, MEMBER, &n, &acks).unwrap();

        let result = secure_ack(
            State(db.clone()),
            Json(AckRequest {
                client_id: MEMBER.into(),
                nonce: n,
                acks,
                signature: signer.sign(&message).to_vec(),
            }),
        )
        .await;

        assert!(result.is_ok());
        assert_eq!(queued(&db, MEMBER).await, 0);

        // The other device still has pending updates.
        assert_eq!(queued(&db, OWNER).await, 1);
    }
}
