use axum::{Json, extract::State};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};

use vault_core::protocol::{
    DeviceRegistrationReply, DeviceRegistrationRequest, DeviceRole, DeviceStatus,
    device_registration_message,
};

use crate::{
    auth::verify,
    database::sql,
    error::{ResultApi, bad_request, conflict, unauthorized},
};

pub(crate) async fn register(
    State(db): State<DatabaseConnection>,
    Json(request): Json<DeviceRegistrationRequest>,
) -> ResultApi<Json<DeviceRegistrationReply>> {
    if !request.valid() {
        return Err(bad_request());
    }

    let message = device_registration_message(
        &request.vault_id,
        &request.client_id,
        &request.account_public_key,
        &request.device_public_key,
    )?;

    // Verify ownership of the account signing key.
    verify(
        &request.account_public_key,
        &message,
        &request.account_signature,
    )?;

    // Verify ownership of the individual device key.
    verify(
        &request.device_public_key,
        &message,
        &request.device_signature,
    )?;

    let tx = db.begin().await?;

    let inserted = tx
        .execute(sql(
            "INSERT INTO vault
         (singleton, vault_id, public_key)
         VALUES (1, ?, ?)
         ON CONFLICT(singleton) DO NOTHING",
            [
                request.vault_id.as_str().into(),
                request.account_public_key.to_vec().into(),
            ],
        ))
        .await?;

    let first_device = inserted.rows_affected() == 1;

    let vault = tx
        .query_one(sql("SELECT vault_id, public_key FROM vault", []))
        .await?
        .ok_or_else(unauthorized)?;

    let stored_id: String = vault.try_get("", "vault_id")?;
    let stored_key: Vec<u8> = vault.try_get("", "public_key")?;

    if stored_id != request.vault_id
        || stored_key.as_slice() != request.account_public_key.as_slice()
    {
        return Err(conflict("The server contains a different vault"));
    }

    // Check whether this device ID already exists.
    let existing = tx
        .query_one(sql(
            "SELECT public_key, status, role
         FROM clients WHERE client_id = ?",
            [request.client_id.as_str().into()],
        ))
        .await?;

    if let Some(row) = existing {
        let key: Option<Vec<u8>> = row.try_get("", "public_key")?;
        let status: String = row.try_get("", "status")?;
        let role: String = row.try_get("", "role")?;

        if status == "revoked" {
            return Err(unauthorized());
        }

        if status == "legacy" {
            return Err(conflict("Legacy device requires explicit migration"));
        }

        if key.as_deref() != Some(request.device_public_key.as_slice()) {
            return Err(conflict("Device public key mismatch"));
        }

        let status = match status.as_str() {
            "pending" => DeviceStatus::Pending,
            "approved" => DeviceStatus::Approved,
            _ => return Err(unauthorized()),
        };

        let role = match role.as_str() {
            "owner" => DeviceRole::Owner,
            "member" => DeviceRole::Member,
            _ => return Err(unauthorized()),
        };

        tx.commit().await?;

        return Ok(Json(DeviceRegistrationReply { status, role }));
    }

    // A device key must never belong to multiple device IDs.
    let duplicate = tx
        .query_one(sql(
            "SELECT client_id FROM clients WHERE public_key = ?",
            [request.device_public_key.to_vec().into()],
        ))
        .await?;

    if duplicate.is_some() {
        return Err(conflict("Device public key already registered"));
    }

    // Existing vaults require an explicitly trusted owner.
    if !first_device {
        let owner = tx
            .query_one(sql(
                "SELECT client_id FROM clients
             WHERE status = 'approved'
             AND role = 'owner'
             AND public_key IS NOT NULL
             LIMIT 1",
                [],
            ))
            .await?;

        if owner.is_none() {
            return Err(conflict(
                "Vault requires explicit owner migration or recovery",
            ));
        }
    }

    let (status, role) = if first_device {
        ("approved", "owner")
    } else {
        ("pending", "member")
    };

    tx.execute(sql(
        "INSERT INTO clients (
            client_id,
            public_key,
            status,
            role,
            last_seen,
            approved_at
         )
         VALUES (
            ?, ?, ?, ?, unixepoch(),
            CASE WHEN ? = 'approved'
                 THEN unixepoch()
                 ELSE NULL END
         )",
        [
            request.client_id.as_str().into(),
            request.device_public_key.to_vec().into(),
            status.into(),
            role.into(),
            status.into(),
        ],
    ))
    .await?;

    // Only approved devices receive synchronization queues.
    if first_device {
        tx.execute(sql(
            "INSERT OR IGNORE INTO client_queue
             (client_id, entry_id)
             SELECT ?, id FROM entries",
            [request.client_id.as_str().into()],
        ))
        .await?;
    }

    tx.commit().await?;

    Ok(Json(DeviceRegistrationReply {
        status: if first_device {
            DeviceStatus::Approved
        } else {
            DeviceStatus::Pending
        },
        role: if first_device {
            DeviceRole::Owner
        } else {
            DeviceRole::Member
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    const DEVICE_A: &str = "22222222-2222-4222-8222-222222222222";

    const DEVICE_B: &str = "33333333-3333-4333-8333-333333333333";

    fn request(client_id: &str, device_seed: u8) -> DeviceRegistrationRequest {
        let account = SigningKey::from_bytes(&[7; 32]);
        let device = SigningKey::from_bytes(&[device_seed; 32]);

        let account_public_key = account.verifying_key().to_bytes();

        let device_public_key = device.verifying_key().to_bytes();

        let message =
            device_registration_message(VAULT, client_id, &account_public_key, &device_public_key)
                .unwrap();

        DeviceRegistrationRequest {
            vault_id: VAULT.into(),
            client_id: client_id.into(),
            account_public_key,
            device_public_key,
            account_signature: account.sign(&message).to_vec(),
            device_signature: device.sign(&message).to_vec(),
        }
    }

    #[tokio::test]
    async fn first_device_becomes_owner() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let result = register(State(db), Json(request(DEVICE_A, 10))).await;

        let Json(reply) = result.ok().unwrap();

        assert_eq!(reply.status, DeviceStatus::Approved);
        assert_eq!(reply.role, DeviceRole::Owner);
    }

    #[tokio::test]
    async fn second_device_requires_approval() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(request(DEVICE_A, 10)),)
                .await
                .is_ok()
        );

        let result = register(State(db), Json(request(DEVICE_B, 11))).await;

        let Json(reply) = result.ok().unwrap();

        assert_eq!(reply.status, DeviceStatus::Pending);
        assert_eq!(reply.role, DeviceRole::Member);
    }

    #[tokio::test]
    async fn registration_rejects_invalid_device_signature() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let mut invalid = request(DEVICE_A, 10);
        invalid.device_signature = vec![0; 64];

        assert!(register(State(db), Json(invalid),).await.is_err());
    }

    #[tokio::test]
    async fn registration_rejects_invalid_account_signature() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let mut invalid = request(DEVICE_A, 10);
        invalid.account_signature = vec![0; 64];

        assert!(register(State(db), Json(invalid),).await.is_err());
    }

    #[tokio::test]
    async fn registration_rejects_device_key_replacement() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(request(DEVICE_A, 10)),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db), Json(request(DEVICE_A, 11)),)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn registration_rejects_duplicate_device_key() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(request(DEVICE_A, 10)),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db), Json(request(DEVICE_B, 10)),)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn repeated_registration_preserves_status() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(request(DEVICE_A, 10)),)
                .await
                .is_ok()
        );

        for _ in 0..2 {
            let result = register(State(db.clone()), Json(request(DEVICE_B, 11))).await;

            let Json(reply) = result.ok().unwrap();

            assert_eq!(reply.status, DeviceStatus::Pending);
            assert_eq!(reply.role, DeviceRole::Member);
        }
    }

    #[tokio::test]
    async fn revoked_device_cannot_register_again() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(request(DEVICE_A, 10)),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(request(DEVICE_B, 11)),)
                .await
                .is_ok()
        );

        db.execute(sql(
            "UPDATE clients
             SET status = 'revoked',
                 revoked_at = unixepoch()
             WHERE client_id = ?",
            [DEVICE_B.into()],
        ))
        .await
        .unwrap();

        assert!(
            register(State(db), Json(request(DEVICE_B, 11)),)
                .await
                .is_err()
        );
    }
}

pub(crate) async fn approve(
    State(db): State<DatabaseConnection>,
    Json(request): Json<vault_core::protocol::DeviceApprovalRequest>,
) -> ResultApi<axum::http::StatusCode> {
    use crate::auth::consume_challenge;
    use vault_core::protocol::device_approval_message;

    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let (vault_id, _) = crate::database::load_vault(&tx).await?;

    if vault_id != request.vault_id {
        return Err(unauthorized());
    }

    // Only approved owners can authorize new devices.
    let owner = tx
        .query_one(sql(
            "SELECT public_key FROM clients
         WHERE client_id = ?
         AND status = 'approved'
         AND role = 'owner'
         AND public_key IS NOT NULL",
            [request.client_id.as_str().into()],
        ))
        .await?
        .ok_or_else(unauthorized)?;

    let owner_key: Vec<u8> = owner.try_get("", "public_key")?;

    let message = device_approval_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.target_public_key,
        &request.nonce,
    )?;

    verify(&owner_key, &message, &request.signature)?;

    consume_challenge(&tx, &request.nonce).await?;

    // Approve only the exact pending device and key.
    let result = tx
        .execute(sql(
            "UPDATE clients
         SET status = 'approved',
             approved_at = unixepoch()
         WHERE client_id = ?
         AND public_key = ?
         AND status = 'pending'
         AND role = 'member'",
            [
                request.target_client_id.as_str().into(),
                request.target_public_key.to_vec().into(),
            ],
        ))
        .await?;

    if result.rows_affected() != 1 {
        return Err(conflict(
            "Target device is not pending or key does not match",
        ));
    }

    // Initialize the approved device's synchronization queue.
    tx.execute(sql(
        "INSERT OR IGNORE INTO client_queue
         (client_id, entry_id)
         SELECT ?, id FROM entries",
        [request.target_client_id.as_str().into()],
    ))
    .await?;

    tx.execute(sql(
        "UPDATE clients
         SET last_seen = unixepoch()
         WHERE client_id = ?",
        [request.client_id.as_str().into()],
    ))
    .await?;

    tx.commit().await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod approval_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    use vault_core::protocol::{DeviceApprovalRequest, device_approval_message};

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    const OWNER: &str = "22222222-2222-4222-8222-222222222222";

    const MEMBER: &str = "33333333-3333-4333-8333-333333333333";

    const OTHER: &str = "44444444-4444-4444-8444-444444444444";

    fn registration(client_id: &str, seed: u8) -> DeviceRegistrationRequest {
        let account = SigningKey::from_bytes(&[7; 32]);
        let device = SigningKey::from_bytes(&[seed; 32]);

        let account_public_key = account.verifying_key().to_bytes();

        let device_public_key = device.verifying_key().to_bytes();

        let message =
            device_registration_message(VAULT, client_id, &account_public_key, &device_public_key)
                .unwrap();

        DeviceRegistrationRequest {
            vault_id: VAULT.into(),
            client_id: client_id.into(),
            account_public_key,
            device_public_key,
            account_signature: account.sign(&message).to_vec(),
            device_signature: device.sign(&message).to_vec(),
        }
    }

    async fn setup() -> (tempfile::TempDir, DatabaseConnection) {
        let dir = tempdir().unwrap();

        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        assert!(
            register(State(db.clone()), Json(registration(OWNER, 10)),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(registration(MEMBER, 11)),)
                .await
                .is_ok()
        );

        (dir, db)
    }

    async fn approval(
        db: &DatabaseConnection,
        requester: &str,
        requester_seed: u8,
        target: &str,
        target_seed: u8,
    ) -> DeviceApprovalRequest {
        let challenge = crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0;

        let nonce = challenge.nonce;

        let signer = SigningKey::from_bytes(&[requester_seed; 32]);

        let target_public_key = SigningKey::from_bytes(&[target_seed; 32])
            .verifying_key()
            .to_bytes();

        let message =
            device_approval_message(VAULT, requester, target, &target_public_key, &nonce).unwrap();

        DeviceApprovalRequest {
            vault_id: VAULT.into(),
            client_id: requester.into(),
            target_client_id: target.into(),
            target_public_key,
            nonce,
            signature: signer.sign(&message).to_vec(),
        }
    }

    async fn status(db: &DatabaseConnection, client_id: &str) -> String {
        db.query_one(sql(
            "SELECT status FROM clients WHERE client_id = ?",
            [client_id.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "status")
        .unwrap()
    }

    #[tokio::test]
    async fn owner_can_approve_pending_device() {
        let (_dir, db) = setup().await;

        let request = approval(&db, OWNER, 10, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_ok());

        assert_eq!(status(&db, MEMBER).await, "approved");

        let reply = register(State(db.clone()), Json(registration(MEMBER, 11)))
            .await
            .ok()
            .unwrap()
            .0;

        assert_eq!(reply.status, DeviceStatus::Approved);
        assert_eq!(reply.role, DeviceRole::Member);
    }

    #[tokio::test]
    async fn pending_device_cannot_approve_other_device() {
        let (_dir, db) = setup().await;

        assert!(
            register(State(db.clone()), Json(registration(OTHER, 12)),)
                .await
                .is_ok()
        );

        let request = approval(&db, MEMBER, 11, OTHER, 12).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_err());

        assert_eq!(status(&db, OTHER).await, "pending");
    }

    #[tokio::test]
    async fn approved_member_cannot_approve_other_device() {
        let (_dir, db) = setup().await;

        let request = approval(&db, OWNER, 10, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_ok());

        assert!(
            register(State(db.clone()), Json(registration(OTHER, 12)),)
                .await
                .is_ok()
        );

        let request = approval(&db, MEMBER, 11, OTHER, 12).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_err());

        assert_eq!(status(&db, OTHER).await, "pending");
    }

    #[tokio::test]
    async fn account_key_cannot_approve_device() {
        let (_dir, db) = setup().await;

        // Seed 7 belongs to the shared account key,
        // not to the owner's individual device key.
        let request = approval(&db, OWNER, 7, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_err());

        assert_eq!(status(&db, MEMBER).await, "pending");
    }

    #[tokio::test]
    async fn wrong_target_key_is_rejected() {
        let (_dir, db) = setup().await;

        let request = approval(&db, OWNER, 10, MEMBER, 99).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_err());

        assert_eq!(status(&db, MEMBER).await, "pending");
    }

    #[tokio::test]
    async fn revoked_device_cannot_be_approved() {
        let (_dir, db) = setup().await;

        db.execute(sql(
            "UPDATE clients SET status = 'revoked',
             revoked_at = unixepoch()
             WHERE client_id = ?",
            [MEMBER.into()],
        ))
        .await
        .unwrap();

        let request = approval(&db, OWNER, 10, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_err());

        assert_eq!(status(&db, MEMBER).await, "revoked");
    }

    #[tokio::test]
    async fn approval_challenge_cannot_be_reused() {
        let (_dir, db) = setup().await;

        assert!(
            register(State(db.clone()), Json(registration(OTHER, 12)),)
                .await
                .is_ok()
        );

        let first = approval(&db, OWNER, 10, MEMBER, 11).await;

        let nonce = first.nonce;

        assert!(approve(State(db.clone()), Json(first),).await.is_ok());

        let mut second = approval(&db, OWNER, 10, OTHER, 12).await;

        second.nonce = nonce;

        let message =
            device_approval_message(VAULT, OWNER, OTHER, &second.target_public_key, &nonce)
                .unwrap();

        second.signature = SigningKey::from_bytes(&[10; 32]).sign(&message).to_vec();

        assert!(approve(State(db.clone()), Json(second),).await.is_err());

        assert_eq!(status(&db, OTHER).await, "pending");
    }

    #[tokio::test]
    async fn approval_initializes_sync_queue() {
        let (_dir, db) = setup().await;

        db.execute(sql(
            "INSERT INTO entries
             (id, updated_at, updated_by, format, envelope)
             VALUES (?, ?, ?, ?, ?)",
            [
                OTHER.into(),
                1i64.into(),
                OWNER.into(),
                1i32.into(),
                vec![42u8; 32].into(),
            ],
        ))
        .await
        .unwrap();

        let before: i64 = db
            .query_one(sql(
                "SELECT count(*) AS c FROM client_queue
             WHERE client_id = ?",
                [MEMBER.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "c")
            .unwrap();

        assert_eq!(before, 0);

        let request = approval(&db, OWNER, 10, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_ok());

        let after: i64 = db
            .query_one(sql(
                "SELECT count(*) AS c FROM client_queue
             WHERE client_id = ?",
                [MEMBER.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "c")
            .unwrap();

        assert_eq!(after, 1);
    }
}
