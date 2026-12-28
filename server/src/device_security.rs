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
        &request.nonce,
        request.allow_create,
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

    crate::auth::consume_challenge(&tx, &request.nonce).await?;

    if !request.allow_create
        && tx
            .query_one(sql("SELECT singleton FROM vault WHERE singleton = 1", []))
            .await?
            .is_none()
    {
        return Err(crate::error::not_found());
    }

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

        // Removed devices may request access again,
        // but must never regain approval automatically.
        if status == "removed" {
            let result = tx
                .execute(sql(
                    "UPDATE clients
                     SET status = 'pending',
                         role = 'member',
                         approved_at = NULL,
                         revoked_at = NULL,
                         last_seen = unixepoch()
                     WHERE client_id = ?
                     AND public_key = ?
                     AND status = 'removed'",
                    [
                        request.client_id.as_str().into(),
                        request.device_public_key.to_vec().into(),
                    ],
                ))
                .await?;

            if result.rows_affected() != 1 {
                return Err(conflict("Device status changed"));
            }

            tx.commit().await?;

            return Ok(Json(DeviceRegistrationReply {
                status: DeviceStatus::Pending,
                role: DeviceRole::Member,
            }));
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

    async fn request(
        db: &DatabaseConnection,
        client_id: &str,
        device_seed: u8,
    ) -> DeviceRegistrationRequest {
        let nonce = crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce;
        let allow_create = true;

        let account = SigningKey::from_bytes(&[7; 32]);
        let device = SigningKey::from_bytes(&[device_seed; 32]);

        let account_public_key = account.verifying_key().to_bytes();

        let device_public_key = device.verifying_key().to_bytes();

        let message = device_registration_message(
            VAULT,
            client_id,
            &account_public_key,
            &device_public_key,
            &nonce,
            allow_create,
        )
        .unwrap();

        DeviceRegistrationRequest {
            vault_id: VAULT.into(),
            client_id: client_id.into(),
            account_public_key,
            device_public_key,
            nonce,
            allow_create,
            account_signature: account.sign(&message).to_vec(),
            device_signature: device.sign(&message).to_vec(),
        }
    }

    #[tokio::test]
    async fn registration_challenge_cannot_be_replayed() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let original = request(&db, DEVICE_A, 10).await;

        let replay: DeviceRegistrationRequest =
            serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();

        assert!(register(State(db.clone()), Json(original)).await.is_ok());

        let result = register(State(db.clone()), Json(replay)).await;

        assert_eq!(
            result.err().unwrap().0,
            axum::http::StatusCode::UNAUTHORIZED
        );

        let fresh = request(&db, DEVICE_A, 10).await;

        let reply = register(State(db), Json(fresh)).await.ok().unwrap().0;

        assert_eq!(reply.status, DeviceStatus::Approved);
        assert_eq!(reply.role, DeviceRole::Owner);
    }

    #[tokio::test]
    async fn first_device_becomes_owner() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let result = register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await)).await;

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
            register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await),)
                .await
                .is_ok()
        );

        let result = register(State(db.clone()), Json(request(&db, DEVICE_B, 11).await)).await;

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

        let mut invalid = request(&db, DEVICE_A, 10).await;
        invalid.device_signature = vec![0; 64];

        assert!(register(State(db), Json(invalid),).await.is_err());
    }

    #[tokio::test]
    async fn registration_rejects_invalid_account_signature() {
        let dir = tempdir().unwrap();
        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let mut invalid = request(&db, DEVICE_A, 10).await;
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
            register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(request(&db, DEVICE_A, 11).await),)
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
            register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(request(&db, DEVICE_B, 10).await),)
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
            register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await),)
                .await
                .is_ok()
        );

        for _ in 0..2 {
            let result = register(State(db.clone()), Json(request(&db, DEVICE_B, 11).await)).await;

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
            register(State(db.clone()), Json(request(&db, DEVICE_A, 10).await),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(request(&db, DEVICE_B, 11).await),)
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
            register(State(db.clone()), Json(request(&db, DEVICE_B, 11).await),)
                .await
                .is_err()
        );
    }
}

pub(crate) async fn approve(
    State(db): State<DatabaseConnection>,
    Json(request): Json<vault_core::protocol::DeviceApprovalRequest>,
) -> ResultApi<axum::http::StatusCode> {
    use crate::auth::authenticate_device;
    use vault_core::protocol::device_approval_message;

    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_approval_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.target_public_key,
        &request.nonce,
    )?;

    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        true,
    )
    .await?;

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

    async fn registration(
        db: &DatabaseConnection,
        client_id: &str,
        seed: u8,
    ) -> DeviceRegistrationRequest {
        let nonce = crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce;
        let allow_create = true;

        let account = SigningKey::from_bytes(&[7; 32]);
        let device = SigningKey::from_bytes(&[seed; 32]);

        let account_public_key = account.verifying_key().to_bytes();

        let device_public_key = device.verifying_key().to_bytes();

        let message = device_registration_message(
            VAULT,
            client_id,
            &account_public_key,
            &device_public_key,
            &nonce,
            allow_create,
        )
        .unwrap();

        DeviceRegistrationRequest {
            vault_id: VAULT.into(),
            client_id: client_id.into(),
            account_public_key,
            device_public_key,
            nonce,
            allow_create,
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
            register(State(db.clone()), Json(registration(&db, OWNER, 10).await),)
                .await
                .is_ok()
        );

        assert!(
            register(State(db.clone()), Json(registration(&db, MEMBER, 11).await),)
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

        let reply = register(State(db.clone()), Json(registration(&db, MEMBER, 11).await))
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
            register(State(db.clone()), Json(registration(&db, OTHER, 12).await),)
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
            register(State(db.clone()), Json(registration(&db, OTHER, 12).await),)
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
            register(State(db.clone()), Json(registration(&db, OTHER, 12).await),)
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

    use vault_core::protocol::{DeviceAccessAction, DeviceAccessRequest, device_access_message};

    async fn access_request(
        db: &DatabaseConnection,
        requester: &str,
        requester_seed: u8,
        target: &str,
        target_seed: u8,
        action: DeviceAccessAction,
    ) -> DeviceAccessRequest {
        let nonce = crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce;

        let target_public_key = SigningKey::from_bytes(&[target_seed; 32])
            .verifying_key()
            .to_bytes();

        let message =
            device_access_message(VAULT, requester, target, &target_public_key, action, &nonce)
                .unwrap();

        DeviceAccessRequest {
            vault_id: VAULT.into(),
            client_id: requester.into(),
            target_client_id: target.into(),
            target_public_key,
            action,
            nonce,
            signature: SigningKey::from_bytes(&[requester_seed; 32])
                .sign(&message)
                .to_vec(),
        }
    }

    async fn change(
        db: &DatabaseConnection,
        action: DeviceAccessAction,
    ) -> ResultApi<axum::http::StatusCode> {
        let request = access_request(db, OWNER, 10, MEMBER, 11, action).await;

        change_device_access(State(db.clone()), Json(request)).await
    }

    async fn approve_member(db: &DatabaseConnection) {
        let request = approval(db, OWNER, 10, MEMBER, 11).await;

        assert!(approve(State(db.clone()), Json(request)).await.is_ok());
    }

    #[tokio::test]
    async fn owner_can_remove_device() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        assert!(change(&db, DeviceAccessAction::Remove).await.is_ok());

        assert_eq!(status(&db, MEMBER).await, "removed");

        let row = db
            .query_one(sql(
                "SELECT public_key, role, approved_at, revoked_at
             FROM clients WHERE client_id = ?",
                [MEMBER.into()],
            ))
            .await
            .unwrap()
            .unwrap();

        let key: Vec<u8> = row.try_get("", "public_key").unwrap();

        let role: String = row.try_get("", "role").unwrap();

        let approved_at: Option<i64> = row.try_get("", "approved_at").unwrap();

        let revoked_at: Option<i64> = row.try_get("", "revoked_at").unwrap();

        assert_eq!(
            key,
            SigningKey::from_bytes(&[11; 32])
                .verifying_key()
                .to_bytes()
                .to_vec()
        );

        assert_eq!(role, "member");
        assert!(approved_at.is_none());
        assert!(revoked_at.is_none());
    }

    #[tokio::test]
    async fn owner_can_revoke_device() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        assert!(change(&db, DeviceAccessAction::Revoke).await.is_ok());

        assert_eq!(status(&db, MEMBER).await, "revoked");

        let revoked_at: Option<i64> = db
            .query_one(sql(
                "SELECT revoked_at FROM clients
             WHERE client_id = ?",
                [MEMBER.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "revoked_at")
            .unwrap();

        assert!(revoked_at.is_some());
    }

    #[tokio::test]
    async fn removed_device_requires_new_approval() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        assert!(change(&db, DeviceAccessAction::Remove).await.is_ok());

        let reply = register(State(db.clone()), Json(registration(&db, MEMBER, 11).await))
            .await
            .ok()
            .unwrap()
            .0;

        assert_eq!(reply.status, DeviceStatus::Pending);
        assert_eq!(reply.role, DeviceRole::Member);

        assert_eq!(status(&db, MEMBER).await, "pending");

        approve_member(&db).await;

        assert_eq!(status(&db, MEMBER).await, "approved");
    }

    #[tokio::test]
    async fn removed_device_cannot_replace_public_key() {
        let (_dir, db) = setup().await;

        assert!(change(&db, DeviceAccessAction::Remove).await.is_ok());

        assert!(
            register(State(db.clone()), Json(registration(&db, MEMBER, 99).await),)
                .await
                .is_err()
        );

        assert_eq!(status(&db, MEMBER).await, "removed");
    }

    #[tokio::test]
    async fn permanently_revoked_device_cannot_return() {
        let (_dir, db) = setup().await;

        assert!(change(&db, DeviceAccessAction::Revoke).await.is_ok());

        assert!(
            register(State(db.clone()), Json(registration(&db, MEMBER, 11).await),)
                .await
                .is_err()
        );

        assert!(
            register(State(db.clone()), Json(registration(&db, MEMBER, 99).await),)
                .await
                .is_err()
        );

        assert!(
            register(State(db.clone()), Json(registration(&db, OTHER, 11).await),)
                .await
                .is_err()
        );

        assert_eq!(status(&db, MEMBER).await, "revoked");
    }

    #[tokio::test]
    async fn revoked_device_cannot_become_removed() {
        let (_dir, db) = setup().await;

        assert!(change(&db, DeviceAccessAction::Revoke).await.is_ok());

        assert!(change(&db, DeviceAccessAction::Remove).await.is_err());

        assert_eq!(status(&db, MEMBER).await, "revoked");
    }

    #[tokio::test]
    async fn removed_device_can_be_revoked() {
        let (_dir, db) = setup().await;

        assert!(change(&db, DeviceAccessAction::Remove).await.is_ok());

        assert!(change(&db, DeviceAccessAction::Revoke).await.is_ok());

        assert_eq!(status(&db, MEMBER).await, "revoked");
    }

    #[tokio::test]
    async fn member_cannot_change_device_access() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        for action in [DeviceAccessAction::Remove, DeviceAccessAction::Revoke] {
            let request = access_request(&db, MEMBER, 11, OWNER, 10, action).await;

            let result = change_device_access(State(db.clone()), Json(request)).await;

            assert_eq!(
                result.err().unwrap().0,
                axum::http::StatusCode::UNAUTHORIZED
            );
        }

        assert_eq!(status(&db, OWNER).await, "approved");
    }

    #[tokio::test]
    async fn tampered_access_action_is_rejected() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        let mut request =
            access_request(&db, OWNER, 10, MEMBER, 11, DeviceAccessAction::Remove).await;

        // Change the action after signing.
        request.action = DeviceAccessAction::Revoke;

        let result = change_device_access(State(db.clone()), Json(request)).await;

        assert_eq!(
            result.err().unwrap().0,
            axum::http::StatusCode::UNAUTHORIZED
        );

        assert_eq!(status(&db, MEMBER).await, "approved");
    }

    #[tokio::test]
    async fn owner_cannot_disable_itself() {
        let (_dir, db) = setup().await;

        for action in [DeviceAccessAction::Remove, DeviceAccessAction::Revoke] {
            let request = access_request(&db, OWNER, 10, OWNER, 10, action).await;

            assert!(
                change_device_access(State(db.clone()), Json(request),)
                    .await
                    .is_err()
            );
        }

        assert_eq!(status(&db, OWNER).await, "approved");
    }

    #[tokio::test]
    async fn access_change_preserves_vault_and_other_queues() {
        for action in [DeviceAccessAction::Remove, DeviceAccessAction::Revoke] {
            let (_dir, db) = setup().await;
            approve_member(&db).await;

            db.execute(sql(
                "INSERT INTO entries
                 (id, updated_at, updated_by, format, envelope)
                 VALUES (?, ?, ?, ?, ?)",
                [
                    OTHER.into(),
                    100i64.into(),
                    OWNER.into(),
                    1i32.into(),
                    vec![42u8; 32].into(),
                ],
            ))
            .await
            .unwrap();

            for client in [OWNER, MEMBER] {
                db.execute(sql(
                    "INSERT INTO client_queue
                     (client_id, entry_id)
                     VALUES (?, ?)",
                    [client.into(), OTHER.into()],
                ))
                .await
                .unwrap();
            }

            assert!(change(&db, action).await.is_ok());

            let rows = db
                .query_all(sql(
                    "SELECT client_id, entry_id
                 FROM client_queue",
                    [],
                ))
                .await
                .unwrap();

            assert_eq!(rows.len(), 1);

            let client: String = rows[0].try_get("", "client_id").unwrap();

            let entry: String = rows[0].try_get("", "entry_id").unwrap();

            assert_eq!(client, OWNER);
            assert_eq!(entry, OTHER);

            let row = db
                .query_one(sql(
                    "SELECT envelope FROM entries WHERE id = ?",
                    [OTHER.into()],
                ))
                .await
                .unwrap()
                .unwrap();

            let envelope: Vec<u8> = row.try_get("", "envelope").unwrap();

            assert_eq!(envelope, vec![42u8; 32]);
            assert_eq!(status(&db, OWNER).await, "approved");
        }
    }

    #[tokio::test]
    async fn access_request_cannot_be_replayed() {
        for action in [DeviceAccessAction::Remove, DeviceAccessAction::Revoke] {
            let (_dir, db) = setup().await;
            approve_member(&db).await;

            let request = access_request(&db, OWNER, 10, MEMBER, 11, action).await;

            let replay = DeviceAccessRequest {
                vault_id: request.vault_id.clone(),
                client_id: request.client_id.clone(),
                target_client_id: request.target_client_id.clone(),
                target_public_key: request.target_public_key,
                action: request.action,
                nonce: request.nonce,
                signature: request.signature.clone(),
            };

            assert!(
                change_device_access(State(db.clone()), Json(request),)
                    .await
                    .is_ok()
            );

            if action == DeviceAccessAction::Remove {
                assert!(
                    register(State(db.clone()), Json(registration(&db, MEMBER, 11).await),)
                        .await
                        .is_ok()
                );

                approve_member(&db).await;
            }

            let result = change_device_access(State(db.clone()), Json(replay)).await;

            assert_eq!(
                result.err().unwrap().0,
                axum::http::StatusCode::UNAUTHORIZED
            );

            let expected = match action {
                DeviceAccessAction::Remove => "approved",
                DeviceAccessAction::Revoke => "revoked",
            };

            assert_eq!(status(&db, MEMBER).await, expected);
        }
    }

    use vault_core::protocol::{DeviceRoleAction, DeviceRoleRequest, device_role_message};

    async fn role_request(
        db: &DatabaseConnection,
        requester: &str,
        requester_seed: u8,
        target: &str,
        target_seed: u8,
        action: DeviceRoleAction,
    ) -> DeviceRoleRequest {
        let nonce = crate::auth::challenge(State(db.clone()))
            .await
            .ok()
            .unwrap()
            .0
            .nonce;

        let target_public_key = SigningKey::from_bytes(&[target_seed; 32])
            .verifying_key()
            .to_bytes();

        let message =
            device_role_message(VAULT, requester, target, &target_public_key, action, &nonce)
                .unwrap();

        DeviceRoleRequest {
            vault_id: VAULT.into(),
            client_id: requester.into(),
            target_client_id: target.into(),
            target_public_key,
            action,
            nonce,
            signature: SigningKey::from_bytes(&[requester_seed; 32])
                .sign(&message)
                .to_vec(),
        }
    }

    async fn role(db: &DatabaseConnection, client: &str) -> String {
        db.query_one(sql(
            "SELECT role FROM clients WHERE client_id = ?",
            [client.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "role")
        .unwrap()
    }

    #[tokio::test]
    async fn multiple_owner_lifecycle() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        let promote = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Promote).await;

        assert!(
            change_device_role(State(db.clone()), Json(promote),)
                .await
                .is_ok()
        );

        assert_eq!(role(&db, MEMBER).await, "owner");

        assert!(
            register(State(db.clone()), Json(registration(&db, OTHER, 12).await),)
                .await
                .is_ok()
        );

        let request = approval(&db, MEMBER, 11, OTHER, 12).await;

        assert!(approve(State(db.clone()), Json(request),).await.is_ok());

        let demote = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Demote).await;

        assert!(
            change_device_role(State(db.clone()), Json(demote),)
                .await
                .is_ok()
        );

        assert_eq!(role(&db, MEMBER).await, "member");
        assert_eq!(status(&db, MEMBER).await, "approved");

        let forbidden = role_request(&db, MEMBER, 11, OTHER, 12, DeviceRoleAction::Promote).await;

        assert_eq!(
            change_device_role(State(db.clone()), Json(forbidden),)
                .await
                .err()
                .unwrap()
                .0,
            axum::http::StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn last_owner_cannot_be_demoted() {
        let (_dir, db) = setup().await;

        let request = role_request(&db, OWNER, 10, OWNER, 10, DeviceRoleAction::Demote).await;

        assert!(
            change_device_role(State(db.clone()), Json(request),)
                .await
                .is_err()
        );

        assert_eq!(role(&db, OWNER).await, "owner");
    }

    #[tokio::test]
    async fn owner_cannot_demote_itself_even_with_another_owner() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        let promote = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Promote).await;
        assert!(
            change_device_role(State(db.clone()), Json(promote))
                .await
                .is_ok()
        );

        let self_demote = role_request(&db, OWNER, 10, OWNER, 10, DeviceRoleAction::Demote).await;
        assert_eq!(
            change_device_role(State(db.clone()), Json(self_demote))
                .await
                .err()
                .unwrap()
                .0,
            axum::http::StatusCode::BAD_REQUEST
        );

        assert_eq!(role(&db, OWNER).await, "owner");
    }

    #[tokio::test]
    async fn inactive_devices_cannot_be_promoted() {
        let (_dir, db) = setup().await;

        for state in ["pending", "removed", "revoked"] {
            db.execute(sql(
                "UPDATE clients SET status = ?
                 WHERE client_id = ?",
                [state.into(), MEMBER.into()],
            ))
            .await
            .unwrap();

            let request = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Promote).await;

            assert!(
                change_device_role(State(db.clone()), Json(request),)
                    .await
                    .is_err()
            );

            assert_eq!(role(&db, MEMBER).await, "member");
        }
    }

    #[tokio::test]
    async fn role_change_rejects_tampering_and_replay() {
        let (_dir, db) = setup().await;
        approve_member(&db).await;

        let mut request = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Promote).await;

        request.action = DeviceRoleAction::Demote;

        assert_eq!(
            change_device_role(State(db.clone()), Json(request),)
                .await
                .err()
                .unwrap()
                .0,
            axum::http::StatusCode::UNAUTHORIZED
        );

        let request = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Promote).await;

        let replay: DeviceRoleRequest =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();

        assert!(
            change_device_role(State(db.clone()), Json(request),)
                .await
                .is_ok()
        );

        let demote = role_request(&db, OWNER, 10, MEMBER, 11, DeviceRoleAction::Demote).await;

        assert!(
            change_device_role(State(db.clone()), Json(demote),)
                .await
                .is_ok()
        );

        assert_eq!(
            change_device_role(State(db.clone()), Json(replay),)
                .await
                .err()
                .unwrap()
                .0,
            axum::http::StatusCode::UNAUTHORIZED
        );

        assert_eq!(role(&db, MEMBER).await, "member");
    }
}

pub(crate) async fn change_device_access(
    State(db): State<DatabaseConnection>,
    Json(request): Json<vault_core::protocol::DeviceAccessRequest>,
) -> ResultApi<axum::http::StatusCode> {
    use crate::auth::authenticate_device;
    use vault_core::protocol::{DeviceAccessAction, device_access_message};

    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_access_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.target_public_key,
        request.action,
        &request.nonce,
    )?;

    // Only approved owners can change device access.
    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        true,
    )
    .await?;

    // Locate the exact target device.
    let target = tx
        .query_one(sql(
            "SELECT status, role
             FROM clients
             WHERE client_id = ?
             AND public_key = ?",
            [
                request.target_client_id.as_str().into(),
                request.target_public_key.to_vec().into(),
            ],
        ))
        .await?
        .ok_or_else(|| conflict("Target device or key not found"))?;

    let status: String = target.try_get("", "status")?;
    let role: String = target.try_get("", "role")?;

    // Revocation is permanent.
    if status == "revoked" {
        return Err(conflict("Device is permanently revoked"));
    }

    let new_status = match request.action {
        DeviceAccessAction::Remove => {
            if status != "approved" && status != "pending" {
                return Err(conflict("Device cannot be removed"));
            }

            "removed"
        }

        DeviceAccessAction::Revoke => {
            if status != "approved" && status != "pending" && status != "removed" {
                return Err(conflict("Device cannot be revoked"));
            }

            "revoked"
        }
    };

    // Never remove or revoke the last approved owner.
    if status == "approved" && role == "owner" {
        let owners = tx
            .query_one(sql(
                "SELECT count(*) AS count
                 FROM clients
                 WHERE status = 'approved'
                 AND role = 'owner'
                 AND public_key IS NOT NULL",
                [],
            ))
            .await?
            .ok_or_else(|| conflict("Owner count unavailable"))?;

        let count: i64 = owners.try_get("", "count")?;

        if count <= 1 {
            return Err(conflict("Cannot remove the last owner"));
        }
    }

    // Preserve the device identity but disable access.
    let result = tx
        .execute(sql(
            "UPDATE clients
             SET status = ?,
                 role = 'member',
                 approved_at = NULL,
                 revoked_at = CASE
                     WHEN ? = 'revoked' THEN unixepoch()
                     ELSE NULL
                 END
             WHERE client_id = ?
             AND public_key = ?
             AND status = ?",
            [
                new_status.into(),
                new_status.into(),
                request.target_client_id.as_str().into(),
                request.target_public_key.to_vec().into(),
                status.as_str().into(),
            ],
        ))
        .await?;

    if result.rows_affected() != 1 {
        return Err(conflict("Device status changed"));
    }

    // Remove only the target device's synchronization queue.
    tx.execute(sql(
        "DELETE FROM client_queue
         WHERE client_id = ?",
        [request.target_client_id.as_str().into()],
    ))
    .await?;

    tx.commit().await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}

pub(crate) async fn change_device_role(
    State(db): State<DatabaseConnection>,
    Json(request): Json<vault_core::protocol::DeviceRoleRequest>,
) -> ResultApi<axum::http::StatusCode> {
    use crate::auth::authenticate_device;
    use vault_core::protocol::{DeviceRoleAction, device_role_message};

    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_role_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.target_public_key,
        request.action,
        &request.nonce,
    )?;

    // Only approved owners may change device roles.
    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        true,
    )
    .await?;

    // Verify the exact target device and public key.
    let target = tx
        .query_one(sql(
            "SELECT status, role
             FROM clients
             WHERE client_id = ?
             AND public_key = ?",
            [
                request.target_client_id.as_str().into(),
                request.target_public_key.to_vec().into(),
            ],
        ))
        .await?
        .ok_or_else(|| conflict("Target device or key not found"))?;

    let status: String = target.try_get("", "status")?;
    let role: String = target.try_get("", "role")?;

    // Only approved devices may change roles.
    if status != "approved" {
        return Err(conflict("Target device is not approved"));
    }

    let new_role = match request.action {
        DeviceRoleAction::Promote => {
            if role != "member" {
                return Err(conflict("Target device is not a member"));
            }

            "owner"
        }

        DeviceRoleAction::Demote => {
            if role != "owner" {
                return Err(conflict("Target device is not an owner"));
            }

            // Never demote the last approved owner.
            let owners = tx
                .query_one(sql(
                    "SELECT count(*) AS count
                     FROM clients
                     WHERE status = 'approved'
                     AND role = 'owner'
                     AND public_key IS NOT NULL",
                    [],
                ))
                .await?
                .ok_or_else(|| conflict("Owner count unavailable"))?;

            let count: i64 = owners.try_get("", "count")?;

            if count <= 1 {
                return Err(conflict("Cannot demote the last owner"));
            }

            "member"
        }
    };

    // Change only the role, preserving all other device data.
    let result = tx
        .execute(sql(
            "UPDATE clients
             SET role = ?
             WHERE client_id = ?
             AND public_key = ?
             AND status = 'approved'
             AND role = ?",
            [
                new_role.into(),
                request.target_client_id.as_str().into(),
                request.target_public_key.to_vec().into(),
                role.as_str().into(),
            ],
        ))
        .await?;

    if result.rows_affected() != 1 {
        return Err(conflict("Device role changed"));
    }

    tx.commit().await?;

    Ok(axum::http::StatusCode::NO_CONTENT)
}
