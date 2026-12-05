use axum::{Json, extract::State, http::StatusCode};
use ed25519_dalek::{Signature, VerifyingKey};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use vault_core::protocol::{Challenge, random_nonce};

use crate::{
    database::{load_vault, sql},
    error::{ApiError, ResultApi, unauthorized},
};

pub(crate) fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> ResultApi<()> {
    let key = VerifyingKey::from_bytes(key.try_into().map_err(|_| unauthorized())?)
        .map_err(|_| unauthorized())?;
    let signature = Signature::from_slice(signature).map_err(|_| unauthorized())?;
    key.verify_strict(message, &signature)
        .map_err(|_| unauthorized())
}

pub(crate) async fn challenge(State(db): State<DatabaseConnection>) -> ResultApi<Json<Challenge>> {
    let nonce = random_nonce().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to generate challenge",
        )
    })?;
    let tx = db.begin().await?;
    load_vault(&tx).await?;
    tx.execute_unprepared("DELETE FROM challenges WHERE expiry < unixepoch()")
        .await?;
    let result = tx
        .execute(sql(
            "INSERT INTO challenges (nonce, expiry)
             SELECT ?, unixepoch() + 60
             WHERE (SELECT count(*) FROM challenges) < 128
             ON CONFLICT(nonce) DO NOTHING",
            [nonce.to_vec().into()],
        ))
        .await?;
    if result.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many pending challenges",
        ));
    }
    tx.commit().await?;
    Ok(Json(Challenge { nonce }))
}

pub(crate) async fn consume_challenge(
    db: &impl ConnectionTrait,
    nonce: &[u8; 32],
) -> ResultApi<()> {
    let consumed = db
        .execute(sql(
            "DELETE FROM challenges WHERE nonce = ? AND expiry >= unixepoch()",
            [nonce.to_vec().into()],
        ))
        .await?;
    if consumed.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

/// Authenticate a request using an approved device's
/// individual signing key.
pub(crate) async fn authenticate_device(
    db: &sea_orm::DatabaseTransaction,
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
    signature: &[u8],
    message: &[u8],
    require_owner: bool,
) -> ResultApi<()> {
    let (stored_vault_id, _) = load_vault(db).await?;

    if stored_vault_id != vault_id {
        return Err(unauthorized());
    }

    let device = db
        .query_one(sql(
            "SELECT public_key, role FROM clients
         WHERE client_id = ?
         AND status = 'approved'
         AND public_key IS NOT NULL",
            [client_id.into()],
        ))
        .await?
        .ok_or_else(unauthorized)?;

    let public_key: Vec<u8> = device.try_get("", "public_key")?;

    let role: String = device.try_get("", "role")?;

    if require_owner && role != "owner" {
        return Err(unauthorized());
    }

    verify(&public_key, message, signature)?;

    consume_challenge(db, nonce).await?;

    db.execute(sql(
        "UPDATE clients
         SET last_seen = unixepoch()
         WHERE client_id = ?",
        [client_id.into()],
    ))
    .await?;

    Ok(())
}

#[cfg(test)]
mod device_authentication_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use vault_core::protocol::snapshot_message;

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    const DEVICE: &str = "22222222-2222-4222-8222-222222222222";

    async fn check_authentication(
        status: &str,
        role: &str,
        require_owner: bool,
        signing_seed: u8,
        requested_vault: &str,
        expired: bool,
        replay: bool,
        expected_success: bool,
    ) {
        let dir = tempfile::tempdir().unwrap();

        let db = crate::database::open(&dir.path().join("server.sqlite"))
            .await
            .unwrap();

        let account_key = SigningKey::from_bytes(&[7; 32]);
        let device_key = SigningKey::from_bytes(&[10; 32]);

        db.execute(sql(
            "INSERT INTO vault
             (singleton, vault_id, public_key)
             VALUES (1, ?, ?)",
            [
                VAULT.into(),
                account_key.verifying_key().to_bytes().to_vec().into(),
            ],
        ))
        .await
        .unwrap();

        let public_key = if status == "legacy" {
            None
        } else {
            Some(device_key.verifying_key().to_bytes().to_vec())
        };

        db.execute(sql(
            "INSERT INTO clients
             (client_id, public_key, status, role)
             VALUES (?, ?, ?, ?)",
            [DEVICE.into(), public_key.into(), status.into(), role.into()],
        ))
        .await
        .unwrap();

        let nonce = [42u8; 32];

        let expiry = if expired {
            "unixepoch() - 60"
        } else {
            "unixepoch() + 60"
        };

        db.execute(sql(
            &format!(
                "INSERT INTO challenges (nonce, expiry)
                 VALUES (?, {expiry})"
            ),
            [nonce.to_vec().into()],
        ))
        .await
        .unwrap();

        let message = snapshot_message(requested_vault, DEVICE, &nonce).unwrap();

        let signer = SigningKey::from_bytes(&[signing_seed; 32]);

        let signature = signer.sign(&message).to_bytes();

        let tx = db.begin().await.unwrap();

        let result = authenticate_device(
            &tx,
            requested_vault,
            DEVICE,
            &nonce,
            &signature,
            &message,
            require_owner,
        )
        .await;

        if expected_success {
            assert!(result.is_ok());
            tx.commit().await.unwrap();
        } else {
            assert_eq!(result.err().unwrap().0, StatusCode::UNAUTHORIZED);
            tx.rollback().await.unwrap();
        }

        if replay {
            let tx = db.begin().await.unwrap();

            let result = authenticate_device(
                &tx,
                requested_vault,
                DEVICE,
                &nonce,
                &signature,
                &message,
                require_owner,
            )
            .await;

            assert_eq!(result.err().unwrap().0, StatusCode::UNAUTHORIZED);

            tx.rollback().await.unwrap();
        }
    }

    #[tokio::test]
    async fn approved_owner_is_authenticated() {
        check_authentication("approved", "owner", true, 10, VAULT, false, false, true).await;
    }

    #[tokio::test]
    async fn approved_member_is_authenticated() {
        check_authentication("approved", "member", false, 10, VAULT, false, false, true).await;
    }

    #[tokio::test]
    async fn member_cannot_perform_owner_operation() {
        check_authentication("approved", "member", true, 10, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn pending_device_is_rejected() {
        check_authentication("pending", "member", false, 10, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn removed_device_is_rejected() {
        check_authentication("removed", "member", false, 10, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn revoked_device_is_rejected() {
        check_authentication("revoked", "member", false, 10, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn legacy_device_is_rejected() {
        check_authentication("legacy", "member", false, 10, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn account_key_cannot_authenticate_device() {
        check_authentication("approved", "owner", false, 7, VAULT, false, false, false).await;
    }

    #[tokio::test]
    async fn wrong_vault_is_rejected() {
        check_authentication("approved", "owner", false, 10, DEVICE, false, false, false).await;
    }

    #[tokio::test]
    async fn challenge_cannot_be_replayed() {
        check_authentication("approved", "owner", false, 10, VAULT, false, true, true).await;
    }

    #[tokio::test]
    async fn expired_challenge_is_rejected() {
        check_authentication("approved", "owner", false, 10, VAULT, true, false, false).await;
    }
}
