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

pub(crate) async fn challenge(
    State(db): State<DatabaseConnection>,
) -> ResultApi<Json<Challenge>> {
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
