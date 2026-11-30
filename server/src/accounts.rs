use axum::{Json, extract::State, http::StatusCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use vault_core::protocol::{Registration, registration_message};

use crate::{
    auth::verify,
    database::sql,
    error::{ResultApi, bad_request, conflict},
};

pub(crate) async fn register(
    State(db): State<DatabaseConnection>,
    Json(registration): Json<Registration>,
) -> ResultApi<StatusCode> {
    if !registration.valid() {
        return Err(bad_request());
    }
    verify(
        &registration.public_key,
        &registration_message(
            &registration.vault_id,
            &registration.public_key,
            &registration.client_id,
        )?,
        &registration.signature,
    )?;

    let tx = db.begin().await?;
    let inserted = tx
        .execute(sql(
            "INSERT INTO vault (singleton, vault_id, public_key) VALUES (1, ?, ?)
             ON CONFLICT(singleton) DO NOTHING",
            [
                registration.vault_id.as_str().into(),
                registration.public_key.to_vec().into(),
            ],
        ))
        .await?;
    if inserted.rows_affected() == 0 {
        let row = tx
            .query_one(sql("SELECT vault_id, public_key FROM vault", []))
            .await?
            .ok_or_else(|| conflict("The server already contains a different vault"))?;
        let stored_id: String = row.try_get("", "vault_id")?;
        let stored_key: Vec<u8> = row.try_get("", "public_key")?;
        if stored_id != registration.vault_id || stored_key != registration.public_key {
            return Err(conflict("The server already contains a different vault"));
        }
    }
    tx.execute(sql(
        "INSERT INTO clients (client_id, last_seen)
         VALUES (?, unixepoch())
         ON CONFLICT(client_id) DO UPDATE SET
             last_seen = excluded.last_seen",
        [registration.client_id.as_str().into()],
    ))
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
