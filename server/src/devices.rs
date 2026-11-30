use axum::{Json, extract::State, http::StatusCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, TransactionTrait};
use vault_core::protocol::{
    DeviceInfo, DeviceListReply, DeviceListRequest, DeviceRemoveRequest, DeviceRenameRequest,
    device_list_message, device_remove_message, device_rename_message,
};

use crate::{
    auth::{consume_challenge, verify},
    database::{load_vault, sql},
    error::{ApiError, ResultApi, bad_request, conflict, unauthorized},
};

// Authenticate a device management request.
async fn authenticate(
    db: &impl ConnectionTrait,
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
    signature: &[u8],
    message: &[u8],
) -> ResultApi<()> {
    let (stored_vault_id, public_key) = load_vault(db).await?;

    if stored_vault_id != vault_id {
        return Err(conflict("The server contains a different vault"));
    }

    verify(&public_key, message, signature)?;
    consume_challenge(db, nonce).await?;

    // Only registered clients can manage devices.
    let result = db
        .execute(sql(
            "UPDATE clients
             SET last_seen = unixepoch()
             WHERE client_id = ?",
            [client_id.into()],
        ))
        .await?;

    if result.rows_affected() != 1 {
        return Err(unauthorized());
    }

    Ok(())
}

// Return all registered devices.
pub(crate) async fn list(
    State(db): State<DatabaseConnection>,
    Json(request): Json<DeviceListRequest>,
) -> ResultApi<Json<DeviceListReply>> {
    if request.client_id.is_empty() || request.vault_id.is_empty() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_list_message(&request.vault_id, &request.client_id, &request.nonce)?;

    authenticate(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
    )
    .await?;

    let rows = tx
        .query_all(sql(
            "SELECT client_id, device_name, last_seen
             FROM clients
             ORDER BY last_seen DESC, client_id ASC",
            [],
        ))
        .await?;

    let devices = rows
        .into_iter()
        .map(|row| {
            Ok::<DeviceInfo, DbErr>(DeviceInfo {
                client_id: row.try_get("", "client_id")?,
                device_name: row.try_get("", "device_name")?,
                last_seen: row.try_get("", "last_seen")?,
            })
        })
        .collect::<Result<Vec<_>, DbErr>>()?;

    tx.commit().await?;

    Ok(Json(DeviceListReply { devices }))
}

// Rename a registered device.
pub(crate) async fn rename(
    State(db): State<DatabaseConnection>,
    Json(request): Json<DeviceRenameRequest>,
) -> ResultApi<StatusCode> {
    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_rename_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.device_name,
        &request.nonce,
    )?;

    authenticate(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
    )
    .await?;

    let result = tx
        .execute(sql(
            "UPDATE clients
             SET device_name = ?
             WHERE client_id = ?",
            [
                request.device_name.trim().into(),
                request.target_client_id.as_str().into(),
            ],
        ))
        .await?;

    if result.rows_affected() == 0 {
        tx.commit().await?;
        return Err(ApiError(StatusCode::NOT_FOUND, "Device not found"));
    }

    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

// Remove a registered device and its pending queue.
pub(crate) async fn remove(
    State(db): State<DatabaseConnection>,
    Json(request): Json<DeviceRemoveRequest>,
) -> ResultApi<StatusCode> {
    if !request.valid() {
        return Err(bad_request());
    }

    let tx = db.begin().await?;

    let message = device_remove_message(
        &request.vault_id,
        &request.client_id,
        &request.target_client_id,
        &request.nonce,
    )?;

    authenticate(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
    )
    .await?;

    // The foreign key's ON DELETE CASCADE also removes
    // pending queue entries belonging to this client.
    let result = tx
        .execute(sql(
            "DELETE FROM clients WHERE client_id = ?",
            [request.target_client_id.as_str().into()],
        ))
        .await?;

    if result.rows_affected() == 0 {
        tx.commit().await?;
        return Err(ApiError(StatusCode::NOT_FOUND, "Device not found"));
    }

    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}
