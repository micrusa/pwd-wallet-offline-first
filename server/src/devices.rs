use axum::{Json, extract::State, http::StatusCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, TransactionTrait};
use vault_core::protocol::{
    DeviceInfo, DeviceListReply, DeviceListRequest, DeviceRemoveRequest, DeviceRenameRequest,
    device_list_message, device_remove_message, device_rename_message,
};

use crate::{
    auth::authenticate_device,
    database::sql,
    error::{ApiError, ResultApi, bad_request},
};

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
            "SELECT client_id, device_name, last_seen, public_key, status, role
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
                public_key: row.try_get("", "public_key")?,
                status: match row.try_get::<String>("", "status")?.as_str() {
                    "legacy" => vault_core::protocol::DeviceStatus::Legacy,
                    "pending" => vault_core::protocol::DeviceStatus::Pending,
                    "approved" => vault_core::protocol::DeviceStatus::Approved,
                    "removed" => vault_core::protocol::DeviceStatus::Removed,
                    "revoked" => vault_core::protocol::DeviceStatus::Revoked,
                    _ => return Err(DbErr::Custom("Invalid device status".into())),
                },
                role: match row.try_get::<String>("", "role")?.as_str() {
                    "owner" => vault_core::protocol::DeviceRole::Owner,
                    "member" => vault_core::protocol::DeviceRole::Member,
                    _ => return Err(DbErr::Custom("Invalid device role".into())),
                },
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

    authenticate_device(
        &tx,
        &request.vault_id,
        &request.client_id,
        &request.nonce,
        &request.signature,
        &message,
        request.client_id != request.target_client_id,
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
