mod accounts;
mod auth;
mod database;
mod device_security;
mod devices;
mod error;
mod replication;

use std::path::Path;

use axum::{Router, extract::DefaultBodyLimit, routing::post};
use sea_orm::DbErr;

pub async fn app(path: &Path) -> Result<Router, DbErr> {
    let db = database::open(path).await?;

    Ok(Router::new()
        .route("/v1/vault", post(device_security::register))
        .route("/v1/challenge", post(auth::challenge))
        .route("/v1/snapshot", post(replication::secure_snapshot))
        .route("/v1/sync", post(replication::secure_sync))
        .route("/v1/ack", post(replication::secure_ack))
        .route("/v1/devices/list", post(devices::list))
        .route("/v1/devices/rename", post(devices::rename))
        .route("/v1/devices/approve", post(device_security::approve))
        .route(
            "/v1/devices/access",
            post(device_security::change_device_access),
        )
        .route(
            "/v1/devices/role",
            post(device_security::change_device_role),
        )
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(db))
}
