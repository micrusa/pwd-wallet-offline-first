mod accounts;
mod auth;
mod database;
mod devices;
mod device_security;
mod error;
mod replication;

use std::path::Path;

use axum::{Router, extract::DefaultBodyLimit, routing::post};
use sea_orm::DbErr;

pub async fn app(path: &Path) -> Result<Router, DbErr> {
    let db = database::open(path).await?;

    Ok(Router::new()
        .route("/v1/vault", post(accounts::register))
        .route("/v1/challenge", post(auth::challenge))
        .route("/v1/snapshot", post(replication::snapshot))
        .route("/v1/sync", post(replication::sync))
        .route("/v1/ack", post(replication::ack))
        .route("/v1/devices/list", post(devices::list))
        .route("/v1/devices/rename", post(devices::rename))
        .route("/v1/devices/remove", post(devices::remove))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(db))
}
