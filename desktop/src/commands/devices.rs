use std::sync::Arc;

use tauri::State;
use vault_core::protocol::DeviceInfo;

use crate::{
    commands::{CommandResult, message},
    state::{Wallet, active, unlocked},
};

#[tauri::command]
pub(crate) async fn current_device_id(wallet: State<'_, Wallet>) -> CommandResult<String> {
    let session = wallet.vault.lock().await;

    Ok(unlocked(&session)?.current_device_id().to_string())
}

#[tauri::command]
pub(crate) async fn list_devices(wallet: State<'_, Wallet>) -> CommandResult<Vec<DeviceInfo>> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.list_devices() => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn rename_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
    device_name: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.rename_device(
            &target_client_id,
            &device_name,
        ) => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn remove_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.remove_device(
            &target_client_id,
        ) => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn approve_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.approve_device(
            &target_client_id,
        ) => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn revoke_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.revoke_device(
            &target_client_id,
        ) => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn promote_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.promote_device(
            &target_client_id,
        ) => result.map_err(message),
    }
}

#[tauri::command]
pub(crate) async fn demote_device(
    wallet: State<'_, Wallet>,
    target_client_id: String,
) -> CommandResult<()> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;

        (Arc::clone(&session.vault), session.closed.subscribe())
    };

    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.demote_device(
            &target_client_id,
        ) => result.map_err(message),
    }
}
