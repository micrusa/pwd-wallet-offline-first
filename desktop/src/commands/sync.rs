use std::sync::Arc;

use tauri::State;
use vault_core::SyncState;

use crate::{
    commands::{CommandResult, message},
    state::{Wallet, active, unlocked},
};

#[tauri::command]
pub(crate) async fn enable_sync(wallet: State<'_, Wallet>, url: String) -> CommandResult<()> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?.enable_sync(&url).await.map_err(message)
}

#[tauri::command]
pub(crate) async fn sync_state(wallet: State<'_, Wallet>) -> CommandResult<SyncState> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?.sync_state().await.map_err(message)
}

#[tauri::command]
pub(crate) async fn sync_now(wallet: State<'_, Wallet>) -> CommandResult<SyncState> {
    let (vault, mut closed) = {
        let session = wallet.vault.lock().await;
        let session = active(&session)?;
        (Arc::clone(&session.vault), session.closed.subscribe())
    };
    tokio::select! {
        biased;
        _ = closed.changed() => Err("Vault locked".into()),
        result = vault.sync() => result.map_err(message),
    }
}
