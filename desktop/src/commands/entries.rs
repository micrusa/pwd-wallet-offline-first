use tauri::State;
use vault_core::{EditableEntry, EntryFields, EntrySummary};

use crate::{
    commands::{CommandResult, message},
    state::{Wallet, unlocked},
};

#[tauri::command]
pub(crate) async fn list_entries(wallet: State<'_, Wallet>) -> CommandResult<Vec<EntrySummary>> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?.list().await.map_err(message)
}

#[tauri::command]
pub(crate) async fn get_entry(
    wallet: State<'_, Wallet>,
    id: String,
) -> CommandResult<EditableEntry> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?.editable(&id).await.map_err(message)
}

#[tauri::command]
pub(crate) async fn save_entry(
    wallet: State<'_, Wallet>,
    id: Option<String>,
    version: Option<String>,
    fields: EntryFields,
) -> CommandResult<()> {
    let session = wallet.vault.lock().await;
    let vault = unlocked(&session)?;
    match id {
        Some(id) => vault.update_checked(&id, &fields, version.as_deref()).await,
        None => vault.add(&fields).await.map(|_| ()),
    }
    .map_err(message)
}

#[tauri::command]
pub(crate) async fn delete_entry(
    wallet: State<'_, Wallet>,
    id: String,
    version: String,
) -> CommandResult<()> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?
        .delete_checked(&id, Some(&version))
        .await
        .map_err(message)
}

#[tauri::command]
pub(crate) async fn conflict_versions(
    wallet: State<'_, Wallet>,
    id: String,
) -> CommandResult<Vec<vault_core::ConflictVersion>> {
    let session = wallet.vault.lock().await;

    unlocked(&session)?
        .conflict_versions(&id)
        .await
        .map_err(message)
}

#[tauri::command]
pub(crate) async fn resolve_conflict(
    wallet: State<'_, Wallet>,
    id: String,
    selected: vault_core::version_vector::VersionVector,
    expected: Vec<vault_core::version_vector::VersionVector>,
) -> CommandResult<()> {
    let session = wallet.vault.lock().await;

    unlocked(&session)?
        .resolve_conflict(&id, selected, expected)
        .await
        .map_err(message)
}
