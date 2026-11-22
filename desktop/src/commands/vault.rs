use tauri::State;
use zeroize::Zeroizing;

use crate::{
    commands::{CommandResult, message},
    state::{Session, Wallet},
};

#[tauri::command]
pub(crate) async fn vault_exists(wallet: State<'_, Wallet>) -> CommandResult<bool> {
    wallet.local.lock().await.exists().await
}

#[tauri::command]
pub(crate) async fn open_vault(
    wallet: State<'_, Wallet>,
    password: String,
    create: bool,
) -> CommandResult<()> {
    let password = Zeroizing::new(password);
    let mut session = wallet.vault.lock().await;
    let mut local = wallet.local.lock().await;
    let store = local.store().await?;
    let vault = if create {
        store.create(&password).await
    } else {
        store.unlock(&password).await
    };
    *session = Some(Session::new(vault.map_err(message)?));
    Ok(())
}

#[tauri::command]
pub(crate) async fn lock_vault(wallet: State<'_, Wallet>) -> CommandResult<()> {
    *wallet.vault.lock().await = None;
    Ok(())
}

#[tauri::command]
pub(crate) async fn delete_local_vault(wallet: State<'_, Wallet>) -> CommandResult<()> {
    let session = wallet.vault.lock().await;
    if session.is_some() {
        return Err("Lock the vault before resetting it".into());
    }
    wallet.local.lock().await.delete().await
}
