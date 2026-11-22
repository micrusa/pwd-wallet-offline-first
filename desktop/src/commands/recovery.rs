use tauri::State;
use zeroize::Zeroizing;

use crate::{
    commands::{CommandResult, message},
    state::{Session, Wallet, unlocked},
};

#[tauri::command]
pub(crate) async fn recovery_shares(
    wallet: State<'_, Wallet>,
    threshold: u8,
    total: u8,
) -> CommandResult<Vec<String>> {
    let session = wallet.vault.lock().await;
    unlocked(&session)?
        .recovery_shares(threshold, total)
        .await
        .map_err(message)
}

#[tauri::command]
pub(crate) async fn recover_vault(
    wallet: State<'_, Wallet>,
    shares: Vec<String>,
    password: String,
    url: Option<String>,
) -> CommandResult<()> {
    let shares = Zeroizing::new(shares);
    let password = Zeroizing::new(password);
    let mut session = wallet.vault.lock().await;
    if session.is_some() {
        return Err("Lock the vault before recovering it".into());
    }
    let mut local = wallet.local.lock().await;
    let vault = local
        .store()
        .await?
        .recover(&shares, &password, url.as_deref())
        .await
        .map_err(message)?;
    *session = Some(Session::new(vault));
    Ok(())
}
