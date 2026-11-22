use std::sync::Arc;

use tokio::sync::{Mutex, watch};
use vault_core::Vault;

use crate::{commands::CommandResult, local::LocalWallet};

pub(crate) struct Wallet {
    pub(crate) local: Mutex<LocalWallet>,
    pub(crate) vault: Mutex<Option<Session>>,
}

pub(crate) struct Session {
    pub(crate) vault: Arc<Vault>,
    pub(crate) closed: watch::Sender<()>,
}

impl Session {
    pub(crate) fn new(vault: Vault) -> Self {
        Self {
            vault: Arc::new(vault),
            closed: watch::channel(()).0,
        }
    }
}

pub(crate) fn active(session: &Option<Session>) -> CommandResult<&Session> {
    session
        .as_ref()
        .ok_or_else(|| "Unlock the vault first".into())
}

pub(crate) fn unlocked(session: &Option<Session>) -> CommandResult<&Vault> {
    Ok(&active(session)?.vault)
}
