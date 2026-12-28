use crate::{
    Error, Result, Vault,
    protocol::{DeviceInfo, MAX_DEVICE_NAME_LENGTH},
};

use super::{configured_url, remote::Remote};

impl Vault {
    /// Returns the identifier of the current device.
    pub fn current_device_id(&self) -> &str {
        &self.client_id
    }

    /// Returns all devices currently registered on the sync server.
    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        let _gate = self.sync_gate.lock().await;

        self.check_local_vault(&self.db).await?;

        let remote = self.device_remote().await?;

        remote.list_devices(self).await
    }

    /// Changes the display name of a registered device.
    pub async fn rename_device(&self, target_client_id: &str, device_name: &str) -> Result<()> {
        let device_name = device_name.trim();

        if device_name.is_empty()
            || device_name.chars().count() > MAX_DEVICE_NAME_LENGTH
            || device_name.chars().any(char::is_control)
        {
            return Err(Error::InvalidDeviceName);
        }

        let _gate = self.sync_gate.lock().await;

        self.check_local_vault(&self.db).await?;

        let remote = self.device_remote().await?;

        remote
            .rename_device(self, target_client_id, device_name)
            .await
    }

    /// Removes a registered device and its pending server queue.
    ///
    /// This is not permanent cryptographic revocation.
    /// A device that still possesses the vault secret can reconnect.
    pub async fn remove_device(&self, target_client_id: &str) -> Result<()> {
        if target_client_id == self.client_id.as_str() {
            return Err(Error::CannotRemoveCurrentDevice);
        }

        let _gate = self.sync_gate.lock().await;

        self.check_local_vault(&self.db).await?;

        let remote = self.device_remote().await?;

        remote.remove_device(self, target_client_id).await
    }

    /// Creates a remote connection using the configured sync server.
    async fn device_remote(&self) -> Result<Remote> {
        let url = configured_url(&self.db)
            .await?
            .ok_or(Error::SyncNotConfigured)?;

        Remote::new(&url)
    }
}

impl Vault {
    pub async fn approve_device(&self, target: &str) -> Result<()> {
        let _gate = self.sync_gate.lock().await;
        self.check_local_vault(&self.db).await?;
        self.device_remote()
            .await?
            .approve_device(self, target)
            .await
    }

    pub async fn revoke_device(&self, target: &str) -> Result<()> {
        let _gate = self.sync_gate.lock().await;
        self.check_local_vault(&self.db).await?;
        self.device_remote()
            .await?
            .change_access(self, target, crate::protocol::DeviceAccessAction::Revoke)
            .await
    }

    pub async fn promote_device(&self, target: &str) -> Result<()> {
        let _gate = self.sync_gate.lock().await;
        self.check_local_vault(&self.db).await?;
        self.device_remote()
            .await?
            .change_role(self, target, crate::protocol::DeviceRoleAction::Promote)
            .await
    }

    pub async fn demote_device(&self, target: &str) -> Result<()> {
        if target == self.client_id.as_str() {
            return Err(Error::CannotDemoteCurrentDevice);
        }
        let _gate = self.sync_gate.lock().await;
        self.check_local_vault(&self.db).await?;
        self.device_remote()
            .await?
            .change_role(self, target, crate::protocol::DeviceRoleAction::Demote)
            .await
    }
}
