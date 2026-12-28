use std::time::Duration;

use ed25519_dalek::Signer;
use reqwest::{Client, RequestBuilder, Response, StatusCode, Url, redirect::Policy};

use crate::{
    Error, Result, Vault,
    protocol::{
        AckItem, AckRequest, Challenge, DeviceAccessAction, DeviceAccessRequest,
        DeviceApprovalRequest, DeviceInfo, DeviceListReply, DeviceListRequest,
        DeviceRegistrationReply, DeviceRegistrationRequest, DeviceRenameRequest, DeviceRoleAction,
        DeviceRoleRequest, EntryUpdate, SnapshotReply, SnapshotRequest, SyncReply, SyncRequest,
        ack_message, device_access_message, device_approval_message, device_list_message,
        device_registration_message, device_rename_message, device_role_message, snapshot_message,
        sync_message,
    },
};

pub(super) struct Remote {
    pub(super) client: Client,
    pub(super) url: Url,
}

impl Remote {
    pub(super) fn new(input: &str) -> Result<Self> {
        let mut url = Url::parse(input.trim()).map_err(|_| Error::ServerUrl)?;

        let loopback = match url.host() {
            Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
            Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
            Some(url::Host::Domain(host)) => host == "localhost",
            None => false,
        };

        if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::ServerUrl);
        }

        if !url.path().ends_with('/') {
            url.path_segments_mut()
                .map_err(|_| Error::ServerUrl)?
                .push("");
        }

        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(Policy::none())
            .build()
            .map_err(|_| Error::Network)?;

        Ok(Self { client, url })
    }

    fn endpoint(&self, path: &str) -> Url {
        self.url.join(path).expect("valid relative API path")
    }

    async fn send(&self, request: RequestBuilder) -> Result<Response> {
        let response = request.send().await.map_err(|_| Error::Network)?;

        match response.status() {
            status if status.is_success() => Ok(response),
            StatusCode::NOT_FOUND => Err(Error::VaultNotFound),
            StatusCode::UNAUTHORIZED => Err(Error::Authentication),
            StatusCode::CONFLICT => Err(Error::RegistrationConflict),
            status => Err(Error::ServerStatus(status.as_u16())),
        }
    }

    pub(super) async fn challenge(&self) -> Result<[u8; 32]> {
        let challenge: Challenge = self
            .send(self.client.post(self.endpoint("v1/challenge")))
            .await?
            .json()
            .await
            .map_err(|_| Error::InvalidSnapshot)?;

        Ok(challenge.nonce)
    }

    pub(super) async fn register(
        &self,
        vault: &Vault,
        allow_create: bool,
    ) -> Result<DeviceRegistrationReply> {
        let nonce = self.challenge().await?;
        self.register_with_nonce(vault, allow_create, nonce).await
    }

    pub(super) async fn register_with_nonce(
        &self,
        vault: &Vault,
        allow_create: bool,
        nonce: [u8; 32],
    ) -> Result<DeviceRegistrationReply> {
        let account_public_key = vault.signer.verifying_key().to_bytes();
        let device_public_key = vault.device_public_key()?;

        let message = device_registration_message(
            &vault.header.vault_id,
            &vault.client_id,
            &account_public_key,
            &device_public_key,
            &nonce,
            allow_create,
        )?;

        let device_signer = vault.device_signer.as_ref().ok_or(Error::Crypto)?;

        self.send(
            self.client
                .post(self.endpoint("v1/vault"))
                .json(&DeviceRegistrationRequest {
                    vault_id: vault.header.vault_id.clone(),
                    client_id: vault.client_id.clone(),
                    account_public_key,
                    device_public_key,
                    nonce,
                    allow_create,
                    account_signature: vault.signer.sign(&message).to_vec(),
                    device_signature: device_signer.sign(&message).to_vec(),
                }),
        )
        .await?
        .json()
        .await
        .map_err(|_| Error::InvalidSnapshot)
    }

    pub(super) async fn snapshot(&self, vault: &Vault) -> Result<SnapshotReply> {
        let nonce = self.challenge().await?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&snapshot_message(
                &vault.header.vault_id,
                &vault.client_id,
                &nonce,
            )?);

        self.send(
            self.client
                .post(self.endpoint("v1/snapshot"))
                .json(&SnapshotRequest {
                    vault_id: vault.header.vault_id.clone(),
                    client_id: vault.client_id.clone(),
                    nonce,
                    signature: signature.to_vec(),
                }),
        )
        .await?
        .json()
        .await
        .map_err(|_| Error::InvalidSnapshot)
    }

    pub(super) async fn sync(&self, vault: &Vault, updates: Vec<EntryUpdate>) -> Result<SyncReply> {
        let nonce = self.challenge().await?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&sync_message(
                &vault.header.vault_id,
                &vault.client_id,
                &nonce,
                &updates,
            )?);

        self.send(
            self.client
                .post(self.endpoint("v1/sync"))
                .json(&SyncRequest {
                    vault_id: vault.header.vault_id.clone(),
                    client_id: vault.client_id.clone(),
                    nonce,
                    updates,
                    signature: signature.to_vec(),
                }),
        )
        .await?
        .json()
        .await
        .map_err(|_| Error::InvalidSnapshot)
    }

    pub(super) async fn ack(&self, vault: &Vault, acks: Vec<AckItem>) -> Result<()> {
        let nonce = self.challenge().await?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&ack_message(
                &vault.header.vault_id,
                &vault.client_id,
                &nonce,
                &acks,
            )?);

        self.send(self.client.post(self.endpoint("v1/ack")).json(&AckRequest {
            client_id: vault.client_id.clone(),
            nonce,
            acks,
            signature: signature.to_vec(),
        }))
        .await?;

        Ok(())
    }

    // Device management

    pub(super) async fn list_devices(&self, vault: &Vault) -> Result<Vec<DeviceInfo>> {
        let nonce = self.challenge().await?;

        let signature =
            vault
                .device_signer
                .as_ref()
                .ok_or(Error::Crypto)?
                .sign(&device_list_message(
                    &vault.header.vault_id,
                    &vault.client_id,
                    &nonce,
                )?);

        let reply: DeviceListReply =
            self.send(self.client.post(self.endpoint("v1/devices/list")).json(
                &DeviceListRequest {
                    vault_id: vault.header.vault_id.clone(),
                    client_id: vault.client_id.clone(),
                    nonce,
                    signature: signature.to_vec(),
                },
            ))
            .await?
            .json()
            .await
            .map_err(|_| Error::InvalidSnapshot)?;

        Ok(reply.devices)
    }

    pub(super) async fn rename_device(
        &self,
        vault: &Vault,
        target_client_id: &str,
        device_name: &str,
    ) -> Result<()> {
        let nonce = self.challenge().await?;

        let signature =
            vault
                .device_signer
                .as_ref()
                .ok_or(Error::Crypto)?
                .sign(&device_rename_message(
                    &vault.header.vault_id,
                    &vault.client_id,
                    target_client_id,
                    device_name,
                    &nonce,
                )?);

        self.send(self.client.post(self.endpoint("v1/devices/rename")).json(
            &DeviceRenameRequest {
                vault_id: vault.header.vault_id.clone(),
                client_id: vault.client_id.clone(),
                target_client_id: target_client_id.to_string(),
                device_name: device_name.to_string(),
                nonce,
                signature: signature.to_vec(),
            },
        ))
        .await
        .map_err(|error| match error {
            Error::VaultNotFound => Error::DeviceNotFound,
            other => other,
        })?;

        Ok(())
    }

    async fn target_key(&self, vault: &Vault, target: &str) -> Result<[u8; 32]> {
        self.list_devices(vault)
            .await?
            .into_iter()
            .find(|device| device.client_id == target)
            .and_then(|device| device.public_key)
            .and_then(|key| key.try_into().ok())
            .ok_or(Error::DeviceNotFound)
    }

    pub(super) async fn remove_device(&self, vault: &Vault, target: &str) -> Result<()> {
        self.change_access(vault, target, DeviceAccessAction::Remove)
            .await
    }

    pub(super) async fn change_access(
        &self,
        vault: &Vault,
        target: &str,
        action: DeviceAccessAction,
    ) -> Result<()> {
        let target_public_key = self.target_key(vault, target).await?;
        let nonce = self.challenge().await?;

        let message = device_access_message(
            &vault.header.vault_id,
            &vault.client_id,
            target,
            &target_public_key,
            action,
            &nonce,
        )?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&message)
            .to_vec();

        self.send(self.client.post(self.endpoint("v1/devices/access")).json(
            &DeviceAccessRequest {
                vault_id: vault.header.vault_id.clone(),
                client_id: vault.client_id.clone(),
                target_client_id: target.into(),
                target_public_key,
                action,
                nonce,
                signature,
            },
        ))
        .await?;

        Ok(())
    }

    pub(super) async fn approve_device(&self, vault: &Vault, target: &str) -> Result<()> {
        let target_public_key = self.target_key(vault, target).await?;
        let nonce = self.challenge().await?;

        let message = device_approval_message(
            &vault.header.vault_id,
            &vault.client_id,
            target,
            &target_public_key,
            &nonce,
        )?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&message)
            .to_vec();

        self.send(self.client.post(self.endpoint("v1/devices/approve")).json(
            &DeviceApprovalRequest {
                vault_id: vault.header.vault_id.clone(),
                client_id: vault.client_id.clone(),
                target_client_id: target.into(),
                target_public_key,
                nonce,
                signature,
            },
        ))
        .await?;

        Ok(())
    }

    pub(super) async fn change_role(
        &self,
        vault: &Vault,
        target: &str,
        action: DeviceRoleAction,
    ) -> Result<()> {
        let target_public_key = self.target_key(vault, target).await?;
        let nonce = self.challenge().await?;

        let message = device_role_message(
            &vault.header.vault_id,
            &vault.client_id,
            target,
            &target_public_key,
            action,
            &nonce,
        )?;

        let signature = vault
            .device_signer
            .as_ref()
            .ok_or(Error::Crypto)?
            .sign(&message)
            .to_vec();

        self.send(
            self.client
                .post(self.endpoint("v1/devices/role"))
                .json(&DeviceRoleRequest {
                    vault_id: vault.header.vault_id.clone(),
                    client_id: vault.client_id.clone(),
                    target_client_id: target.into(),
                    target_public_key,
                    action,
                    nonce,
                    signature,
                }),
        )
        .await?;

        Ok(())
    }
}
