use std::time::Duration;

use ed25519_dalek::Signer;
use reqwest::{Client, RequestBuilder, Response, StatusCode, Url, redirect::Policy};

use crate::{
    Error, Result, Vault,
    protocol::{
        AckItem, AckRequest, Challenge, EntryUpdate, Registration, SnapshotReply, SnapshotRequest,
        SyncReply, SyncRequest, ack_message, registration_message, snapshot_message, sync_message,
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

    async fn challenge(&self) -> Result<[u8; 32]> {
        let challenge: Challenge = self
            .send(self.client.post(self.endpoint("v1/challenge")))
            .await?
            .json()
            .await
            .map_err(|_| Error::InvalidSnapshot)?;
        Ok(challenge.nonce)
    }

    pub(super) async fn register(&self, vault: &Vault) -> Result<()> {
        let public_key = vault.signer.verifying_key().to_bytes();
        let signature = vault.signer.sign(&registration_message(
            &vault.header.vault_id,
            &public_key,
            &vault.client_id,
        )?);
        self.send(
            self.client
                .post(self.endpoint("v1/vault"))
                .json(&Registration {
                    vault_id: vault.header.vault_id.clone(),
                    public_key,
                    client_id: vault.client_id.clone(),
                    signature: signature.to_vec(),
                }),
        )
        .await?;
        Ok(())
    }

    pub(super) async fn snapshot(&self, vault: &Vault) -> Result<SnapshotReply> {
        let nonce = self.challenge().await?;
        let signature = vault.signer.sign(&snapshot_message(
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
        let signature = vault.signer.sign(&sync_message(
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
        let signature = vault.signer.sign(&ack_message(
            &vault.header.vault_id,
            &vault.client_id,
            &nonce,
            &acks,
        )?);
        self.send(
            self.client
                .post(self.endpoint("v1/ack"))
                .json(&AckRequest {
                    client_id: vault.client_id.clone(),
                    nonce,
                    acks,
                    signature: signature.to_vec(),
                }),
        )
        .await?;
        Ok(())
    }
}
