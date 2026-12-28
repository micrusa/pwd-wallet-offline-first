use std::collections::HashSet;

use sea_orm::{ConnectionTrait, TransactionTrait};
use uuid::Uuid;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

use super::{Remote, store_url};
use crate::{
    Error, Result, Vault, VaultStore,
    storage::{insert_header, replace_header, sql},
    vault::wrap_secret,
};

const SHARE_VERSION: u8 = 1;
const PAYLOAD_LEN: usize = 1 + 1 + 1 + 16 + 16 + 33; // 68 bytes

impl Vault {
    pub async fn recovery_shares(&self, threshold: u8, total: u8) -> Result<Vec<String>> {
        if threshold < 2 || threshold > total {
            return Err(Error::InvalidShareParams);
        }
        self.check_local_vault(&self.db).await?;
        let vault_id = Uuid::parse_str(&self.header.vault_id).map_err(|_| Error::Crypto)?;
        let set_id = Uuid::new_v4();
        let shares = Zeroizing::new(
            Gf256::split_bytes(
                usize::from(threshold),
                usize::from(total),
                self.secret.as_ref(),
                rand::rng(),
            )
            .map_err(|_| Error::Crypto)?,
        );
        let mut encoded = Vec::with_capacity(shares.len());
        for share_bytes in shares.iter() {
            if share_bytes.len() != 33 {
                return Err(Error::Crypto);
            }
            let mut payload = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN));
            payload.push(SHARE_VERSION);
            payload.push(threshold);
            payload.push(total);
            payload.extend_from_slice(vault_id.as_bytes());
            payload.extend_from_slice(set_id.as_bytes());
            payload.extend_from_slice(share_bytes);
            encoded.push(base64url_encode(&payload));
        }
        Ok(encoded)
    }
}

impl VaultStore {
    /// Recover a local vault's password offline using Shamir shares, or restore
    /// a vault from the server onto an empty device using Shamir shares.
    pub async fn recover<S: AsRef<str>>(
        &self,
        shares: &[S],
        password: &str,
        url: Option<&str>,
    ) -> Result<Vault> {
        let (vault_id, secret) = recover_secret(shares)?;
        let existing = self
            .db
            .query_one(sql(
                "SELECT vault_id, client_id, public_key FROM vault_header",
                [],
            ))
            .await?;

        if let Some(row) = existing {
            let existing_id: String = row.try_get("", "vault_id")?;
            let client_id: String = row.try_get("", "client_id")?;
            let stored_key: Vec<u8> = row.try_get("", "public_key")?;
            if existing_id != vault_id {
                return Err(Error::RecoveryMismatch);
            }
            let header = wrap_secret(vault_id, password, &secret)?;
            let mut vault = Vault::from_secret(self.db.clone(), header, client_id, &secret)?;
            if !stored_key.is_empty() && stored_key != vault.public_key_bytes() {
                return Err(Error::RecoveryMismatch);
            }
            let tx = self.db.begin().await?;

            vault.initialize_device_identity(&tx).await?;
            replace_header(&tx, &vault.header).await?;

            tx.commit().await?;
            return Ok(vault);
        }

        let url = url
            .filter(|u| !u.trim().is_empty())
            .ok_or(Error::RecoveryServerRequired)?;
        let remote = Remote::new(url)?;
        let client_id = Uuid::new_v4().to_string();
        let header = wrap_secret(vault_id, password, &secret)?;
        let mut vault = Vault::from_secret(self.db.clone(), header, client_id.clone(), &secret)?;
        // Recovery requires an existing server vault.

        // Verify server reachability before persisting local state.
        let nonce = remote.challenge().await?;

        let tx = self.db.begin().await?;
        insert_header(&tx, &vault.header, &client_id, &vault.public_key_bytes()).await?;
        vault.initialize_device_identity(&tx).await?;
        store_url(&tx, &remote.url).await?;

        // Persist the device identity before contacting the server.
        // A lost response must not generate a new device identity.
        tx.commit().await?;

        match remote.register_with_nonce(&vault, false, nonce).await {
            Ok(_) => Ok(vault),

            Err(Error::RegistrationConflict) => {
                self.delete_local().await?;
                Err(Error::RecoveryMismatch)
            }

            Err(Error::VaultNotFound) => {
                self.delete_local().await?;
                Err(Error::VaultNotFound)
            }

            Err(error) => Err(error),
        }
    }
}

struct ParsedShare {
    threshold: u8,
    total: u8,
    vault_id: Uuid,
    set_id: Uuid,
    bytes: Zeroizing<Vec<u8>>,
}

impl ParsedShare {
    fn parse(input: &str) -> Result<Self> {
        let payload = Zeroizing::new(base64url_decode(input.trim()).ok_or(Error::InvalidShares)?);
        if payload.len() != PAYLOAD_LEN || payload[0] != SHARE_VERSION {
            return Err(Error::InvalidShares);
        }
        let threshold = payload[1];
        let total = payload[2];
        if threshold < 2 || threshold > total {
            return Err(Error::InvalidShares);
        }
        let vault_id = Uuid::from_slice(&payload[3..19]).map_err(|_| Error::InvalidShares)?;
        let set_id = Uuid::from_slice(&payload[19..35]).map_err(|_| Error::InvalidShares)?;
        let bytes = Zeroizing::new(payload[35..68].to_vec());
        if !(1..=total).contains(&bytes[0]) {
            return Err(Error::InvalidShares);
        }
        Ok(Self {
            threshold,
            total,
            vault_id,
            set_id,
            bytes,
        })
    }
}

fn recover_secret<S: AsRef<str>>(inputs: &[S]) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let first = inputs.first().ok_or(Error::InvalidShares)?;
    let first = ParsedShare::parse(first.as_ref())?;
    let required = usize::from(first.threshold);
    if inputs.len() < required {
        return Err(Error::InvalidShares);
    }

    let mut seen_indices = HashSet::with_capacity(required);
    seen_indices.insert(first.bytes[0]);
    let mut raw_shares = Zeroizing::new(Vec::with_capacity(required));
    raw_shares.push(first.bytes.to_vec());

    for input in &inputs[1..required] {
        let share = ParsedShare::parse(input.as_ref())?;
        if share.vault_id != first.vault_id
            || share.set_id != first.set_id
            || share.threshold != first.threshold
            || share.total != first.total
            || !seen_indices.insert(share.bytes[0])
        {
            return Err(Error::InvalidShares);
        }
        raw_shares.push(share.bytes.to_vec());
    }

    let secret = Gf256::combine_bytes(raw_shares.as_slice()).map_err(|_| Error::InvalidShares)?;
    Ok((first.vault_id.to_string(), Zeroizing::new(secret)))
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let c0 = val(chunk[0])?;
        let c1 = val(chunk[1])?;
        out.push(((c0 << 2) | (c1 >> 4)) as u8);
        if chunk.len() > 2 {
            let c2 = val(chunk[2])?;
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
            if chunk.len() > 3 {
                let c3 = val(chunk[3])?;
                out.push((((c2 & 0x03) << 6) | c3) as u8);
            }
        }
    }
    Some(out)
}
