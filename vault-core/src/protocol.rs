use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_ENTRY_BYTES: usize = 16 * 1024;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Header {
    pub vault_id: String,
    pub format: i32,
    pub salt: Vec<u8>,
    pub wrapped_secret: Vec<u8>,
}

impl Header {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && self.format == 1
            && self.salt.len() == 16
            && self.wrapped_secret.len() == 60
    }
}

#[derive(Serialize, Deserialize)]
pub struct Registration {
    pub vault_id: String,
    pub public_key: [u8; 32],
    pub client_id: String,
    pub signature: Vec<u8>,
}

impl Registration {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok() && Uuid::parse_str(&self.client_id).is_ok()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ciphertext {
    pub format: i32,
    pub envelope: Vec<u8>,
}

impl Ciphertext {
    pub fn valid(&self) -> bool {
        self.format == 1 && (28..=MAX_ENTRY_BYTES).contains(&self.envelope.len())
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct EntryUpdate {
    pub id: String,
    pub updated_at: i64,
    pub updated_by: String,
    pub value: Option<Ciphertext>,
}

impl EntryUpdate {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.id).is_ok()
            && Uuid::parse_str(&self.updated_by).is_ok()
            && self.updated_at > 0
            && self.value.as_ref().is_none_or(Ciphertext::valid)
    }
}

/// Last-Write-Wins comparator with deterministic client_id tie-breaker.
pub fn lww_wins(incoming_at: i64, incoming_by: &str, current_at: i64, current_by: &str) -> bool {
    incoming_at > current_at || (incoming_at == current_at && incoming_by > current_by)
}

#[derive(Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct SnapshotRequest {
    pub vault_id: String,
    pub client_id: String,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct SnapshotReply {
    pub entries: Vec<EntryUpdate>,
}

#[derive(Serialize, Deserialize)]
pub struct SyncRequest {
    pub vault_id: String,
    pub client_id: String,
    pub nonce: [u8; 32],
    pub updates: Vec<EntryUpdate>,
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct SyncReply {
    pub updates: Vec<EntryUpdate>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AckItem {
    pub id: String,
    pub updated_at: i64,
    pub updated_by: String,
}

impl AckItem {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.id).is_ok()
            && Uuid::parse_str(&self.updated_by).is_ok()
            && self.updated_at > 0
    }
}

#[derive(Serialize, Deserialize)]
pub struct AckRequest {
    pub client_id: String,
    pub nonce: [u8; 32],
    pub acks: Vec<AckItem>,
    pub signature: Vec<u8>,
}

pub fn registration_message(
    vault_id: &str,
    public_key: &[u8; 32],
    client_id: &str,
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("pwdwallet/v1/register", vault_id, public_key, client_id))
}

pub fn snapshot_message(
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("pwdwallet/v1/snapshot", vault_id, client_id, nonce))
}

pub fn sync_message(
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
    updates: &[EntryUpdate],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("pwdwallet/v1/sync", vault_id, client_id, nonce, updates))
}

pub fn ack_message(
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
    acks: &[AckItem],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("pwdwallet/v1/ack", vault_id, client_id, nonce, acks))
}

pub fn random_nonce() -> Result<[u8; 32], crate::Error> {
    let mut nonce = [0; 32];
    crate::crypto::random(&mut nonce)?;
    Ok(nonce)
}

// --------------------------------------------------
// Device management
// --------------------------------------------------

pub const MAX_DEVICE_NAME_LENGTH: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub client_id: String,
    pub device_name: String,
    pub last_seen: Option<i64>,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceListRequest {
    pub vault_id: String,
    pub client_id: String,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceListReply {
    pub devices: Vec<DeviceInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceRenameRequest {
    pub vault_id: String,
    pub client_id: String,
    pub target_client_id: String,
    pub device_name: String,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl DeviceRenameRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && Uuid::parse_str(&self.target_client_id).is_ok()
            && !self.device_name.trim().is_empty()
            && self.device_name.chars().count() <= MAX_DEVICE_NAME_LENGTH
            && !self.device_name.chars().any(char::is_control)
    }
}

#[derive(Serialize, Deserialize)]
pub struct DeviceRemoveRequest {
    pub vault_id: String,
    pub client_id: String,
    pub target_client_id: String,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl DeviceRemoveRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && Uuid::parse_str(&self.target_client_id).is_ok()
            && self.client_id != self.target_client_id
    }
}

pub fn device_list_message(
    vault_id: &str,
    client_id: &str,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("pwdwallet/v1/devices/list", vault_id, client_id, nonce))
}

pub fn device_rename_message(
    vault_id: &str,
    client_id: &str,
    target_client_id: &str,
    device_name: &str,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v1/devices/rename",
        vault_id,
        client_id,
        target_client_id,
        device_name,
        nonce,
    ))
}

pub fn device_remove_message(
    vault_id: &str,
    client_id: &str,
    target_client_id: &str,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v1/devices/remove",
        vault_id,
        client_id,
        target_client_id,
        nonce,
    ))
}
