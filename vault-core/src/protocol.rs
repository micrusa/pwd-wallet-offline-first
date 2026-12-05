use crate::version_vector::VersionVector;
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
    pub version_vector: VersionVector,
    pub id: String,
    pub updated_at: i64,
    pub updated_by: String,
    pub value: Option<Ciphertext>,
}

impl EntryUpdate {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.id).is_ok()
            && Uuid::parse_str(&self.updated_by).is_ok()
            && self.version_vector.valid()
            && self.version_vector.get(&self.updated_by) > 0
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
    pub version_vector: VersionVector,
    pub id: String,
    pub updated_at: i64,
    pub updated_by: String,
}

impl AckItem {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.id).is_ok()
            && Uuid::parse_str(&self.updated_by).is_ok()
            && self.version_vector.valid()
            && self.version_vector.get(&self.updated_by) > 0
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
    pub public_key: Option<Vec<u8>>,
    pub status: DeviceStatus,
    pub role: DeviceRole,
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

// --------------------------------------------------
// Individual device authentication
// --------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Legacy,
    Pending,
    Approved,
    Removed,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    Owner,
    Member,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceRegistrationRequest {
    pub vault_id: String,
    pub client_id: String,
    pub account_public_key: [u8; 32],
    pub device_public_key: [u8; 32],
    pub nonce: [u8; 32],
    pub allow_create: bool,
    pub account_signature: Vec<u8>,
    pub device_signature: Vec<u8>,
}

impl DeviceRegistrationRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && self.account_signature.len() == 64
            && self.device_signature.len() == 64
            && self.account_public_key != self.device_public_key
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRegistrationReply {
    pub status: DeviceStatus,
    pub role: DeviceRole,
}

pub fn device_registration_message(
    vault_id: &str,
    client_id: &str,
    account_public_key: &[u8; 32],
    device_public_key: &[u8; 32],
    nonce: &[u8; 32],
    allow_create: bool,
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v3/device/register",
        vault_id,
        client_id,
        account_public_key,
        device_public_key,
        nonce,
        allow_create,
    ))
}

#[derive(Serialize, Deserialize)]
pub struct DeviceApprovalRequest {
    pub vault_id: String,
    pub client_id: String,
    pub target_client_id: String,
    pub target_public_key: [u8; 32],
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl DeviceApprovalRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && Uuid::parse_str(&self.target_client_id).is_ok()
            && self.client_id != self.target_client_id
            && self.signature.len() == 64
    }
}

pub fn device_approval_message(
    vault_id: &str,
    client_id: &str,
    target_client_id: &str,
    target_public_key: &[u8; 32],
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v2/device/approve",
        vault_id,
        client_id,
        target_client_id,
        target_public_key,
        nonce,
    ))
}

#[cfg(test)]
mod device_security_protocol_tests {
    use super::*;

    const VAULT: &str = "11111111-1111-4111-8111-111111111111";

    const OWNER: &str = "22222222-2222-4222-8222-222222222222";

    const MEMBER: &str = "33333333-3333-4333-8333-333333333333";

    #[test]
    fn registration_binds_device_public_key() {
        let original =
            device_registration_message(VAULT, MEMBER, &[1; 32], &[2; 32], &[42; 32], true)
                .unwrap();

        let modified =
            device_registration_message(VAULT, MEMBER, &[1; 32], &[3; 32], &[42; 32], true)
                .unwrap();

        assert_ne!(original, modified);
    }

    #[test]
    fn registration_binds_client_id() {
        let original =
            device_registration_message(VAULT, MEMBER, &[1; 32], &[2; 32], &[42; 32], true)
                .unwrap();

        let modified =
            device_registration_message(VAULT, OWNER, &[1; 32], &[2; 32], &[42; 32], true).unwrap();

        assert_ne!(original, modified);
    }

    #[test]
    fn approval_binds_target_public_key() {
        let original = device_approval_message(VAULT, OWNER, MEMBER, &[2; 32], &[4; 32]).unwrap();

        let modified = device_approval_message(VAULT, OWNER, MEMBER, &[3; 32], &[4; 32]).unwrap();

        assert_ne!(original, modified);
    }

    #[test]
    fn approval_binds_challenge_nonce() {
        let original = device_approval_message(VAULT, OWNER, MEMBER, &[2; 32], &[4; 32]).unwrap();

        let modified = device_approval_message(VAULT, OWNER, MEMBER, &[2; 32], &[5; 32]).unwrap();

        assert_ne!(original, modified);
    }

    #[test]
    fn self_approval_is_invalid() {
        let request = DeviceApprovalRequest {
            vault_id: VAULT.into(),
            client_id: OWNER.into(),
            target_client_id: OWNER.into(),
            target_public_key: [2; 32],
            nonce: [4; 32],
            signature: vec![0; 64],
        };

        assert!(!request.valid());
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAccessAction {
    Remove,
    Revoke,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceAccessRequest {
    pub vault_id: String,
    pub client_id: String,
    pub target_client_id: String,
    pub target_public_key: [u8; 32],
    pub action: DeviceAccessAction,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl DeviceAccessRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && Uuid::parse_str(&self.target_client_id).is_ok()
            && self.client_id != self.target_client_id
            && self.signature.len() == 64
    }
}

pub fn device_access_message(
    vault_id: &str,
    client_id: &str,
    target_client_id: &str,
    target_public_key: &[u8; 32],
    action: DeviceAccessAction,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v2/device/access",
        vault_id,
        client_id,
        target_client_id,
        target_public_key,
        action,
        nonce,
    ))
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRoleAction {
    Promote,
    Demote,
}

#[derive(Serialize, Deserialize)]
pub struct DeviceRoleRequest {
    pub vault_id: String,
    pub client_id: String,
    pub target_client_id: String,
    pub target_public_key: [u8; 32],
    pub action: DeviceRoleAction,
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl DeviceRoleRequest {
    pub fn valid(&self) -> bool {
        Uuid::parse_str(&self.vault_id).is_ok()
            && Uuid::parse_str(&self.client_id).is_ok()
            && Uuid::parse_str(&self.target_client_id).is_ok()
            && self.signature.len() == 64
            && (self.client_id != self.target_client_id || self.action == DeviceRoleAction::Demote)
    }
}

pub fn device_role_message(
    vault_id: &str,
    client_id: &str,
    target_client_id: &str,
    target_public_key: &[u8; 32],
    action: DeviceRoleAction,
    nonce: &[u8; 32],
) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&(
        "pwdwallet/v2/device/role",
        vault_id,
        client_id,
        target_client_id,
        target_public_key,
        action,
        nonce,
    ))
}
