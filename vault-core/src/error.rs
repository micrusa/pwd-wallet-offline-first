use sea_orm::DbErr;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Version counter exhausted")]
    VersionCounterExhausted,

    #[error("Resolve the conflicting versions before editing this entry")]
    ConflictPending,

    #[error("This device is waiting for owner approval")]
    DevicePending,

    #[error("Configure synchronization before managing devices")]
    SyncNotConfigured,

    #[error("Enter a valid device name (1-64 characters)")]
    InvalidDeviceName,

    #[error("Device no longer exists")]
    DeviceNotFound,

    #[error("You cannot remove the current device")]
    CannotRemoveCurrentDevice,

    #[error("You cannot demote the current device")]
    CannotDemoteCurrentDevice,
    #[error("A vault already exists")]
    AlreadyExists,
    #[error("Create a vault first")]
    NotInitialized,
    #[error("Enter a local password")]
    EmptyLocalPassword,
    #[error("An entry needs a title and a password")]
    InvalidEntry,
    #[error("Entry is too large to sync")]
    EntryTooLarge,
    #[error("This entry changed. Reopen it and try again.")]
    EntryChanged,
    #[error("Enter an HTTPS server URL (HTTP is allowed on localhost for development)")]
    ServerUrl,
    #[error("Unable to reach the sync server")]
    Network,
    #[error("The server has no vault registered yet")]
    VaultNotFound,
    #[error("Enter the required number of distinct recovery shares from the same set")]
    InvalidShares,
    #[error("Required shares must be at least 2 and no greater than total shares")]
    InvalidShareParams,
    #[error("The server contains a different vault (recovery shares do not match)")]
    RecoveryMismatch,
    #[error("Enter the server URL to restore a vault from the server")]
    RecoveryServerRequired,
    #[error("The server rejected vault authentication")]
    Authentication,
    #[error(
        "The server already contains a different vault. To connect to it, restore with your recovery shares."
    )]
    RegistrationConflict,
    #[error("The sync server returned HTTP {0}")]
    ServerStatus(u16),
    #[error("The server returned invalid vault data")]
    InvalidSnapshot,
    #[error("Sync is already configured for a different server")]
    SyncConfigured,
    #[error("Entry no longer exists")]
    EntryMissing,
    #[error("This vault format is unsupported")]
    UnsupportedFormat,
    #[error("Wrong password or damaged vault header")]
    UnlockFailed,
    #[error("Vault data could not be encrypted or authenticated")]
    Crypto,
    #[error("Vault data could not be encoded or decoded")]
    Encoding(#[from] serde_json::Error),
    #[error("Could not access the vault database")]
    Database(#[from] DbErr),
}

pub type Result<T> = std::result::Result<T, Error>;
