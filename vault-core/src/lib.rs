mod crypto;
mod entries;
mod error;
pub mod protocol;
mod storage;
#[cfg(feature = "sync")]
mod sync;
mod vault;

pub use entries::{ConflictVersion, EditableEntry, EntryFields, EntrySummary};
pub use error::{Error, Result};
pub use storage::VaultStore;
#[cfg(feature = "sync")]
pub use sync::SyncState;
pub use vault::Vault;

pub mod version_vector;

pub mod conflicts;
