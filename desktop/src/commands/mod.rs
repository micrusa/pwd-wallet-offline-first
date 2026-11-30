pub(crate) mod devices;
pub(crate) mod entries;
pub(crate) mod recovery;
pub(crate) mod sync;
pub(crate) mod vault;

pub(super) type CommandResult<T> = Result<T, String>;

pub(super) fn message(error: vault_core::Error) -> String {
    error.to_string()
}
