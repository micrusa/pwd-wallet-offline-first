use std::{fs, io, path::PathBuf};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::fs::{File, OpenOptions};

use vault_core::VaultStore;

const VAULT_FILE: &str = "vault.sqlite";

pub struct LocalWallet {
    path: PathBuf,
    store: Option<VaultStore>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    _lock: File,
}

impl LocalWallet {
    pub fn new(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&directory)?;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let lock = {
            let lock = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(directory.join("vault.lock"))?;
            lock.try_lock().map_err(io::Error::other)?;
            lock
        };
        Ok(Self {
            path: directory.join(VAULT_FILE),
            store: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            _lock: lock,
        })
    }

    pub async fn exists(&mut self) -> Result<bool, String> {
        if !self.path.exists() {
            return Ok(false);
        }
        self.store()
            .await?
            .exists()
            .await
            .map_err(|error| error.to_string())
    }

    pub async fn store(&mut self) -> Result<&VaultStore, String> {
        if self.store.is_none() {
            self.store = Some(
                VaultStore::open(&self.path)
                    .await
                    .map_err(|error| error.to_string())?,
            );
        }
        Ok(self.store.as_ref().expect("opened vault store"))
    }

    pub async fn delete(&mut self) -> Result<(), String> {
        if let Some(store) = self.store.take() {
            store.close().await.map_err(|error| error.to_string())?;
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut file = self.path.as_os_str().to_owned();
            file.push(suffix);
            match fs::remove_file(file) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(())
    }
}
