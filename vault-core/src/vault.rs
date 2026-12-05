use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Error, Result, VaultStore, crypto,
    protocol::Header,
    storage::{insert_header, sql},
};

impl VaultStore {
    pub async fn create(&self, password: &str) -> Result<Vault> {
        if password.is_empty() {
            return Err(Error::EmptyLocalPassword);
        }
        let vault_id = Uuid::new_v4().to_string();
        let client_id = Uuid::new_v4().to_string();
        let mut secret = Zeroizing::new([0; 32]);
        crypto::random(secret.as_mut())?;
        let header = wrap_secret(vault_id, password, secret.as_ref())?;
        let vault = Vault::from_secret(
            self.db.clone(),
            header.clone(),
            client_id.clone(),
            secret.as_ref(),
        )?;

        let tx = self.db.begin().await?;

        insert_header(&tx, &header, &client_id, &vault.public_key_bytes()).await?;

        #[cfg(feature = "sync")]
        let vault = {
            let mut vault = vault;
            vault.initialize_device_identity(&tx).await?;
            vault
        };

        tx.commit().await?;
        Ok(vault)
    }

    pub async fn unlock(&self, password: &str) -> Result<Vault> {
        let row = self
            .db
            .query_one(sql("SELECT * FROM vault_header", []))
            .await?
            .ok_or(Error::NotInitialized)?;
        let client_id: String = row.try_get("", "client_id")?;
        let vault = Vault::from_password(
            self.db.clone(),
            Header {
                vault_id: row.try_get("", "vault_id")?,
                format: row.try_get("", "format")?,
                salt: row.try_get("", "salt")?,
                wrapped_secret: row.try_get("", "wrapped_secret")?,
            },
            client_id,
            password,
        )?;

        #[cfg(feature = "sync")]
        let vault = {
            let mut vault = vault;
            let tx = self.db.begin().await?;
            vault.check_local_vault(&tx).await?;
            vault.initialize_device_identity(&tx).await?;
            tx.commit().await?;
            vault
        };

        Ok(vault)
    }
}

pub struct Vault {
    pub(crate) db: DatabaseConnection,
    pub(crate) header: Header,
    pub(crate) client_id: String,
    #[cfg(feature = "sync")]
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) key: Zeroizing<[u8; 32]>,
    #[cfg(feature = "sync")]
    pub(crate) signer: ed25519_dalek::SigningKey,
    #[cfg(feature = "sync")]
    pub(crate) device_signer: Option<ed25519_dalek::SigningKey>,
    #[cfg(feature = "sync")]
    pub(crate) sync_gate: tokio::sync::Mutex<()>,
}

impl Vault {
    pub(crate) fn from_secret(
        db: DatabaseConnection,
        header: Header,
        client_id: String,
        secret: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            db,
            header,
            client_id,
            key: crypto::entry_key(secret)?,
            #[cfg(feature = "sync")]
            secret: Zeroizing::new(secret.try_into().map_err(|_| Error::Crypto)?),
            #[cfg(feature = "sync")]
            signer: crypto::signing_key(secret)?,
            #[cfg(feature = "sync")]
            device_signer: None,
            #[cfg(feature = "sync")]
            sync_gate: tokio::sync::Mutex::new(()),
        })
    }

    pub(crate) fn from_password(
        db: DatabaseConnection,
        header: Header,
        client_id: String,
        password: &str,
    ) -> Result<Self> {
        check_format(header.format)?;
        if !header.valid() {
            return Err(Error::UnlockFailed);
        }
        let wrapping_key = crypto::wrapping_key(password, &header.salt)?;
        let secret = crypto::open(
            &wrapping_key,
            &header_aad(&header.vault_id),
            &header.wrapped_secret,
        )
        .map_err(|_| Error::UnlockFailed)?;
        Self::from_secret(db, header, client_id, &secret)
    }

    pub(crate) fn public_key_bytes(&self) -> Vec<u8> {
        #[cfg(feature = "sync")]
        {
            self.signer.verifying_key().to_bytes().to_vec()
        }
        #[cfg(not(feature = "sync"))]
        {
            Vec::new()
        }
    }

    pub(crate) async fn check_local_vault(&self, db: &impl ConnectionTrait) -> Result<()> {
        let row = db
            .query_one(sql(
                "SELECT 1 FROM vault_header WHERE vault_id = ?",
                [self.header.vault_id.as_str().into()],
            ))
            .await?;
        if row.is_none() {
            return Err(Error::NotInitialized);
        }
        Ok(())
    }
}

fn header_aad(vault_id: &str) -> Vec<u8> {
    format!("pwdwallet/v1/header/{vault_id}").into_bytes()
}

pub(crate) fn check_format(format: i32) -> Result<()> {
    if format != crypto::FORMAT {
        return Err(Error::UnsupportedFormat);
    }
    Ok(())
}

pub(crate) fn wrap_secret(vault_id: String, password: &str, secret: &[u8]) -> Result<Header> {
    if password.is_empty() {
        return Err(Error::EmptyLocalPassword);
    }
    let mut salt = [0; 16];
    crypto::random(&mut salt)?;
    let key = crypto::wrapping_key(password, &salt)?;
    let wrapped_secret = crypto::seal(&key, &header_aad(&vault_id), secret)?;
    Ok(Header {
        vault_id,
        format: crypto::FORMAT,
        salt: salt.to_vec(),
        wrapped_secret,
    })
}

#[cfg(feature = "sync")]
impl Vault {
    pub(crate) async fn initialize_device_identity(
        &mut self,
        db: &impl ConnectionTrait,
    ) -> Result<()> {
        let signer =
            crate::storage::load_or_create_device_signer(db, self.secret.as_ref(), &self.client_id)
                .await?;

        self.device_signer = Some(signer);

        Ok(())
    }

    /// Returns the public key of this device.
    pub fn device_public_key(&self) -> Result<[u8; 32]> {
        self.device_signer
            .as_ref()
            .map(|signer| signer.verifying_key().to_bytes())
            .ok_or(Error::Crypto)
    }
}
