use tempfile::tempdir;
use vault_core::{Error, VaultStore};

use super::support::{LOCAL_PASSWORD, SECRET, Server, fields};

#[tokio::test]
async fn shares_restore_a_fresh_replica_without_needing_old_local_password() {
    let temp = tempdir().unwrap();
    let server = Server::start(
        pwdwallet_server::app(&temp.path().join("server.sqlite"))
            .await
            .unwrap(),
        None,
    )
    .await;

    let original = VaultStore::open(&temp.path().join("original.sqlite"))
        .await
        .unwrap();
    let vault = original.create(LOCAL_PASSWORD).await.unwrap();
    vault.enable_sync(&server.url()).await.unwrap();
    let entry = vault.add(&fields(SECRET)).await.unwrap();
    vault.sync().await.unwrap();
    let shares = vault.recovery_shares(2, 3).await.unwrap();

    // Another vault's shares must be rejected by the server.
    let wrong = VaultStore::open(&temp.path().join("wrong.sqlite"))
        .await
        .unwrap();
    let wrong_vault = wrong.create("irrelevant").await.unwrap();
    let wrong_shares = wrong_vault.recovery_shares(2, 3).await.unwrap();

    // Keep the owner available to approve the recovered device.

    let fresh = VaultStore::open(&temp.path().join("fresh.sqlite"))
        .await
        .unwrap();
    assert!(matches!(
        fresh
            .recover(
                &[&wrong_shares[0], &wrong_shares[1]],
                "new local password",
                Some(&server.url())
            )
            .await,
        Err(Error::RecoveryMismatch)
    ));
    assert!(!fresh.exists().await.unwrap());

    let recovered = fresh
        .recover(
            &[&shares[0], &shares[2]],
            "brand new local password",
            Some(&server.url()),
        )
        .await
        .unwrap();
    assert!(matches!(recovered.sync().await, Err(Error::DevicePending)));

    vault
        .approve_device(recovered.current_device_id())
        .await
        .unwrap();
    recovered.sync().await.unwrap();

    assert_eq!(recovered.get(&entry).await.unwrap().password, SECRET);
    assert!(fresh.unlock("brand new local password").await.is_ok());

    let stopped_url = server.url();
    server.stop().await;

    // Restoring when the server is unreachable must return a network error
    // and leave no local vault behind.
    let unreachable = VaultStore::open(&temp.path().join("unreachable.sqlite"))
        .await
        .unwrap();
    assert!(matches!(
        unreachable
            .recover(
                &[&shares[0], &shares[1]],
                "offline restore password",
                Some(&stopped_url),
            )
            .await,
        Err(Error::Network)
    ));
    assert!(!unreachable.exists().await.unwrap());
}
