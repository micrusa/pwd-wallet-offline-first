#![cfg(feature = "sync")]

use vault_core::VaultStore;

#[tokio::test]
async fn device_identity_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.sqlite");

    let store = VaultStore::open(&path).await.unwrap();

    let vault = store.create("test-password").await.unwrap();

    let original_key = vault.device_public_key().unwrap();

    drop(vault);
    store.close().await.unwrap();

    let store = VaultStore::open(&path).await.unwrap();

    let vault = store.unlock("test-password").await.unwrap();

    assert_eq!(original_key, vault.device_public_key().unwrap());
}

#[tokio::test]
async fn different_vaults_have_different_device_keys() {
    let dir = tempfile::tempdir().unwrap();

    let first = VaultStore::open(&dir.path().join("first.sqlite"))
        .await
        .unwrap();

    let second = VaultStore::open(&dir.path().join("second.sqlite"))
        .await
        .unwrap();

    let a = first.create("password").await.unwrap();
    let b = second.create("password").await.unwrap();

    assert_ne!(
        a.device_public_key().unwrap(),
        b.device_public_key().unwrap()
    );
}

#[tokio::test]
async fn offline_recovery_preserves_device_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.sqlite");

    let store = VaultStore::open(&path).await.unwrap();

    let vault = store.create("old-password").await.unwrap();

    let original_key = vault.device_public_key().unwrap();

    let shares = vault.recovery_shares(2, 3).await.unwrap();

    drop(vault);

    let recovered = store
        .recover(&shares[..2], "new-password", None)
        .await
        .unwrap();

    assert_eq!(original_key, recovered.device_public_key().unwrap());

    drop(recovered);

    let unlocked = store.unlock("new-password").await.unwrap();

    assert_eq!(original_key, unlocked.device_public_key().unwrap());
}
